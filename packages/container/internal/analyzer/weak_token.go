// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package analyzer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"swazz-engine/internal/swagger"
)

// WeakTokenAnalyzer passively inspects the tokens a response issues: JWTs and session-like
// values in the JSON body, in Set-Cookie and in token response headers. It reports a JWT without
// exp, a JWT access token that lives longer than settings.weak_token_max_lifetime_hours, and an
// opaque session token that is guessable on its face. It sends nothing.
//
// Every weak token value it finds, reported or not (a repeat of a defect already reported), is
// handed back through AnalysisInput.TokenRedactions so the caller masks it in the result before
// the result is streamed, kept or written to a report.
//
// Non-goals: it does not check signatures or algorithms (swazz/jwt-tampering covers alg:none and
// verification bypasses), does not compare tokens across responses for predictability, and does
// not report missing aud/iss claims, which most first-party APIs legitimately omit. It does not
// mask tokens it judges strong: those stay in the result as before.
type WeakTokenAnalyzer struct {
	seen *onceSet
	// now is the clock lifetimes and cookie expiry are judged by; nil means time.Now. Tests set
	// it so a token's age never depends on when the test runs.
	now func() time.Time
}

func (a *WeakTokenAnalyzer) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

// maxTokenBodyBytes bounds the response body parsed for tokens: token responses are small, and
// a larger body (a listing) is not decoded on every fuzz iteration.
const maxTokenBodyBytes = 256 << 10

// maxTokenWalkNodes bounds the JSON values visited in one body.
const maxTokenWalkNodes = 5000

// maxTokenWalkDepth bounds how deep the body is walked.
const maxTokenWalkDepth = 8

// minEchoSubstringLen is the shortest token matched against a request value by substring: a
// longer one inside a sent value ("Bearer <token>", a cookie header) is that value echoed; a
// shorter one matches by chance ("json" inside a Content-Type), so it must be equal instead.
const minEchoSubstringLen = 16

// tokenHeaderNames are the response headers some APIs return a fresh token in (lowercase).
var tokenHeaderNames = map[string]bool{
	"authorization": true, "x-auth-token": true, "x-access-token": true,
	"x-session-token": true, "x-session-id": true, "x-refresh-token": true,
}

// bodyTokenKeys are the JSON field names, lowercased with '_' and '-' removed, whose values are
// session tokens and so are held to the opaque entropy checks. A JWT is checked under any name.
// A bare "session" is left out: it as often holds a state ("active") as a token.
var bodyTokenKeys = map[string]bool{
	"token": true, "accesstoken": true, "authtoken": true, "sessiontoken": true,
	"sessionid": true, "sessid": true, "sid": true, "sessionkey": true,
	"bearertoken": true, "refreshtoken": true, "idtoken": true, "jwt": true,
}

// sessionCookieSuffixes are the endings of a normalized cookie name that hold a session token:
// laravel_session, PHPSESSID, JSESSIONID, ASP.NET_SessionId, connect.sid, auth_token, jwt. A name
// that only starts with one (session_timeout, token_type, session_state) holds metadata.
var sessionCookieSuffixes = []string{"session", "sess", "sessid", "sessionid", "sid", "token", "jwt"}

// normalizeTokenName lowercases name and drops '_', '-' and '.' without allocating for a name
// that has none of them in upper case.
func normalizeTokenName(name string) string {
	clean := true
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '_' || c == '-' || c == '.' || (c >= 'A' && c <= 'Z') {
			clean = false
			break
		}
	}
	if clean {
		return name
	}
	b := make([]byte, 0, len(name))
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '_' || c == '-' || c == '.':
		case c >= 'A' && c <= 'Z':
			b = append(b, c+('a'-'A'))
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

func isRefreshName(name string) bool { return strings.Contains(strings.ToLower(name), "refresh") }

// isSessionCookieName reports whether a cookie's name says it holds a session token. CSRF/XSRF
// cookies are left out: they are not credentials.
func isSessionCookieName(name string) bool {
	n := normalizeTokenName(name)
	if strings.Contains(n, "csrf") || strings.Contains(n, "xsrf") {
		return false
	}
	if n == "auth" {
		return true
	}
	for _, s := range sessionCookieSuffixes {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// IsSessionCredentialName reports whether a request header or cookie name carries a session
// credential worth inspecting with InspectToken.
func IsSessionCredentialName(name string) bool {
	return tokenHeaderNames[strings.ToLower(name)] || isSessionCookieName(name)
}

type tokenCandidate struct {
	value string // normalized: trimmed, "Bearer " removed
	src   TokenSource
}

// NormalizeTokenValue is the form a token is checked, compared and masked in (the value
// TokenRedactions returns): surrounding space and a "Bearer " scheme removed.
func NormalizeTokenValue(v string) string { return normalizeTokenValue(v) }

func normalizeTokenValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 7 && strings.EqualFold(v[:7], "bearer ") {
		v = strings.TrimSpace(v[7:])
	}
	return v
}

func (a *WeakTokenAnalyzer) Analyze(input *AnalysisInput) []swagger.AnalysisFinding {
	// Tokens come with a success or a redirect after login, never with an error.
	if input.StatusCode < 200 || input.StatusCode >= 400 {
		return nil
	}
	cands := a.headerCandidates(input.ResponseHeaders)
	cands = a.bodyCandidates(input, cands)
	if len(cands) == 0 {
		return nil
	}

	now := a.clock()
	var findings []swagger.AnalysisFinding
	for _, c := range cands {
		// A value the request carried (a payload, a fuzzed header, the scan's own session) echoed
		// back is not a token the API issued.
		if sentEcho(input, c.value) {
			continue
		}
		issues := inspectToken(c.value, c.src, input.Settings, now)
		if len(issues) == 0 {
			continue
		}
		input.addTokenRedaction(c.value)
		for _, is := range issues {
			key := input.Method + " " + input.Endpoint + "|" + c.src.Location + "|" + is.kind
			if a.seen != nil && !a.seen.first(key) {
				continue
			}
			findings = append(findings, is.finding())
		}
	}
	return findings
}

// sentEcho reports whether the request carried v: in its payload (string or number leaves), its
// headers or its cookies. A short v must equal the sent value; a long one may sit inside it.
func sentEcho(input *AnalysisInput, v string) bool {
	if payloadHasValue(input.SentPayload, v, 0) {
		return true
	}
	return sentMapHas(input.SentHeaders, v) || sentMapHas(input.SentCookies, v)
}

func matchesSent(sent, v string) bool {
	sent = normalizeTokenValue(sent)
	if sent == v {
		return true
	}
	if len(v) >= minEchoSubstringLen && strings.Contains(sent, v) {
		return true
	}
	// A Cookie header: "a=1; sid=1042".
	if strings.IndexByte(sent, '=') >= 0 {
		for _, part := range strings.Split(sent, ";") {
			if _, val, ok := strings.Cut(strings.TrimSpace(part), "="); ok && normalizeTokenValue(val) == v {
				return true
			}
		}
	}
	return false
}

func sentMapHas(m map[string]string, v string) bool {
	for _, s := range m {
		if matchesSent(s, v) {
			return true
		}
	}
	return false
}

// payloadHasValue walks a request payload for v. Numbers count by their formatted value, so a
// numeric session id the fuzzer sent and the target echoed is recognised.
func payloadHasValue(p any, v string, depth int) bool {
	if depth > maxTokenWalkDepth+4 {
		return false
	}
	switch t := p.(type) {
	case nil:
		return false
	case string:
		return matchesSent(t, v)
	case json.Number:
		return t.String() == v
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64) == v
	case float32:
		return strconv.FormatFloat(float64(t), 'f', -1, 32) == v
	case int:
		return strconv.Itoa(t) == v
	case int64:
		return strconv.FormatInt(t, 10) == v
	case int32:
		return strconv.FormatInt(int64(t), 10) == v
	case uint64:
		return strconv.FormatUint(t, 10) == v
	case map[string]any:
		for _, item := range t {
			if payloadHasValue(item, v, depth+1) {
				return true
			}
		}
	case map[string]string:
		for _, s := range t {
			if matchesSent(s, v) {
				return true
			}
		}
	case []any:
		for _, item := range t {
			if payloadHasValue(item, v, depth+1) {
				return true
			}
		}
	case []string:
		for _, s := range t {
			if matchesSent(s, v) {
				return true
			}
		}
	default:
		return matchesSent(fmt.Sprintf("%v", t), v)
	}
	return false
}

func (a *WeakTokenAnalyzer) headerCandidates(h http.Header) []tokenCandidate {
	if len(h) == 0 {
		return nil
	}
	var out []tokenCandidate
	if len(h.Values("Set-Cookie")) > 0 {
		now := a.clock()
		for _, ck := range (&http.Response{Header: h}).Cookies() {
			// A cookie being cleared (logout, rotation) is not a token being issued.
			if ck.Value == "" || ck.MaxAge < 0 || (!ck.Expires.IsZero() && ck.Expires.Before(now)) {
				continue
			}
			out = append(out, tokenCandidate{normalizeTokenValue(ck.Value), TokenSource{
				Location: fmt.Sprintf("Set-Cookie %q", ck.Name),
				Refresh:  isRefreshName(ck.Name),
				Opaque:   isSessionCookieName(ck.Name),
			}})
		}
	}
	for name, vals := range h {
		if !tokenHeaderNames[strings.ToLower(name)] {
			continue
		}
		for _, v := range vals {
			out = append(out, tokenCandidate{normalizeTokenValue(v), TokenSource{
				Location: fmt.Sprintf("response header %q", http.CanonicalHeaderKey(name)),
				Refresh:  isRefreshName(name),
				Opaque:   true,
			}})
		}
	}
	return out
}

var jwtPrefix = []byte("eyJ")

func (a *WeakTokenAnalyzer) bodyCandidates(input *AnalysisInput, out []tokenCandidate) []tokenCandidate {
	body := bytes.TrimSpace(input.ResponseBody)
	if len(body) == 0 || len(body) > maxTokenBodyBytes {
		return out
	}
	// Every JWT starts "eyJ"; every session-token field name holds one of the others.
	if !input.containsAnyLower("eyj", "token", "sess", "\"sid\"", "jwt") {
		return out
	}
	switch body[0] {
	case '{', '[', '"':
	default:
		// A plain-text body that is nothing but a JWT (some token endpoints answer so). Checked
		// before copying the body into a string.
		if len(body) <= maxTokenLen && bytes.HasPrefix(body, jwtPrefix) {
			if s := string(body); looksLikeJWT(s) {
				out = append(out, tokenCandidate{s, TokenSource{Location: "response body"}})
			}
		}
		return out
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return out
	}
	w := tokenWalker{out: out}
	w.walk(root, "", "", 0)
	return w.out
}

type tokenWalker struct {
	out   []tokenCandidate
	nodes int
}

// walk collects the JWTs anywhere in v and the values of session-token fields. Array indices
// are left out of the path ("items[].token") so one field is one location however long the list.
func (w *tokenWalker) walk(v any, path, key string, depth int) {
	w.nodes++
	if w.nodes > maxTokenWalkNodes || depth > maxTokenWalkDepth {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, item := range t {
			p := k
			if path != "" {
				p = path + "." + k
			}
			w.walk(item, p, k, depth+1)
		}
	case []any:
		for _, item := range t {
			w.walk(item, path+"[]", key, depth+1)
		}
	case string:
		jwt := looksLikeJWT(t)
		if !jwt && !bodyTokenKeys[normalizeTokenName(key)] {
			return
		}
		w.out = append(w.out, tokenCandidate{normalizeTokenValue(t), w.source(path, !jwt)})
	case json.Number:
		// A numeric session id ("sessionId": 1042) is the weakest token there is.
		if bodyTokenKeys[normalizeTokenName(key)] {
			if _, err := t.Int64(); err == nil {
				w.out = append(w.out, tokenCandidate{t.String(), w.source(path, true)})
			}
		}
	}
}

// source names the field for the evidence. A token anywhere under a "refresh" key
// ({"refresh": {"token": ...}}) is a refresh token.
func (w *tokenWalker) source(path string, opaque bool) TokenSource {
	loc := "response body"
	if path != "" {
		loc = fmt.Sprintf("response body field %q", path)
	}
	return TokenSource{Location: loc, Refresh: isRefreshName(path), Opaque: opaque}
}
