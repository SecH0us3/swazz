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
	"strings"
	"time"

	"swazz-engine/internal/swagger"
)

// WeakTokenAnalyzer passively inspects the tokens a response issues: JWTs and session-like
// values in the JSON body, in Set-Cookie and in token response headers. It reports a JWT without
// exp, a JWT access token that lives longer than settings.weak_token_max_lifetime_hours, and an
// opaque session token that is guessable on its face. It sends nothing.
//
// Non-goals: it does not check signatures or algorithms (swazz/jwt-tampering covers alg:none and
// verification bypasses), does not compare tokens across responses for predictability, and does
// not report missing aud/iss claims, which most first-party APIs legitimately omit.
type WeakTokenAnalyzer struct {
	seen *onceSet
}

// maxTokenBodyBytes bounds the response body parsed for tokens: token responses are small.
const maxTokenBodyBytes = 1 << 20

// maxTokenWalkNodes bounds the JSON values visited in one body.
const maxTokenWalkNodes = 5000

// maxTokenWalkDepth bounds how deep the body is walked.
const maxTokenWalkDepth = 8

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

func normalizeTokenName(name string) string {
	return strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(name))
}

func isRefreshName(name string) bool { return strings.Contains(strings.ToLower(name), "refresh") }

// isSessionCookieName reports whether a cookie's name says it holds a session token. CSRF/XSRF
// cookies are left out: they are not credentials.
func isSessionCookieName(name string) bool {
	n := normalizeTokenName(name)
	if strings.Contains(n, "csrf") || strings.Contains(n, "xsrf") {
		return false
	}
	switch n {
	case "jwt", "auth":
		return true
	}
	// "sess" covers session, PHPSESSID, JSESSIONID, ASP.NET_SessionId; the "sid" suffix
	// connect.sid and sid itself.
	return strings.Contains(n, "sess") || strings.Contains(n, "token") || strings.HasSuffix(n, "sid")
}

// IsSessionCredentialName reports whether a request header or cookie name carries a session
// credential worth inspecting with InspectToken.
func IsSessionCredentialName(name string) bool {
	return tokenHeaderNames[strings.ToLower(name)] || isSessionCookieName(name)
}

type tokenCandidate struct {
	value string
	src   TokenSource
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

	now := time.Now()
	var findings []swagger.AnalysisFinding
	for _, c := range cands {
		// A value the request carried (a payload, a fuzzed header, the scan's own session) echoed
		// back is not a token the API issued.
		if input.payloadContains(c.value) || sentContains(input.SentHeaders, c.value) || sentContains(input.SentCookies, c.value) {
			continue
		}
		for _, is := range inspectToken(c.value, c.src, input.Settings, now) {
			key := input.Method + " " + input.Endpoint + "|" + c.src.Location + "|" + is.kind
			if a.seen != nil && !a.seen.first(key) {
				continue
			}
			findings = append(findings, is.finding())
		}
	}
	return findings
}

// sentContains reports whether any value of m contains v (a token inside "Bearer <token>" too).
func sentContains(m map[string]string, v string) bool {
	for _, s := range m {
		if strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func (a *WeakTokenAnalyzer) headerCandidates(h http.Header) []tokenCandidate {
	if len(h) == 0 {
		return nil
	}
	var out []tokenCandidate
	if len(h.Values("Set-Cookie")) > 0 {
		now := time.Now()
		for _, ck := range (&http.Response{Header: h}).Cookies() {
			// A cookie being cleared (logout, rotation) is not a token being issued.
			if ck.Value == "" || ck.MaxAge < 0 || (!ck.Expires.IsZero() && ck.Expires.Before(now)) {
				continue
			}
			out = append(out, tokenCandidate{ck.Value, TokenSource{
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
			out = append(out, tokenCandidate{v, TokenSource{
				Location: fmt.Sprintf("response header %q", http.CanonicalHeaderKey(name)),
				Refresh:  isRefreshName(name),
				Opaque:   true,
			}})
		}
	}
	return out
}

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
		// A plain-text body that is nothing but a JWT (some token endpoints answer so).
		if s := string(body); looksLikeJWT(s) {
			out = append(out, tokenCandidate{s, TokenSource{Location: "response body"}})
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
		isTokenKey := bodyTokenKeys[normalizeTokenName(key)]
		if !isTokenKey && !looksLikeJWT(t) {
			return
		}
		w.out = append(w.out, tokenCandidate{t, w.source(path, key, isTokenKey)})
	case json.Number:
		// A numeric session id ("sessionId": 1042) is the weakest token there is.
		if bodyTokenKeys[normalizeTokenName(key)] {
			if _, err := t.Int64(); err == nil {
				w.out = append(w.out, tokenCandidate{t.String(), w.source(path, key, true)})
			}
		}
	}
}

func (w *tokenWalker) source(path, key string, opaque bool) TokenSource {
	loc := "response body"
	if path != "" {
		loc = fmt.Sprintf("response body field %q", path)
	}
	return TokenSource{Location: loc, Refresh: isRefreshName(key), Opaque: opaque}
}
