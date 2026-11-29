// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package analyzer

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/swagger"
)

// fixedNow is the clock the token tests run at.
var fixedNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func makeJWT(t testing.TB, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]any{"alg": "HS256", "typ": "JWT"}) + "." + enc(claims) + ".c2lnbmF0dXJlLXNpZ25hdHVyZQ"
}

func issues(t testing.TB, token string, src TokenSource, settings swagger.Settings) []tokenIssue {
	t.Helper()
	return inspectToken(token, src, settings, fixedNow)
}

func kinds(is []tokenIssue) []string {
	out := make([]string, 0, len(is))
	for _, i := range is {
		out = append(out, i.kind)
	}
	return out
}

func TestInspectToken_JWTExpiry(t *testing.T) {
	t.Parallel()
	now := fixedNow.Unix()
	src := TokenSource{Location: "test"}
	cases := []struct {
		name     string
		claims   map[string]any
		src      TokenSource
		settings swagger.Settings
		want     []string
	}{
		{"no exp", map[string]any{"sub": "1", "iat": now}, src, swagger.Settings{}, []string{"jwt-no-exp"}},
		{"exp as string is not a NumericDate", map[string]any{"exp": "2099-01-01"}, src, swagger.Settings{}, []string{"jwt-no-exp"}},
		{"refresh token without exp is still reported", map[string]any{"typ": "refresh"}, src, swagger.Settings{}, []string{"jwt-no-exp"}},
		{"1h access token", map[string]any{"iat": now, "exp": now + 3600}, src, swagger.Settings{}, []string{}},
		{"exactly 24h is within the default", map[string]any{"iat": now, "exp": now + 24*3600}, src, swagger.Settings{}, []string{}},
		{"24h + 1s is over the default", map[string]any{"iat": now, "exp": now + 24*3600 + 1}, src, swagger.Settings{}, []string{"jwt-long-lifetime"}},
		{"30 day access token", map[string]any{"iat": now, "exp": now + 30*24*3600}, src, swagger.Settings{}, []string{"jwt-long-lifetime"}},
		{"lifetime from exp - now without iat", map[string]any{"exp": now + 48*3600}, src, swagger.Settings{}, []string{"jwt-long-lifetime"}},
		{"expired without iat", map[string]any{"exp": now - 60}, src, swagger.Settings{}, []string{}},
		{"old long-lived token measured by exp - iat", map[string]any{"iat": now - 90*24*3600, "exp": now + 3600}, src, swagger.Settings{}, []string{"jwt-long-lifetime"}},
		{"iat after exp is malformed", map[string]any{"iat": now + 10, "exp": now}, src, swagger.Settings{}, []string{}},
		{"custom limit 168h allows a 3 day token", map[string]any{"iat": now, "exp": now + 72*3600}, src, swagger.Settings{WeakTokenMaxLifetimeHours: 168}, []string{}},
		{"custom limit 1h reports a 2h token", map[string]any{"iat": now, "exp": now + 7200}, src, swagger.Settings{WeakTokenMaxLifetimeHours: 1}, []string{"jwt-long-lifetime"}},
		{"negative limit turns the check off", map[string]any{"iat": now, "exp": now + 365*24*3600}, src, swagger.Settings{WeakTokenMaxLifetimeHours: -1}, []string{}},
		{"refresh token by source is exempt from lifetime", map[string]any{"iat": now, "exp": now + 30*24*3600}, TokenSource{Location: "x", Refresh: true}, swagger.Settings{}, []string{}},
		{"refresh token by claim is exempt from lifetime", map[string]any{"token_use": "refresh", "iat": now, "exp": now + 30*24*3600}, src, swagger.Settings{}, []string{}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := kinds(issues(t, makeJWT(t, c.claims), c.src, c.settings))
			assert.Equal(t, c.want, got)
		})
	}
}

func TestInspectToken_JWTBearerPrefixAndNotJWT(t *testing.T) {
	t.Parallel()
	tok := makeJWT(t, map[string]any{"sub": "1"})
	assert.Equal(t, []string{"jwt-no-exp"}, kinds(issues(t, "Bearer "+tok, TokenSource{}, swagger.Settings{})))
	assert.Equal(t, []string{"jwt-no-exp"}, kinds(issues(t, "  bearer "+tok+" ", TokenSource{}, swagger.Settings{})))

	// Not a JWT: wrong segment count, a JWE, bad base64, a header without alg.
	for _, s := range []string{
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0",
		"eyJhbGciOiJSU0EtT0FFUCJ9.eyJ4IjoxfQ.a.b.c",
		"eyJhbGciOiJIUzI1NiJ9.eyJ!!!.sig",
		"eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiIxIn0.c2ln", // header {"typ":"JWT"} has no alg
	} {
		assert.Empty(t, issues(t, s, TokenSource{}, swagger.Settings{}), s)
	}
}

func TestInspectToken_OpaqueEntropy(t *testing.T) {
	t.Parallel()
	session := TokenSource{Location: "cookie", Opaque: true}
	cases := []struct {
		name  string
		token string
		weak  bool
	}{
		{"numeric id", "1042", true},
		{"12 digit timestamp", "170000000000", true},
		{"19 digit number is under 64 bits", "1234567890123456789", true},
		{"20 random digits is over 64 bits", "73920184657302918465", false},
		{"8 alnum chars", "Ab3dE9xZ", true},
		{"10 lowercase chars", "kqzmwpxtrv", true},
		{"16 hex chars is exactly 64 bits", "9f86d081884c7d65", false},
		{"15 hex chars is 60 bits", "9f86d081884c7d6", true},
		{"uuid v4", "3b241101-e2bb-4255-8caa-4f2b6d1b9a1e", false},
		{"32 base64url chars", "x7Kq2LmN9pRs4TvW8yZa1BcD3eFg5HjK", false},
		{"repetitive 20 chars", "aaaaaaaaaabbbbbbbbbb", true},
		{"zero padded counter", "00000000000000000042", true},
		{"too short to be a token", "abc", false},
		{"placeholder value", "deleted", false},
		{"flag value", "true", false},
		{"text with spaces", "not a token at all", false},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := issues(t, c.token, session, swagger.Settings{})
			if c.weak {
				require.Len(t, got, 1)
				assert.Equal(t, "opaque-low-entropy", got[0].kind)
				assert.Equal(t, "CWE-331", got[0].cwe)
			} else {
				assert.Empty(t, got)
			}
		})
	}

	// The entropy checks only run when the source asks for them.
	assert.Empty(t, issues(t, "1042", TokenSource{Location: "config"}, swagger.Settings{}))
}

func TestInspectToken_EvidenceIsMasked(t *testing.T) {
	t.Parallel()
	tok := makeJWT(t, map[string]any{"sub": "alice@example.com", "role": "admin"})
	fs := InspectToken(tok, TokenSource{Location: "response body field \"token\""}, swagger.Settings{})
	require.Len(t, fs, 1)
	f := fs[0]
	assert.Equal(t, WeakTokenRuleID, f.RuleID)
	assert.Equal(t, []string{"API2:2023 Broken Authentication"}, f.OWASPAPICategory)
	assert.Equal(t, []string{"CWE-613"}, f.CWEIDs)
	assert.NotContains(t, f.Evidence, tok)
	assert.NotContains(t, f.Message, tok)
	for _, seg := range strings.Split(tok, ".") {
		assert.NotContains(t, f.Evidence, seg, "no JWT segment may appear in evidence")
	}
	assert.NotContains(t, f.Evidence, "alice@example.com", "claims other than the timing ones stay out")
	assert.Contains(t, f.Evidence, "ey..."+tok[len(tok)-2:])
	assert.Contains(t, f.Evidence, "alg: HS256")

	// A short opaque token is masked whole: its first and last characters would be half of it.
	ws := InspectToken("Ab3dE9xZ", TokenSource{Location: "cookie", Opaque: true}, swagger.Settings{})
	require.Len(t, ws, 1)
	assert.NotContains(t, ws[0].Evidence, "Ab")
	assert.NotContains(t, ws[0].Evidence, "xZ")
	assert.Contains(t, ws[0].Evidence, "Token: ****")
	// A longer weak token shows none of its characters either: only its length and alphabet.
	long := "aaaaaaaaaabbbbbbbbbb"
	ls := InspectToken(long, TokenSource{Location: "cookie", Opaque: true}, swagger.Settings{})
	require.Len(t, ls, 1)
	assert.NotContains(t, ls[0].Evidence, "aa")
	assert.NotContains(t, ls[0].Evidence, "bb")
	assert.Contains(t, ls[0].Evidence, "Token: **** (opaque, 20 chars, ~16-symbol alphabet)")
}

func TestInspectToken_ConfiguredJWTIsANote(t *testing.T) {
	t.Parallel()
	now := fixedNow.Unix()
	src := TokenSource{Location: `scan configuration global header "X-Token"`, Configured: true}
	noExp := issues(t, makeJWT(t, map[string]any{"sub": "1"}), src, swagger.Settings{})
	require.Len(t, noExp, 1)
	assert.Equal(t, "note", noExp[0].level)
	assert.True(t, strings.HasPrefix(noExp[0].message, `A JWT access token in the scan configuration (scan configuration global header "X-Token") without an exp`), noExp[0].message)
	assert.NotContains(t, noExp[0].message, "The API issued")

	long := issues(t, makeJWT(t, map[string]any{"iat": now, "exp": now + 30*86400}), src, swagger.Settings{})
	require.Len(t, long, 1)
	assert.Equal(t, "note", long[0].level)
	assert.Contains(t, long[0].message, "in the scan configuration")

	// The same token issued by the API in this scan is a warning, worded as the API's.
	issued := issues(t, makeJWT(t, map[string]any{"sub": "1"}), TokenSource{Location: "x"}, swagger.Settings{})
	require.Len(t, issued, 1)
	assert.Equal(t, "warning", issued[0].level)
	assert.True(t, strings.HasPrefix(issued[0].message, "The API issued a JWT access token"))
}

func makeJWTWithHeader(t testing.TB, header, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(header) + "." + enc(claims) + ".c2lnbmF0dXJlLXNpZ25hdHVyZQ"
}

func TestInspectToken_RefreshByHeaderTyp(t *testing.T) {
	t.Parallel()
	now := fixedNow.Unix()
	claims := map[string]any{"iat": now, "exp": now + 30*86400}
	for _, typ := range []string{"rt+jwt", "refresh+jwt", "RT+JWT"} {
		tok := makeJWTWithHeader(t, map[string]any{"alg": "HS256", "typ": typ}, claims)
		assert.Empty(t, issues(t, tok, TokenSource{Location: "x"}, swagger.Settings{}), typ)
	}
	tok := makeJWTWithHeader(t, map[string]any{"alg": "HS256", "typ": "at+jwt"}, claims)
	assert.Equal(t, []string{"jwt-long-lifetime"}, kinds(issues(t, tok, TokenSource{Location: "x"}, swagger.Settings{})))
}

func TestInspectToken_AlgEvidenceIsSanitized(t *testing.T) {
	t.Parallel()
	alg := "HS256\n| `x` " + strings.Repeat("A", 500)
	tok := makeJWTWithHeader(t, map[string]any{"alg": alg}, map[string]any{"sub": "1"})
	is := issues(t, tok, TokenSource{Location: "x"}, swagger.Settings{})
	require.Len(t, is, 1)
	_, after, ok := strings.Cut(is[0].evidence, "alg: ")
	require.True(t, ok)
	got, _, _ := strings.Cut(after, " | exp")
	assert.LessOrEqual(t, len(got), maxAlgEvidenceLen+len("…"))
	assert.NotContains(t, got, "|")
	assert.NotContains(t, got, "`")
	assert.NotContains(t, got, " ")
	assert.True(t, strings.HasSuffix(got, "…"), got)
}

// newWeakTokenAnalyzer runs at fixedNow, the clock the test tokens are minted at.
func newWeakTokenAnalyzer() *WeakTokenAnalyzer {
	return &WeakTokenAnalyzer{seen: &onceSet{}, now: func() time.Time { return fixedNow }}
}

func analyzeToken(a *WeakTokenAnalyzer, in AnalysisInput) []swagger.AnalysisFinding {
	if in.Method == "" {
		in.Method = "POST"
	}
	if in.Endpoint == "" {
		in.Endpoint = "/login"
	}
	if in.StatusCode == 0 {
		in.StatusCode = 200
	}
	return a.Analyze(&in)
}

func TestWeakTokenAnalyzer_Body(t *testing.T) {
	t.Parallel()
	noExp := makeJWT(t, map[string]any{"sub": "1"})
	now := fixedNow.Unix()
	longRefresh := makeJWT(t, map[string]any{"iat": now, "exp": now + 90*24*3600})
	body := fmt.Sprintf(`{"access_token":%q,"refresh_token":%q,"token_type":"Bearer","expires_in":3600,"data":{"sessionId":1042,"items":[{"note":"nothing"}]}}`, noExp, longRefresh)

	a := newWeakTokenAnalyzer()
	fs := analyzeToken(a, AnalysisInput{ResponseBody: []byte(body)})
	var evid []string
	for _, f := range fs {
		assert.Equal(t, WeakTokenRuleID, f.RuleID)
		evid = append(evid, f.Evidence)
	}
	require.Len(t, fs, 2, "%v", evid)
	joined := strings.Join(evid, "\n")
	assert.Contains(t, joined, `response body field "access_token"`)
	assert.Contains(t, joined, `response body field "data.sessionId"`)
	assert.NotContains(t, joined, `refresh_token`, "a 90 day refresh token is fine")
	assert.NotContains(t, joined, `token_type`, "Bearer is a type, not a token")

	// The same defect on the same operation is reported once per run, whatever the payload.
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(body), SentPayload: map[string]any{"x": "y"}}))
	// Another operation is another defect.
	assert.Len(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(body), Endpoint: "/oauth/token"}), 2)
}

func TestWeakTokenAnalyzer_Negatives(t *testing.T) {
	t.Parallel()
	noExp := makeJWT(t, map[string]any{"sub": "1"})
	a := newWeakTokenAnalyzer()

	// An error response does not issue tokens.
	assert.Empty(t, analyzeToken(a, AnalysisInput{StatusCode: 401, ResponseBody: []byte(`{"token":"` + noExp + `"}`)}))
	assert.Empty(t, analyzeToken(a, AnalysisInput{StatusCode: 500, ResponseBody: []byte(`{"token":"` + noExp + `"}`)}))
	// A token the request carried is the scanner's payload echoed back.
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(`{"token":"` + noExp + `"}`), SentPayload: map[string]any{"token": noExp}}))
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(`{"sessionId":"1234"}`), SentPayload: map[string]any{"sessionId": "1234"}}))
	// A fuzzed header or the scan's own session echoed back (/me, /headers) is not issued.
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(`{"jwt":"` + noExp + `"}`), SentHeaders: map[string]string{"Authorization": "Bearer " + noExp}}))
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(`{"sid":"1042"}`), SentCookies: map[string]string{"sid": "1042"}}))
	// Strong tokens.
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(`{"session_token":"3b241101-e2bb-4255-8caa-4f2b6d1b9a1e"}`)}))
	// Not JSON, not a token.
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(`<html>session expired</html>`)}))
	// Non-token fields are not held to the entropy checks.
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(`{"session":"active","id":"42","tokenType":"x"}`)}))
}

func TestWeakTokenAnalyzer_PlainTextJWTBody(t *testing.T) {
	t.Parallel()
	noExp := makeJWT(t, map[string]any{"sub": "1"})
	fs := analyzeToken(newWeakTokenAnalyzer(), AnalysisInput{ResponseBody: []byte(noExp + "\n")})
	require.Len(t, fs, 1)
	assert.Contains(t, fs[0].Evidence, "Location: response body |")
}

func TestWeakTokenAnalyzer_CookiesAndHeaders(t *testing.T) {
	t.Parallel()
	noExp := makeJWT(t, map[string]any{"sub": "1"})
	h := http.Header{}
	h.Add("Set-Cookie", "sid=1042; Path=/; HttpOnly")
	h.Add("Set-Cookie", "jwt_session="+noExp+"; Path=/")
	h.Add("Set-Cookie", "csrftoken=abc123; Path=/")                                           // CSRF, not a credential
	h.Add("Set-Cookie", "theme=dark; Path=/")                                                 // not session-like
	h.Add("Set-Cookie", "old_session=12345; Max-Age=0")                                       // being cleared
	h.Add("Set-Cookie", "legacy_token=12345; Expires=Thu, 01 Jan 1970 00:00:00 GMT")          // expired
	h.Add("Set-Cookie", "PHPSESSID=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822c; Path=/") // strong
	h.Set("X-Auth-Token", "7777")
	h.Set("X-Request-Id", "1")

	fs := analyzeToken(newWeakTokenAnalyzer(), AnalysisInput{StatusCode: 302, ResponseHeaders: h})
	var locs []string
	for _, f := range fs {
		locs = append(locs, strings.SplitN(f.Evidence, " | ", 2)[0])
	}
	assert.ElementsMatch(t, []string{
		`Location: Set-Cookie "sid"`,
		`Location: Set-Cookie "jwt_session"`,
		`Location: response header "X-Auth-Token"`,
	}, locs)
}

func TestWeakTokenAnalyzer_ConcurrentOncePerDefect(t *testing.T) {
	t.Parallel()
	a := newWeakTokenAnalyzer()
	body := []byte(`{"token":"` + makeJWT(t, map[string]any{"sub": "1"}) + `"}`)
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := 0
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := len(analyzeToken(a, AnalysisInput{ResponseBody: body}))
			mu.Lock()
			total += n
			mu.Unlock()
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, total)
}

func TestOnceSet_BoundedAndClear(t *testing.T) {
	t.Parallel()
	s := &onceSet{}
	for i := 0; i < maxOnceKeys; i++ {
		require.True(t, s.first(fmt.Sprint(i)))
	}
	assert.False(t, s.first("one more"), "a full set reports nothing new")
	assert.False(t, s.first("0"))
	s.clear()
	assert.True(t, s.first("0"))
}

func TestRegistry_ResetRunForgetsReports(t *testing.T) {
	t.Parallel()
	r := NewRegistry(nil)
	in := func() *AnalysisInput {
		return AcquireInput(AnalysisInput{Method: "GET", Endpoint: "/v1/x", StatusCode: 200, Deprecated: true, ResponseBody: []byte("{}")})
	}
	count := func() int {
		i := in()
		defer ReleaseInput(i)
		n := 0
		for _, f := range r.Analyze(i) {
			if f.RuleID == DeprecatedAPIRuleID {
				n++
			}
		}
		return n
	}
	assert.Equal(t, 1, count())
	assert.Equal(t, 0, count())
	r.ResetRun()
	assert.Equal(t, 1, count())
}

func TestWeakTokenAnalyzer_EchoSuppression(t *testing.T) {
	t.Parallel()
	noExp := makeJWT(t, map[string]any{"sub": "1"})
	a := newWeakTokenAnalyzer()
	body := []byte(`{"sessionId":1042}`)

	// A numeric payload echoed back, whatever Go type holds it.
	for _, sent := range []any{
		map[string]any{"sessionId": 1042},
		map[string]any{"sessionId": float64(1042)},
		map[string]any{"sessionId": json.Number("1042")},
		map[string]any{"ids": []any{int64(1042)}},
	} {
		assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: body, SentPayload: sent}), "%#v", sent)
	}
	// A response header "Bearer <token>" for a token the payload carried bare, and a sent header
	// with another casing of the scheme.
	h := http.Header{"Authorization": {"Bearer " + noExp}}
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseHeaders: h, SentPayload: map[string]any{"token": noExp}}))
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseHeaders: h, SentHeaders: map[string]string{"Authorization": "BEARER " + noExp}}))
	// A short token inside the scan's Cookie header is an echo; inside an unrelated header it is not.
	assert.Empty(t, analyzeToken(a, AnalysisInput{ResponseBody: []byte(`{"sid":"7391"}`), SentHeaders: map[string]string{"Cookie": "theme=dark; sid=7391"}}))
	fs := analyzeToken(a, AnalysisInput{
		Endpoint:     "/other",
		ResponseBody: []byte(`{"session_token":"json"}`),
		SentHeaders:  map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + noExp},
	})
	require.Len(t, fs, 1, "a 4-char token is not hidden by a sent header that merely contains it")
	assert.Contains(t, fs[0].Evidence, `response body field "session_token"`)
}

func TestWeakTokenAnalyzer_SessionCookieNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"sid": true, "connect.sid": true, "PHPSESSID": true, "JSESSIONID": true, "ASP.NET_SessionId": true,
		"laravel_session": true, "auth_token": true, "jwt": true, "auth": true, "session": true,
		"token_type": false, "session_timeout": false, "session_ttl": false, "session_exp": false,
		"token_expires": false, "session_lang": false, "session_state": false, "csrftoken": false,
		"XSRF-TOKEN": false, "theme": false,
	} {
		assert.Equal(t, want, isSessionCookieName(name), name)
	}

	h := http.Header{}
	for _, c := range []string{"token_type=1042", "session_timeout=3600", "session_state=1042", "session_lang=enus"} {
		h.Add("Set-Cookie", c)
	}
	assert.Empty(t, analyzeToken(newWeakTokenAnalyzer(), AnalysisInput{ResponseHeaders: h}), "metadata cookies are not tokens")
}

func TestWeakTokenAnalyzer_NestedRefreshIsRefresh(t *testing.T) {
	t.Parallel()
	now := fixedNow.Unix()
	long := makeJWT(t, map[string]any{"iat": now - 60, "exp": now + 30*86400})
	body := []byte(`{"refresh":{"token":"` + long + `"},"access":{"token":"` + long + `"}}`)
	fs := analyzeToken(newWeakTokenAnalyzer(), AnalysisInput{ResponseBody: body})
	require.Len(t, fs, 1)
	assert.Contains(t, fs[0].Evidence, `response body field "access.token"`)
}

func TestWeakTokenAnalyzer_TokenRedactions(t *testing.T) {
	t.Parallel()
	noExp := makeJWT(t, map[string]any{"sub": "1"})
	strong := "3b241101-e2bb-4255-8caa-4f2b6d1b9a1e"
	h := http.Header{}
	h.Add("Set-Cookie", "sid=1042; Path=/")
	h.Set("X-Auth-Token", "Bearer "+noExp)
	body := []byte(`{"session_token":"` + strong + `","data":{"sessionId":7391}}`)

	a := newWeakTokenAnalyzer()
	for i := 0; i < 2; i++ {
		in := AcquireInput(AnalysisInput{Method: "POST", Endpoint: "/login", StatusCode: 200, ResponseHeaders: h, ResponseBody: body})
		fs := a.Analyze(in)
		if i == 0 {
			assert.Len(t, fs, 3)
		} else {
			assert.Empty(t, fs, "repeats are not reported again")
		}
		// Reported or not, every weak value is handed back for masking, the Bearer scheme
		// stripped; a strong token is not.
		assert.ElementsMatch(t, []string{"1042", noExp, "7391"}, in.TokenRedactions(), "round %d", i)
		ReleaseInput(in)
		assert.Empty(t, in.TokenRedactions(), "a released input forgets them")
	}
}

func TestRedactionMask(t *testing.T) {
	t.Parallel()
	noExp := makeJWT(t, map[string]any{"sub": "1"})
	m := RedactionMask(noExp)
	assert.NotContains(t, m, noExp)
	for _, seg := range strings.Split(noExp, ".") {
		assert.NotContains(t, m, seg)
	}
	assert.Contains(t, m, "ey..."+noExp[len(noExp)-2:])
	assert.Equal(t, "[REDACTED weak token, 4 chars]", RedactionMask("1042"))
}

func TestNormalizeTokenName(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"sessionid": "sessionid", "Session_ID": "sessionid", "x-auth.token": "xauthtoken", "": "", "JWT": "jwt",
	} {
		assert.Equal(t, want, normalizeTokenName(in), in)
	}
	// That a clean name is not copied is shown by BenchmarkNormalizeTokenName (0 allocs/op), not
	// asserted with AllocsPerRun: it counts every goroutine's allocations and fails under load.
}

func BenchmarkNormalizeTokenName(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = normalizeTokenName("token")
	}
}

func BenchmarkWeakTokenAnalyzer_LargeHTML(b *testing.B) {
	body := []byte("<html>" + strings.Repeat("<p>session token</p>", 10000) + "</html>")
	a := newWeakTokenAnalyzer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		in := AcquireInput(AnalysisInput{Method: "GET", Endpoint: "/", StatusCode: 200, ResponseBody: body})
		a.Analyze(in)
		ReleaseInput(in)
	}
}
