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
	// A longer weak token keeps only its ends.
	long := "aaaaaaaaaabbbbbbbbbb"
	ls := InspectToken(long, TokenSource{Location: "cookie", Opaque: true}, swagger.Settings{})
	require.Len(t, ls, 1)
	assert.NotContains(t, ls[0].Evidence, long)
	assert.Contains(t, ls[0].Evidence, "aa...bb")
}

func newWeakTokenAnalyzer() *WeakTokenAnalyzer { return &WeakTokenAnalyzer{seen: &onceSet{}} }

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
	h.Add("Set-Cookie", "old_session=x1; Max-Age=0")                                          // being cleared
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
