// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/swagger"
)

// retestTarget records what each request carried and answers with handler.
type retestTarget struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
	handler  func(w http.ResponseWriter, r *http.Request)
}

func newRetestTarget(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) (*retestTarget, *httptest.Server) {
	t.Helper()
	tg := &retestTarget{handler: h}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		tg.mu.Lock()
		tg.requests = append(tg.requests, r)
		tg.bodies = append(tg.bodies, string(b))
		tg.mu.Unlock()
		tg.handler(w, r)
	}))
	t.Cleanup(ts.Close)
	return tg, ts
}

func (tg *retestTarget) last(t *testing.T) (*http.Request, string) {
	t.Helper()
	tg.mu.Lock()
	defer tg.mu.Unlock()
	require.NotEmpty(t, tg.requests, "the target got no request")
	return tg.requests[len(tg.requests)-1], tg.bodies[len(tg.bodies)-1]
}

func retestCfg(base string) *swagger.Config {
	return &swagger.Config{
		BaseURL:       base,
		Settings:      swagger.DefaultSettings(),
		GlobalHeaders: map[string]string{"Authorization": "Bearer fresh-admin"},
		Cookies:       map[string]string{},
		Security:      swagger.SecurityConfig{AllowPrivateIPs: true},
		AuthIdentities: map[string]swagger.AuthIdentity{
			"userB": {Headers: map[string]string{"Authorization": "Bearer fresh-user-b"}},
		},
	}
}

func verdictOf(t *testing.T, out RetestOutcome, rule string) RetestVerdict {
	t.Helper()
	for _, v := range out.Verdicts {
		if v.RuleID == rule {
			return v
		}
	}
	t.Fatalf("no verdict for %s in %+v", rule, out.Verdicts)
	return RetestVerdict{}
}

func TestRetest_ReproducedThenFixed(t *testing.T) {
	fixed := false
	tg, ts := newRetestTarget(t, func(w http.ResponseWriter, r *http.Request) {
		if fixed {
			_, _ = w.Write([]byte(`{"items":[]}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`You have an error in your SQL syntax near '''`))
	})
	req := RetestRequest{
		Method: "POST", Endpoint: "/items", Path: "/items?sort=name%27",
		Payload: json.RawMessage(`{"name":"x' OR 1=1--","tags":["a","b"]}`),
		Headers: map[string]string{
			"Content-Type":  "application/json",
			"Authorization": "Bearer EXPIRED-scan-time-token",
			"X-Trace":       "keep-me",
			"Cookie":        "session=old; theme=dark",
			"Host":          "evil.example",
		},
		RuleIDs: []string{"swazz/sql-error-leak", "swazz/sql-error-leak", ""},
	}

	out := Retest(context.Background(), retestCfg(ts.URL), &http.Client{}, req)
	require.Len(t, out.Verdicts, 1, "duplicate and empty rule IDs are dropped")
	assert.Equal(t, VerdictReproduced, verdictOf(t, out, "swazz/sql-error-leak").Verdict, "%+v", out)
	assert.Equal(t, 500, out.Status)

	sent, body := tg.last(t)
	assert.Equal(t, "POST", sent.Method)
	assert.Equal(t, "/items", sent.URL.Path)
	assert.Equal(t, "name'", sent.URL.Query().Get("sort"), "the query string is sent again")
	assert.JSONEq(t, `{"name":"x' OR 1=1--","tags":["a","b"]}`, body, "the full payload is sent again")
	assert.Equal(t, "Bearer fresh-admin", sent.Header.Get("Authorization"), "current credentials replace the stored, expired ones")
	assert.Equal(t, "keep-me", sent.Header.Get("X-Trace"), "other stored headers are kept")
	assert.NotEqual(t, "evil.example", sent.Host, "transport headers are not replayed")
	c, err := sent.Cookie("theme")
	require.NoError(t, err)
	assert.Equal(t, "dark", c.Value, "non-credential cookies are kept")
	_, err = sent.Cookie("session")
	assert.Error(t, err, "a stored credential cookie is not replayed")

	fixed = true
	out = Retest(context.Background(), retestCfg(ts.URL), &http.Client{}, req)
	assert.Equal(t, VerdictNotReproduced, verdictOf(t, out, "swazz/sql-error-leak").Verdict, "%+v", out)
}

func TestRetest_IdentityCredentials(t *testing.T) {
	tg, ts := newRetestTarget(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"users":[1,2,3]}`))
	})
	for _, tc := range []struct{ identity, wantAuth string }{
		{"User B", "Bearer fresh-user-b"},
		{"userB", "Bearer fresh-user-b"},
		{"", "Bearer fresh-admin"},
		{"User A", "Bearer fresh-admin"},
		{"Anonymous", ""},
	} {
		out := Retest(context.Background(), retestCfg(ts.URL), &http.Client{}, RetestRequest{
			Method: "GET", Endpoint: "/admin/users", Path: "/admin/users", Identity: tc.identity,
			RuleIDs: []string{"swazz/bfla"},
		})
		sent, _ := tg.last(t)
		assert.Equal(t, tc.wantAuth, sent.Header.Get("Authorization"), "identity %q", tc.identity)
		assert.Equal(t, VerdictReproduced, verdictOf(t, out, "swazz/bfla").Verdict, "identity %q still gets 200", tc.identity)
	}

	out := Retest(context.Background(), retestCfg(ts.URL), &http.Client{}, RetestRequest{
		Method: "GET", Path: "/admin/users", Identity: "User Z", RuleIDs: []string{"swazz/bfla"},
	})
	assert.Equal(t, VerdictInconclusive, verdictOf(t, out, "swazz/bfla").Verdict, "an unknown identity cannot be retested")
	assert.Contains(t, verdictOf(t, out, "swazz/bfla").Reason, "User Z")
}

func TestRetest_AccessControlVerdicts(t *testing.T) {
	status, body := 403, `{"error":"forbidden"}`
	_, ts := newRetestTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	run := func() RetestVerdict {
		out := Retest(context.Background(), retestCfg(ts.URL), &http.Client{}, RetestRequest{
			Method: "DELETE", Path: "/users/7", Identity: "User B", RuleIDs: []string{"swazz/bola-idor"},
		})
		return verdictOf(t, out, "swazz/bola-idor")
	}
	assert.Equal(t, VerdictNotReproduced, run().Verdict, "403 means the identity is refused now")

	status, body = 200, `{"error":"Permission denied"}`
	assert.Equal(t, VerdictNotReproduced, run().Verdict, "a 200 refusal is still a refusal")

	status, body = 204, ``
	assert.Equal(t, VerdictReproduced, run().Verdict)

	status, body = 500, `oops`
	assert.Equal(t, VerdictInconclusive, run().Verdict)
}

func TestRetest_RefusedCredentialsAreInconclusiveNotFixed(t *testing.T) {
	_, ts := newRetestTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	out := Retest(context.Background(), retestCfg(ts.URL), &http.Client{}, RetestRequest{
		Method: "GET", Path: "/items", RuleIDs: []string{"swazz/sql-error-leak", "swazz/no-rate-limit"},
	})
	for _, v := range out.Verdicts {
		assert.Equal(t, VerdictInconclusive, v.Verdict, "%s: a refused request proves nothing: %+v", v.RuleID, v)
	}
}

func TestRetest_GoneResourceIsNotAFix(t *testing.T) {
	_, ts := newRetestTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	out := Retest(context.Background(), retestCfg(ts.URL), &http.Client{}, RetestRequest{
		Method: "GET", Path: "/items/9", RuleIDs: []string{"swazz/sql-error-leak", "swazz/bola-idor"},
	})
	assert.Equal(t, VerdictInconclusive, verdictOf(t, out, "swazz/sql-error-leak").Verdict)
	assert.Equal(t, VerdictNotReproduced, verdictOf(t, out, "swazz/bola-idor").Verdict, "for access control, 404 is a refusal")
}

func TestRetest_PhaseRulesAreNotRetestable(t *testing.T) {
	_, ts := newRetestTarget(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	})
	out := Retest(context.Background(), retestCfg(ts.URL), &http.Client{}, RetestRequest{
		Method: "GET", Path: "/search", RuleIDs: []string{"swazz/time-based-sqli", "swazz/oob-interaction", "swazz/no-rate-limit"},
	})
	for _, v := range out.Verdicts {
		assert.Equal(t, VerdictNotRetestable, v.Verdict, "%+v", v)
	}
}

func TestRetest_RejectsWhatItCannotSend(t *testing.T) {
	_, ts := newRetestTarget(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("nothing may be sent, got %s %s", r.Method, r.URL)
	})
	for _, req := range []RetestRequest{
		{Method: "CALL", Path: "/tool", RuleIDs: []string{"swazz/mcp-secret-leak"}},
		{Method: "GET", Path: "https://evil.example/x", RuleIDs: []string{"swazz/sql-error-leak"}},
		{Method: "GET", Path: "//evil.example/x", RuleIDs: []string{"swazz/sql-error-leak"}},
		{Method: "GET", Path: "relative", RuleIDs: []string{"swazz/sql-error-leak"}},
		{Method: "POST", Path: "/x", Payload: json.RawMessage(`{bad`), RuleIDs: []string{"swazz/sql-error-leak"}},
	} {
		out := Retest(context.Background(), retestCfg(ts.URL), &http.Client{}, req)
		require.Len(t, out.Verdicts, 1)
		assert.Contains(t, []string{VerdictNotRetestable, VerdictInconclusive}, out.Verdicts[0].Verdict, "%+v", req)
		assert.Zero(t, out.Status)
	}
}

func TestRetest_SendsOnlyOneRequest(t *testing.T) {
	tg, ts := newRetestTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"abc","url":"/uploads/abc.svg"}`))
	})
	cfg := retestCfg(ts.URL)
	on := true
	cfg.Settings.EnableUploadFollowUp = &on
	cfg.Settings.EnableAutoChaining = &on
	_ = Retest(context.Background(), cfg, &http.Client{}, RetestRequest{
		Method: "POST", Path: "/upload", Payload: json.RawMessage(`{"file":"x"}`), RuleIDs: []string{"swazz/sensitive-data-leak"},
	})
	tg.mu.Lock()
	defer tg.mu.Unlock()
	assert.Len(t, tg.requests, 1, "a retest sends one request: no follow-up or chaining")
	assert.True(t, *cfg.Settings.EnableUploadFollowUp, "the caller's config is not changed")
}

func TestReplayPayload(t *testing.T) {
	raw, omitted := replayPayload(map[string]any{"a": 1}, false)
	assert.Nil(t, raw, "no finding, no replay payload")
	assert.False(t, omitted)

	raw, omitted = replayPayload(nil, true)
	assert.Nil(t, raw)
	assert.False(t, omitted, "no body is nothing to omit")
	var nilMap map[string]any
	_, omitted = replayPayload(nilMap, true)
	assert.False(t, omitted)

	raw, omitted = replayPayload([]byte("binary"), true)
	assert.Nil(t, raw)
	assert.True(t, omitted, "a binary body cannot be replayed, and the dashboard is told so")

	raw, omitted = replayPayload(map[string]any{"a": 1}, true)
	assert.JSONEq(t, `{"a":1}`, string(raw))
	assert.False(t, omitted)

	raw, omitted = replayPayload(strings.Repeat("x", swagger.MaxReplayPayloadBytes), true)
	assert.Nil(t, raw)
	assert.True(t, omitted, "over the cap")
}

// The SSE result carries the body, not the query the result's Payload falls back to.
func TestReplayPayload_IsTheBodyNotTheQuery(t *testing.T) {
	_, ts := newRetestTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`You have an error in your SQL syntax`))
	})
	r := New(retestCfg(ts.URL), &http.Client{})
	defer r.Close()

	res := r.ExecuteRequest(context.Background(), ts.URL, "/q", "/q", "GET", nil, nil, nil,
		swagger.ProfileMalicious, map[string]any{"id": "1'"}, nil, "")
	require.NotEmpty(t, res.AnalyzerFindings)
	sse := ToSSE(res)
	assert.Nil(t, sse.ReplayPayload, "a GET with only a query has no body to replay")
	assert.False(t, sse.ReplayPayloadOmitted)

	res = r.ExecuteRequest(context.Background(), ts.URL, "/q", "/q", "POST", nil, nil, map[string]any{"name": "x'"},
		swagger.ProfileMalicious, map[string]any{"id": "1"}, nil, "application/json")
	require.NotEmpty(t, res.AnalyzerFindings)
	sse = ToSSE(res)
	assert.JSONEq(t, `{"name":"x'"}`, string(sse.ReplayPayload))
}
