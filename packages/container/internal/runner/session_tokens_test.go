// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/classifier"
	"swazz-engine/internal/output"
	"swazz-engine/internal/swagger"
)

func testJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]any{"alg": "HS256", "typ": "JWT"}) + "." + enc(claims) + ".dGVzdC1zaWduYXR1cmUtdGVzdA"
}

// TestRunner_WeakTokenAndDeprecatedAPIReachReports runs a scan against a target that issues weak
// tokens and still serves a deprecated operation, and checks the findings come out of the JSON
// and SARIF reports once each, with their OWASP category, and that no weak token is in clear in
// any report (JSON, SARIF, HTML, Markdown, JUnit) or in the SSE stream the dashboard gets.
func TestRunner_WeakTokenAndDeprecatedAPIReachReports(t *testing.T) {
	now := time.Now().Unix()
	loginJWT := testJWT(t, map[string]any{"sub": "u1"})                                      // no exp
	sessionJWT := testJWT(t, map[string]any{"sub": "u1", "iat": now, "exp": now + 30*86400}) // 30 days
	staticJWT := testJWT(t, map[string]any{"sub": "ci-bot"})                                 // no exp, from the config
	const cookieSID = "zq/7x9k"                                                              // weak, from the auth sequence
	const bigSessionID = "1234567890123456789"                                               // 19 digits, under 64 bits
	const ndjsonSID = "ab/cd12"                                                              // weak, in an NDJSON body
	var v1Hits, meHits atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/auth/login" && r.Method == http.MethodPost:
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: cookieSID, Path: "/"})
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": loginJWT, "token_type": "Bearer"})
		case r.URL.Path == "/api/session" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"id_token": sessionJWT, "session_token": "a1b2c3"})
		case r.URL.Path == "/me":
			meHits.Add(1)
			// Echoes the session cookie in a field no token check reads, JSON-escaped, and in a
			// header URL-escaped: only the run's set of weak tokens can mask it.
			w.Header().Set("X-Next", "/cb?sid="+url.QueryEscape(cookieSID)+"#access_token="+url.PathEscape(cookieSID))
			_, _ = w.Write([]byte(`{"greeting":"hi ` + strings.ReplaceAll(cookieSID, "/", `\/`) + `"}`))
		case r.URL.Path == "/api/big" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"sessionId":` + bigSessionID + `}`)) // past 2^53: decoding rounds it
		case r.URL.Path == "/api/ndjson":
			// Trailing data: the executor keeps the body as a string, escapes and all.
			_, _ = w.Write([]byte(`{"sid":"` + strings.ReplaceAll(ndjsonSID, "/", `\/`) + `"}` + "\n" + `{"x":1}` + "\n"))
		case r.URL.Path == "/v1/users":
			v1Hits.Add(1)
			_, _ = w.Write([]byte(`[{"id":1}]`))
		case r.URL.Path == "/v2/users":
			_, _ = w.Write([]byte(`[{"id":1}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := &swagger.Config{
		BaseURL:       srv.URL,
		Security:      swagger.SecurityConfig{AllowPrivateIPs: true},
		GlobalHeaders: map[string]string{"X-Static-Token": staticJWT, "X-Api-Key": "short1"},
		Cookies:       map[string]string{"legacy_session": "1234"},
		AuthSequence: []swagger.AuthStep{{
			Method:      http.MethodPost,
			URL:         "/auth/login",
			Body:        map[string]any{"username": "u", "password": "p"},
			ExtractJSON: map[string]string{"access_token": "Authorization"},
		}},
		Settings: swagger.Settings{
			IterationsPerProfile: 4,
			Concurrency:          2,
			TimeoutMs:            5000,
			AnalyzeResponseBody:  true,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom, swagger.ProfileMalicious},
		},
		Endpoints: []swagger.EndpointConfig{
			{Path: "/v1/users", Method: "GET", Deprecated: true},
			{Path: "/me", Method: "GET"},
			{Path: "/api/big", Method: "POST"},
			{Path: "/api/ndjson", Method: "GET"},
			{Path: "/v2/users", Method: "GET"},
			{Path: "/api/session", Method: "POST", Schema: swagger.SchemaProperty{
				Type:       "object",
				Properties: map[string]*swagger.SchemaProperty{"device": {Type: "string"}},
			}},
		},
	}

	r := New(cfg, nil)
	defer r.Close()
	require.NoError(t, r.RunAuthSequence(context.Background()))

	col := classifier.New(nil).NewCollector()
	sub := r.Subscribe()
	done := make(chan struct{})
	var sse []string // each result as the dashboard receives it
	go func() {
		defer close(done)
		for evt := range sub {
			if evt.Type == EventResult {
				if res, ok := evt.Data.(*swagger.FuzzResult); ok {
					col.Add(res)
					b, err := json.Marshal(ToSSE(res))
					if assert.NoError(t, err) {
						sse = append(sse, string(b))
					}
				}
			}
		}
	}()
	require.NoError(t, r.Start(context.Background()))
	r.Close()
	<-done
	require.Greater(t, v1Hits.Load(), int64(1), "the deprecated operation is fuzzed more than once")

	findings := col.Findings()
	var weak, deprecated []*classifier.Finding
	for _, f := range findings {
		switch f.RuleID {
		case "swazz/weak-token":
			weak = append(weak, f)
		case "swazz/deprecated-api-leak":
			deprecated = append(deprecated, f)
		}
	}

	// One deprecated-api-leak, on the deprecated operation only.
	require.Len(t, deprecated, 1)
	d := deprecated[0]
	assert.Equal(t, "GET", d.Method)
	assert.Equal(t, "/v1/users", d.Endpoint)
	assert.Equal(t, classifier.SeverityNote, d.Level)
	assert.Contains(t, d.OWASPAPICategory, "API9:2023 Improper Assets Management")
	assert.Contains(t, d.Error, "deprecated: true")

	// weak-token: where each came from, and that nothing else was reported.
	got := map[string]string{} // evidence location -> CWE
	for _, f := range weak {
		assert.Contains(t, f.OWASPAPICategory, "API2:2023 Broken Authentication", f.Error)
		assert.Contains(t, f.OWASPCategory, "A07:2025 Authentication Failures", f.Error)
		require.Len(t, f.CWEIDs, 1, f.Error)
		loc := strings.TrimPrefix(strings.SplitN(f.Error, " | ", 2)[0], "Location: ")
		got[loc] = f.CWEIDs[0]
	}
	assert.Equal(t, map[string]string{
		`auth_sequence global header "Authorization" (from POST /auth/login)`: "CWE-613", // JWT without exp
		`auth_sequence cookie "sid" (from POST /auth/login)`:                  "CWE-331", // sid=zq/7x9k
		`response body field "sessionId"`:                                     "CWE-331", // 19 digit id
		`response body field "sid"`:                                           "CWE-331", // NDJSON ab/cd12
		`scan configuration global header "X-Static-Token"`:                   "CWE-613", // static JWT without exp
		`response body field "id_token"`:                                      "CWE-613", // 30 day JWT
		`response body field "session_token"`:                                 "CWE-331", // a1b2c3
	}, got, "the static opaque X-Api-Key and legacy_session cookie are not held to the entropy checks")
	for _, f := range weak {
		if strings.HasPrefix(f.Error, "Location: auth_sequence") || strings.HasPrefix(f.Error, "Location: scan configuration") {
			assert.Equal(t, swagger.FuzzingProfile("SESSION"), f.Profile)
			assert.Nil(t, f.ResponseBody, "a session result carries no response body")
		}
	}

	// The finding on /api/session keeps its response body, with the tokens masked in it.
	var sessionBody string
	for _, f := range weak {
		if f.Endpoint == "/api/session" {
			b, err := json.Marshal(f.ResponseBody)
			require.NoError(t, err)
			sessionBody = string(b)
		}
	}
	assert.Contains(t, sessionBody, "[REDACTED weak JWT ey...", "the body stays, the JWT is masked")
	assert.Contains(t, sessionBody, "[REDACTED weak token, 6 chars]")
	assert.Equal(t, "response_body", sourceOf(weak, `response body field "id_token"`))

	// Every weak value of the run, in every form a result can spell it: as is, JSON-escaped,
	// URL-escaped, and the 19-digit id as float64 decoding rounds it.
	secrets := map[string]string{
		staticJWT: "staticJWT", loginJWT: "loginJWT", sessionJWT: "sessionJWT", "a1b2c3": "session_token",
		cookieSID: "sid cookie", `zq\/7x9k`: "sid cookie JSON-escaped", url.QueryEscape(cookieSID): "sid cookie URL-escaped",
		bigSessionID: "19 digit id", "1234567890123456800": "19 digit id rounded", "1.2345678901234568e+18": "19 digit id as float",
		ndjsonSID: "NDJSON sid", `ab\/cd12`: "NDJSON sid JSON-escaped",
	}

	// The reports carry the findings, with every weak token masked.
	js, err := json.Marshal(output.ToJSON(findings, nil, "test"))
	require.NoError(t, err)
	sarif, err := json.Marshal(output.ToSARIF(findings, "test", srv.URL))
	require.NoError(t, err)
	reports := map[string]string{
		"json":     string(js),
		"sarif":    string(sarif),
		"html":     output.ToHTML(findings, nil),
		"markdown": string(output.ToMarkdown(findings, nil, "test")),
		"junit":    string(output.ToJUnit(findings, nil)),
	}
	for name, report := range reports {
		if name != "html" { // the HTML report shows rule titles, not IDs
			assert.Contains(t, report, "swazz/weak-token", name)
			assert.Contains(t, report, "swazz/deprecated-api-leak", name)
		}
		if name != "junit" { // JUnit carries no response bodies
			assert.Contains(t, report, "REDACTED weak", "%s report shows the masked body", name)
		}
		for tok, label := range secrets {
			assert.NotContains(t, report, tok, "%s report holds %s", name, label)
			// Nor any of a JWT's segments (the HTML report cuts long values).
			if strings.Count(tok, ".") == 2 {
				for _, seg := range strings.Split(tok, ".")[:2] {
					assert.NotContains(t, report, seg, "%s report holds a segment of %s", name, label)
				}
			}
		}
	}
	// The stream holds none either, request headers included: the session the scan sends is
	// weak here, so it is masked in every result that carries it (the requests still send it).
	require.NotEmpty(t, sse)
	var sawMe, sawNDJSON bool
	for _, evt := range sse {
		for tok, label := range secrets {
			assert.NotContains(t, evt, tok, "SSE event holds %s", label)
		}
		sawMe = sawMe || strings.Contains(evt, `"endpoint":"/me"`)
		sawNDJSON = sawNDJSON || strings.Contains(evt, `"endpoint":"/api/ndjson"`)
	}
	assert.True(t, sawMe && sawNDJSON, "the echo and NDJSON endpoints were fuzzed")
	assert.Positive(t, meHits.Load())
	assert.Contains(t, string(js), "API2:2023 Broken Authentication")
	assert.Contains(t, string(js), "API9:2023 Improper Assets Management")

	var sr struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID               string            `json:"id"`
						ShortDescription map[string]string `json:"shortDescription"`
						Properties       map[string]any    `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	require.NoError(t, json.Unmarshal(sarif, &sr))
	rules := map[string]string{}
	for _, rule := range sr.Runs[0].Tool.Driver.Rules {
		rules[rule.ID] = rule.ShortDescription["text"] + " / CWE-" + rule.Properties["cwe"].(string)
	}
	assert.Contains(t, rules["swazz/weak-token"], "Weak session token")
	assert.Contains(t, rules["swazz/weak-token"], "CWE-613")
	assert.Contains(t, rules["swazz/deprecated-api-leak"], "deprecated in the OpenAPI spec")
}

func sourceOf(fs []*classifier.Finding, location string) string {
	for _, f := range fs {
		if strings.HasPrefix(f.Error, "Location: "+location) {
			return f.Source
		}
	}
	return ""
}

func TestRunner_SessionCredentialsNeedResponseAnalysis(t *testing.T) {
	t.Parallel()
	r := New(&swagger.Config{
		GlobalHeaders: map[string]string{"Authorization": "Bearer " + testJWT(t, map[string]any{"sub": "1"})},
	}, nil)
	defer r.Close()
	sub := r.Subscribe()
	r.inspectSessionCredentials() // AnalyzeResponseBody is off
	r.configMu.Lock()
	r.config.Settings.AnalyzeResponseBody = true
	r.configMu.Unlock()
	r.inspectSessionCredentials()
	var results []*swagger.FuzzResult
	deadline := time.After(2 * time.Second)
collect:
	for {
		select {
		case evt := <-sub:
			if res, ok := evt.Data.(*swagger.FuzzResult); ok && evt.Type == EventResult {
				results = append(results, res)
			}
		case <-deadline:
			break collect
		}
	}
	require.Len(t, results, 1, "only the inspection with response analysis on reports")
	require.Len(t, results[0].AnalyzerFindings, 1)
	assert.Equal(t, "CONFIG", results[0].Method)
	assert.Equal(t, "(scan-configuration)", results[0].Endpoint)
}
