// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/classifier"
	"swazz-engine/internal/output"
	"swazz-engine/internal/swagger"
)

// collectReports subscribes to r, runs fn, and returns every result event as the dashboard
// receives it (ToSSE) and the SARIF report built from them.
func collectReports(t *testing.T, r *Runner, baseURL string, fn func()) (sse []string, sarif string, findings []*classifier.Finding) {
	t.Helper()
	col := classifier.New(nil).NewCollector()
	sub := r.Subscribe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for evt := range sub {
			if res, ok := evt.Data.(*swagger.FuzzResult); ok && evt.Type == EventResult {
				col.Add(res)
				b, err := json.Marshal(ToSSE(res))
				if assert.NoError(t, err) {
					sse = append(sse, string(b))
				}
			}
		}
	}()
	fn()
	r.Close()
	<-done
	findings = col.Findings()
	b, err := json.Marshal(output.ToSARIF(findings, "test", baseURL))
	require.NoError(t, err)
	return sse, string(b), findings
}

// A finding added after sendRequest masked the result (the BOLA and differential phases) is
// masked when the result is broadcast.
func TestBroadcastResult_MasksFindingsAddedAfterSendRequest(t *testing.T) {
	t.Parallel()
	const tok = "s3ss10nX"
	r := New(&swagger.Config{BaseURL: "http://target.test"}, nil)
	r.weakTokens.add([]string{tok})

	sse, sarif, findings := collectReports(t, r, "http://target.test", func() {
		r.BroadcastResult(&swagger.FuzzResult{
			Method: "GET", Endpoint: "/sessions/{id}", ResolvedPath: "/sessions/" + tok, Status: 200,
			Profile: "BOLA", Identity: "Anonymous",
			AnalyzerFindings: []swagger.AnalysisFinding{{
				RuleID:   "swazz/unauthorized-access",
				Level:    "error",
				Message:  "Differential: identity B retrieved entity '" + tok + "'",
				Evidence: "Endpoint: GET /sessions/" + tok + ", ID " + tok + " mined from: GET /sessions",
			}},
		})
	})
	require.Len(t, sse, 1)
	require.NotEmpty(t, findings)
	assert.NotContains(t, sse[0], tok)
	assert.NotContains(t, sarif, tok)
	assert.Contains(t, sse[0], "[REDACTED weak token, 8 chars]")
}

// TestRunner_BOLAFindingsMaskHarvestedWeakTokens runs a scan whose BOLA phase uses a weak session
// id, harvested from a response, as the object id it probes with. The BOLA finding's evidence
// names the id and the path it was put in; neither may reach the stream or a report in clear.
func TestRunner_BOLAFindingsMaskHarvestedWeakTokens(t *testing.T) {
	t.Parallel()
	const sid = "s3ss10nX" // weak: 8 characters
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/sessions" && r.Method == http.MethodPost:
			_ = json.NewEncoder(w).Encode(map[string]any{"sessionId": sid})
		case strings.HasPrefix(r.URL.Path, "/api/sessions/") && r.Method == http.MethodGet:
			// Any caller, signed in or not, reads any session: BOLA / unauthorized access.
			_ = json.NewEncoder(w).Encode(map[string]any{"owner": "alice", "plan": "pro", "active": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	r := New(&swagger.Config{
		BaseURL:       srv.URL,
		Security:      swagger.SecurityConfig{AllowPrivateIPs: true},
		GlobalHeaders: map[string]string{"Authorization": "Bearer user-a-static-credential-0123456789"},
		Settings: swagger.Settings{
			IterationsPerProfile: 3,
			Concurrency:          2,
			TimeoutMs:            5000,
			AnalyzeResponseBody:  true,
			BOLATesting:          true,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom},
		},
		Endpoints: []swagger.EndpointConfig{
			{Path: "/api/sessions", Method: "POST"},
			{Path: "/api/sessions/{id}", Method: "GET"},
		},
	}, nil)

	sse, sarif, findings := collectReports(t, r, srv.URL, func() {
		require.NoError(t, r.Start(context.Background()))
	})

	var weak, bolaFindings int
	for _, f := range findings {
		switch {
		case f.RuleID == "swazz/weak-token":
			weak++
		case strings.Contains(f.RuleID, "bola") || strings.Contains(f.RuleID, "unauthorized"):
			bolaFindings++
		}
	}
	require.Positive(t, weak, "the session id is a weak token")
	require.Positive(t, bolaFindings, "the BOLA phase probed with the harvested id")
	for _, e := range sse {
		assert.NotContains(t, e, sid)
	}
	assert.NotContains(t, sarif, sid)
}
