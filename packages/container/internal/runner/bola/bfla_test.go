// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package bola

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/swagger"
)

// bflaServer answers like an API whose function-level authorization is broken: every caller
// gets the same response, except where the body itself says the request was refused.
func bflaServer(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/users", "/users/export", "/reports":
			_, _ = w.Write([]byte(`{"users":[{"id":1,"name":"alice"},{"id":2,"name":"bob"}]}`))
		case "/admin/flags":
			// 200, but the body is a refusal.
			_, _ = w.Write([]byte(`{"error":"Forbidden: insufficient privileges"}`))
		case "/admin/spa":
			// A single-page app's catch-all: any path gets the index page.
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body><div id=root></div></body></html>"))
		case "/admin/rotate":
			// Answers with something different from the baseline each time.
			_, _ = w.Write([]byte(`{"rotated":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func bflaCandidate(method, path, body string) *swagger.FuzzResult {
	return &swagger.FuzzResult{
		Endpoint:       path,
		ResolvedPath:   path,
		Method:         method,
		Profile:        swagger.ProfileRandom,
		Status:         200,
		ResponseBody:   body,
		RequestHeaders: map[string]string{"Authorization": "Bearer admin"},
	}
}

const usersBody = `{"users":[{"id":1,"name":"alice"},{"id":2,"name":"bob"}]}`

func runBFLA(t *testing.T, cfg *swagger.Config, ts *httptest.Server, cands ...*swagger.FuzzResult) (findings map[string]swagger.AnalysisFinding, probes []*swagger.FuzzResult) {
	t.Helper()
	cfg.BaseURL = ts.URL
	if cfg.Settings.Concurrency == 0 {
		cfg.Settings = swagger.DefaultSettings()
	}
	for _, c := range cands {
		cfg.Endpoints = append(cfg.Endpoints, swagger.EndpointConfig{Path: c.Endpoint, Method: c.Method})
	}
	mock := &recordingContext{mockRunnerContext: NewMock(cfg, ts.Client())}
	d := NewDetector(mock)
	d.denyRules = d.compileDenyRules()
	ids := map[string]map[string]string{}
	for name := range cfg.AuthIdentities {
		ids[name] = map[string]string{"Authorization": "Bearer " + name}
	}
	results := d.replayCandidates(context.Background(), cands, ids, nil)
	findings = map[string]swagger.AnalysisFinding{}
	for _, r := range results {
		for _, f := range r.AnalyzerFindings {
			findings[r.Identity+" "+r.Method+" "+r.ResolvedPath] = f
		}
	}
	return findings, mock.broadcast
}

// recordingContext keeps every broadcast probe, found or not.
type recordingContext struct {
	*mockRunnerContext
	mu        sync.Mutex
	broadcast []*swagger.FuzzResult
}

func (r *recordingContext) BroadcastResult(res *swagger.FuzzResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.broadcast = append(r.broadcast, res)
}

func TestBFLA_DenyRuleIsCertainEvenWhenResponseDiffers(t *testing.T) {
	ts := bflaServer(t)
	cfg := &swagger.Config{AuthIdentities: map[string]swagger.AuthIdentity{
		"userB": {Role: "user", Deny: []string{"POST /admin/**"}},
	}}
	findings, _ := runBFLA(t, cfg, ts, bflaCandidate("POST", "/admin/rotate", `{"rotated":true,"next":"2026-12-07T00:00:00Z","by":"admin"}`))

	f, ok := findings["User B POST /admin/rotate"]
	require.True(t, ok, "a 2xx on a denied function is BFLA whatever the body: %v", findings)
	assert.Equal(t, "swazz/bfla", f.RuleID)
	assert.Equal(t, "error", f.Level)
	assert.Contains(t, f.Evidence, "deny rule POST /admin/**")
	assert.Contains(t, f.Evidence, "User B (role user)")
}

func TestBFLA_LowerRoleOnPrivilegedFunctionIsWarning(t *testing.T) {
	ts := bflaServer(t)
	cfg := &swagger.Config{AuthIdentities: map[string]swagger.AuthIdentity{"userB": {Role: "user"}}}
	findings, _ := runBFLA(t, cfg, ts, bflaCandidate("GET", "/admin/users", usersBody))

	f, ok := findings["User B GET /admin/users"]
	require.True(t, ok, "%v", findings)
	assert.Equal(t, "swazz/bfla", f.RuleID, "BFLA replaces the tenant-isolation finding for a privileged function")
	assert.Equal(t, "warning", f.Level)
	assert.Contains(t, f.Evidence, "privileged path /admin/users")
}

func TestBFLA_TagAndOperationIDMarkPrivilegedFunctions(t *testing.T) {
	ts := bflaServer(t)
	cfg := &swagger.Config{AuthIdentities: map[string]swagger.AuthIdentity{"userB": {Role: "viewer"}}}
	cfg.Settings = swagger.DefaultSettings()
	cfg.Settings.PrimaryIdentityRole = "admin"
	cfg.Endpoints = []swagger.EndpointConfig{
		{Path: "/users/export", Method: "GET", OperationID: "adminExportUsers"},
		{Path: "/reports", Method: "GET", Tags: []string{"Management"}},
	}
	cfg.BaseURL = ts.URL
	d := NewDetector(NewMock(cfg, ts.Client()))
	d.denyRules = d.compileDenyRules()
	results := d.replayCandidates(context.Background(),
		[]*swagger.FuzzResult{bflaCandidate("GET", "/users/export", usersBody), bflaCandidate("GET", "/reports", usersBody)},
		map[string]map[string]string{"userB": {"Authorization": "Bearer b"}}, nil)

	reasons := map[string]string{}
	for _, r := range results {
		for _, f := range r.AnalyzerFindings {
			if f.RuleID == "swazz/bfla" {
				reasons[r.ResolvedPath] = f.Evidence
			}
		}
	}
	assert.Contains(t, reasons["/users/export"], "operationId adminExportUsers")
	assert.Contains(t, reasons["/reports"], "tag Management")
}

func TestBFLA_SameRankIsLeftToBOLA(t *testing.T) {
	ts := bflaServer(t)
	cfg := &swagger.Config{AuthIdentities: map[string]swagger.AuthIdentity{"userB": {Role: "admin"}}}
	cfg.Settings = swagger.DefaultSettings()
	cfg.Settings.PrimaryIdentityRole = "admin"
	findings, _ := runBFLA(t, cfg, ts, bflaCandidate("GET", "/admin/users", usersBody))

	f, ok := findings["User B GET /admin/users"]
	require.True(t, ok)
	assert.Equal(t, "swazz/tenant-isolation-bypass", f.RuleID, "two admins reaching an admin function is not BFLA")
}

func TestBFLA_NoRoleKeepsTheOldBehaviour(t *testing.T) {
	ts := bflaServer(t)
	cfg := &swagger.Config{AuthIdentities: map[string]swagger.AuthIdentity{"userB": {}}}
	findings, _ := runBFLA(t, cfg, ts, bflaCandidate("GET", "/admin/users", usersBody))
	assert.Equal(t, "swazz/tenant-isolation-bypass", findings["User B GET /admin/users"].RuleID)
}

func TestBFLA_RefusalBodyIsNotAFinding(t *testing.T) {
	ts := bflaServer(t)
	cfg := &swagger.Config{AuthIdentities: map[string]swagger.AuthIdentity{
		"userB": {Role: "user", Deny: []string{"/admin/**"}},
	}}
	findings, _ := runBFLA(t, cfg, ts, bflaCandidate("GET", "/admin/flags", `{"flags":{"beta":true}}`))
	for k, f := range findings {
		if f.RuleID == "swazz/bfla" {
			t.Fatalf("a 200 whose body is a refusal must not be BFLA: %s %+v", k, f)
		}
	}
}

func TestBFLA_EveryProbeNamesItsIdentity(t *testing.T) {
	ts := bflaServer(t)
	cfg := &swagger.Config{AuthIdentities: map[string]swagger.AuthIdentity{"userB": {Role: "user"}}}
	// No finding is expected here (the server returns 404 to everyone), yet the probes must
	// still say who sent them, or the dashboard shows User B's requests as User A's.
	_, probes := runBFLA(t, cfg, ts, bflaCandidate("GET", "/missing", `{}`))
	seen := map[string]bool{}
	for _, p := range probes {
		seen[p.Identity] = true
	}
	assert.True(t, seen["User B"], "identity probe must carry its identity: %v", seen)
	assert.True(t, seen["Anonymous"], "anonymous probe must carry its identity: %v", seen)
	assert.False(t, seen[""], "no probe may be left unnamed")
}

func TestLooksLikeAuthError(t *testing.T) {
	for _, body := range []string{`{"error":"Forbidden"}`, `Access denied`, `{"message":"not authorized"}`, `{"detail":"Insufficient permissions"}`} {
		assert.True(t, looksLikeAuthError([]byte(body)), body)
	}
	for _, body := range []string{`{"users":[]}`, `{"forbiddenWords":["x"]}`, ``} {
		assert.False(t, looksLikeAuthError([]byte(body)), body)
	}
}

func TestBFLA_SPAFallbackPageIsNotAFinding(t *testing.T) {
	ts := bflaServer(t)
	cfg := &swagger.Config{AuthIdentities: map[string]swagger.AuthIdentity{
		"userB": {Role: "user", Deny: []string{"/admin/**"}},
	}}
	findings, _ := runBFLA(t, cfg, ts, bflaCandidate("GET", "/admin/spa", `{"settings":{"beta":true}}`))
	for k, f := range findings {
		if f.RuleID == "swazz/bfla" {
			t.Fatalf("an HTML catch-all page where the main credentials got JSON must not be BFLA: %s %+v", k, f)
		}
	}
	assert.True(t, isSPAFallback([]byte(`{"a":1}`), []byte("  <html><body/></html>")))
	assert.False(t, isSPAFallback([]byte("<!doctype html><p>admin</p>"), []byte("<!doctype html><p>admin</p>")), "an HTML function answering HTML is compared as usual")
}
