// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/config"
	"swazz-engine/internal/swagger"
)

func TestManager_DefaultSettingsDetectSQLErrorLeak(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("ORA-00933: SQL command not properly ended"))
	}))
	defer srv.Close()

	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{AllowPrivateIPs: true})
	res, err := mgr.StartScan(context.Background(), ScanStartRequest{
		TargetURL: srv.URL,
		Endpoints: []swagger.EndpointConfig{
			{
				Method: "GET",
				Path:   "/items",
				QueryParams: map[string]*swagger.SchemaProperty{
					"id": {Type: "string"},
				},
			},
		},
		Iterations: 1,
		Profiles:   []string{"RANDOM"},
	})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		st, stErr := mgr.GetStatus(context.Background(), res.RunID)
		return stErr == nil && st.Status != "running"
	}, 15*time.Second, 25*time.Millisecond)

	findings, total, err := store.ListFindings(context.Background(), res.RunID, "", "", "", 50, 0)
	require.NoError(t, err)
	require.GreaterOrEqual(t, total, 1)

	foundSQL := false
	for _, f := range findings {
		if f.RuleID == "swazz/sql-error-leak" {
			foundSQL = true
			break
		}
	}
	assert.True(t, foundSQL, "expected swazz/sql-error-leak finding when settings are omitted")
}

func TestManager_ConfigPathSettingsReachRunner(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "custom-settings.json")
	cfgB, err := json.Marshal(map[string]any{
		"base_url": srv.URL,
		"endpoint_definitions": []map[string]any{
			{"method": "GET", "path": "/ping"},
		},
		"settings": map[string]any{
			"timeout_ms":       4321,
			"rate_limit_check": true,
		},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgPath, cfgB, 0600))

	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{AllowPrivateIPs: true})
	res, err := mgr.StartScan(context.Background(), ScanStartRequest{
		ConfigPath: cfgPath,
		Iterations: 1,
		Profiles:   []string{"RANDOM"},
	})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		st, stErr := mgr.GetStatus(context.Background(), res.RunID)
		return stErr == nil && st.Status != "running"
	}, 15*time.Second, 25*time.Millisecond)

	run, err := store.GetRun(context.Background(), res.RunID)
	require.NoError(t, err)
	assert.Equal(t, "completed", run.Status)
}

func TestManager_ReLoginUpdatesScrubberBeforeSQLiteWrite(t *testing.T) {
	const freshToken = "relogin-secret-tok-999"
	var loginCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			n := loginCalls.Add(1)
			tok := "initial-secret-tok-111"
			if n >= 2 {
				tok = freshToken
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"` + tok + `"}`))
			return
		}
		auth := r.Header.Get("Authorization")
		if loginCalls.Load() == 1 && strings.Contains(auth, "initial-secret-tok-111") {
			// Force re-login on first API call.
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("session expired"))
			return
		}
		// Echo the fresh token in a 500 error body so it is persisted as an anomaly exchange.
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("ORA-00933: SQL command not properly ended; token=" + freshToken))
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "relogin.json")
	cfgB, err := json.Marshal(map[string]any{
		"base_url": srv.URL,
		"endpoint_definitions": []map[string]any{
			{"method": "GET", "path": "/api/orders"},
		},
		"auth_sequence": []map[string]any{
			{
				"method": "POST",
				"url":    "/auth/login",
				"extract_variables": map[string]string{
					"token": "auth_tok",
				},
				"set_headers": map[string]string{
					"Authorization": "Bearer {{auth_tok}}",
				},
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgPath, cfgB, 0600))

	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{AllowPrivateIPs: true})
	res, err := mgr.StartScan(context.Background(), ScanStartRequest{
		ConfigPath:     cfgPath,
		Iterations:     1,
		Profiles:       []string{"RANDOM"},
		StoreExchanges: "all",
	})
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		st, stErr := mgr.GetStatus(context.Background(), res.RunID)
		return stErr == nil && st.Status != "running"
	}, 15*time.Second, 25*time.Millisecond)

	assert.GreaterOrEqual(t, loginCalls.Load(), int32(2), "expected re-login to execute during scan")

	findings, _, err := store.ListFindings(context.Background(), res.RunID, "", "", "", 50, 0)
	require.NoError(t, err)
	for _, f := range findings {
		assert.NotContains(t, f.EvidencePreview, freshToken)
		det, detErr := store.GetFinding(context.Background(), f.ID, 16384)
		require.NoError(t, detErr)
		assert.NotContains(t, det.ResponseBody, freshToken)
		assert.NotContains(t, det.ErrorText, freshToken)
	}

	exs, _, err := store.QueryExchanges(context.Background(), res.RunID, 0, 0, 0, "", "", false, 50, 0)
	require.NoError(t, err)
	for _, ex := range exs {
		det, detErr := store.GetExchange(context.Background(), ex.ID, 16384)
		require.NoError(t, detErr)
		assert.NotContains(t, det.ResponseBody, freshToken)
	}
}

func TestScrubBeforeTruncate_And_InvalidURLFailClosed(t *testing.T) {
	sc := NewSecretScrubber()
	sc.AddFromCliConfig(&config.CliConfig{
		BaseURL: "https://alice:my-parseable-secret@api.example.com/v1",
	}, nil)

	assert.Equal(t, "[redacted-invalid-url]", SanitizeURL("https://alice:my-unparseable-secret@bad host/api"))
	assert.Equal(t, "[REDACTED]", sc.Scrub("my-parseable-secret"))
	// Fail-closed: unparseable URL does not guess secrets via string heuristics.
	assert.Equal(t, "my-unparseable-secret", sc.Scrub("my-unparseable-secret"))

	longErr := strings.Repeat("x", 290) + "my-parseable-secret"
	scrubbedThenTruncated := EvidencePreview(sc.Scrub(longErr), 300)
	assert.NotContains(t, scrubbedThenTruncated, "my-parseable")
	assert.LessOrEqual(t, len([]rune(scrubbedThenTruncated)), 300)
}

func TestManager_RejectsMalformedURLsFailClosed(t *testing.T) {
	malformedURLs := []string{
		"http://svc:CANARY/pw@api.example.test",
		"http://u:a@SECRET%zz@host/",
		"http://host/%zz?token=SECRET",
		"http://host:x/?token=SECRET",
	}

	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{AllowPrivateIPs: true})
	tools := NewToolRegistry(mgr, store)

	assertNoLeak := func(t *testing.T, res ToolCallResult, badURL string) {
		t.Helper()
		assert.True(t, res.IsError)
		require.NotEmpty(t, res.Content)
		txt := res.Content[0].Text
		assert.Contains(t, txt, "invalid URL in ")
		assert.NotContains(t, txt, "CANARY")
		assert.NotContains(t, txt, "SECRET")
		assert.NotContains(t, txt, badURL)
	}

	for _, bad := range malformedURLs {
		// 1. target_url
		args1, _ := json.Marshal(map[string]any{
			"target_url": bad,
			"endpoints":  []map[string]any{{"method": "GET", "path": "/ok"}},
		})
		assertNoLeak(t, tools.Call(context.Background(), "swazz_scan_start", args1), bad)

		// 2. swagger_url
		args2, _ := json.Marshal(map[string]any{
			"swagger_url": bad,
		})
		assertNoLeak(t, tools.Call(context.Background(), "swazz_scan_start", args2), bad)

		// 3. config_path (base_url, swagger_urls, auth_sequence.url)
		for _, cfgMap := range []map[string]any{
			{
				"base_url":             bad,
				"endpoint_definitions": []map[string]any{{"method": "GET", "path": "/ok"}},
			},
			{
				"swagger_urls": []string{bad},
			},
			{
				"base_url":             "http://127.0.0.1:8080",
				"endpoint_definitions": []map[string]any{{"method": "GET", "path": "/ok"}},
				"auth_sequence":        []map[string]any{{"method": "POST", "url": bad}},
			},
		} {
			cfgPath := filepath.Join(t.TempDir(), "bad.json")
			b, mErr := json.Marshal(cfgMap)
			require.NoError(t, mErr)
			require.NoError(t, os.WriteFile(cfgPath, b, 0600))
			args3, _ := json.Marshal(map[string]any{"config_path": cfgPath})
			assertNoLeak(t, tools.Call(context.Background(), "swazz_scan_start", args3), bad)
		}
	}

	runs, total, err := store.ListRuns(context.Background(), "", 50, 0)
	require.NoError(t, err)
	assert.Equal(t, 0, total)
	assert.Empty(t, runs)
}

func TestManager_RejectsMalformedMCPServerURLFailClosed(t *testing.T) {
	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{AllowPrivateIPs: true})
	tools := NewToolRegistry(mgr, store)

	cfgPath := filepath.Join(t.TempDir(), "mcp-bad-url.json")
	cfgBytes, err := json.Marshal(map[string]any{
		"mcp_server": map[string]any{
			"type": "http",
			"url":  "http://svc:SECRET/pw@h",
		},
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgPath, cfgBytes, 0600))

	args, err := json.Marshal(map[string]any{"config_path": cfgPath})
	require.NoError(t, err)

	res := tools.Call(context.Background(), "swazz_scan_start", args)
	assert.True(t, res.IsError)
	require.NotEmpty(t, res.Content)
	assert.Contains(t, res.Content[0].Text, "invalid URL in mcp_server.url")
	assert.NotContains(t, res.Content[0].Text, "SECRET")

	runs, total, err := store.ListRuns(context.Background(), "", 50, 0)
	require.NoError(t, err)
	assert.Equal(t, 0, total)
	assert.Empty(t, runs)
}

func TestGuidanceEndpointsExample_StartsScan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{AllowPrivateIPs: true})
	tools := NewToolRegistry(mgr, store)

	args, _ := json.Marshal(map[string]any{
		"target_url": srv.URL,
		"iterations": 1,
		"profiles":   []string{"RANDOM"},
		"endpoints": []map[string]any{
			{
				"method":       "GET",
				"path":         "/users/{id}",
				"queryParams":  map[string]any{"filter": map[string]any{"type": "string"}},
				"headerParams": map[string]any{"X-Trace": map[string]any{"type": "string"}},
				"pathParams":   map[string]any{"id": map[string]any{"type": "string"}},
			},
		},
	})
	res := tools.Call(context.Background(), "swazz_scan_start", args)
	require.False(t, res.IsError, "unexpected error: %v", res.Content)

	var started ScanStartResult
	require.NoError(t, json.Unmarshal([]byte(res.Content[0].Text), &started))
	assert.Equal(t, 1, started.Endpoints)

	require.Eventually(t, func() bool {
		st, stErr := mgr.GetStatus(context.Background(), started.RunID)
		return stErr == nil && st.Status != "running"
	}, 10*time.Second, 25*time.Millisecond)
}

func TestSecretScrubber_SensitiveVsGenericMinLen(t *testing.T) {
	sc := NewSecretScrubber()
	sc.AddFromCliConfig(&config.CliConfig{
		Variables: map[string]any{
			"api_key": "abc",
			"p":       "127",
		},
	}, nil)

	assert.Equal(t, `{"key":"[REDACTED]","ip":"127.0.0.1"}`, sc.Scrub(`{"key":"abc","ip":"127.0.0.1"}`))
}

func TestSecretScrubber_MinLenVariablesAndNonAuthCookies(t *testing.T) {
	sc := NewSecretScrubber()
	sc.AddFromCliConfig(&config.CliConfig{
		Cookies: map[string]string{
			"theme": "dark",
			"sid":   "s3c",
		},
		Variables: map[string]any{
			"short": "id",
			"long":  "superlongsecret99",
		},
	}, nil)

	// Short generic variable & non-auth cookie must not corrupt JSON keys or short words.
	input := `{"id":"dark","token":"superlongsecret99","sid":"s3c"}`
	out := sc.Scrub(input)
	assert.Equal(t, `{"id":"dark","token":"[REDACTED]","sid":"[REDACTED]"}`, out)
}

func TestStore_ReconcileStaleRuns_LivePIDNotMarkedStaleOnExpiredLease(t *testing.T) {
	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	ctx := context.Background()
	require.NoError(t, store.CreateRun(ctx, RunRecord{
		ID:             "run-live-expired-lease",
		Status:         "running",
		TargetURL:      "https://example.com",
		StartedAt:      1000,
		OwnerPID:       os.Getppid(),
		LeaseExpiresAt: time.Now().Add(-30 * time.Second).UnixMilli(),
	}))

	require.NoError(t, store.ReconcileStaleRuns(ctx))

	run, err := store.GetRun(ctx, "run-live-expired-lease")
	require.NoError(t, err)
	assert.Equal(t, "running", run.Status)
}

func TestServer_InitializeInstructionsPromptsAndResources(t *testing.T) {
	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{})
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"prompts/get","params":{"name":"quick_api_audit","arguments":{"target_url":"http://localhost:8788"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"verify_fixes"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"prompts/get","params":{"name":"does_not_exist"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"swazz://guide/quickstart"}}`,
		`{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"swazz://guide/unknown"}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	srv := NewServer(strings.NewReader(reqs), &out, mgr, store, "test-1.0")
	require.NoError(t, srv.Run(context.Background()))

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 8)

	// 1. initialize
	var r1 struct {
		Result InitializeResult `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &r1))
	assert.NotEmpty(t, r1.Result.Instructions)
	assert.Contains(t, r1.Result.Instructions, "swazz_scan_start")
	assert.NotNil(t, r1.Result.Capabilities.Prompts)
	assert.NotNil(t, r1.Result.Capabilities.Resources)

	// 2. prompts/list
	var r2 struct {
		Result PromptsListResult `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &r2))
	require.Len(t, r2.Result.Prompts, 3)

	// 3. prompts/get valid
	var r3 struct {
		Result PromptGetResult `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[2]), &r3))
	require.Len(t, r3.Result.Messages, 1)
	assert.Contains(t, r3.Result.Messages[0].Content.Text, "http://localhost:8788")

	// 4. prompts/get missing required arg -> -32602
	var r4 RPCResponse
	require.NoError(t, json.Unmarshal([]byte(lines[3]), &r4))
	require.NotNil(t, r4.Error)
	assert.Equal(t, CodeInvalidParams, r4.Error.Code)

	// 5. prompts/get unknown -> -32602
	var r5 RPCResponse
	require.NoError(t, json.Unmarshal([]byte(lines[4]), &r5))
	require.NotNil(t, r5.Error)
	assert.Equal(t, CodeInvalidParams, r5.Error.Code)

	// 6. resources/list
	var r6 struct {
		Result ResourcesListResult `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[5]), &r6))
	require.Len(t, r6.Result.Resources, 1)
	assert.Equal(t, "swazz://guide/quickstart", r6.Result.Resources[0].URI)

	// 7. resources/read valid
	var r7 struct {
		Result ResourcesReadResult `json:"result"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[6]), &r7))
	require.Len(t, r7.Result.Contents, 1)
	assert.Equal(t, "text/markdown", r7.Result.Contents[0].MimeType)
	assert.Contains(t, r7.Result.Contents[0].Text, "--allow-private-ips")

	// 8. resources/read unknown -> -32602
	var r8 RPCResponse
	require.NoError(t, json.Unmarshal([]byte(lines[7]), &r8))
	require.NotNil(t, r8.Error)
	assert.Equal(t, CodeInvalidParams, r8.Error.Code)
}
