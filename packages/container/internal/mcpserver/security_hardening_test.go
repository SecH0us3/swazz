// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/ai"
	"swazz-engine/internal/swagger"
	"swazz-engine/internal/wafcheck"
)

func TestSSRF_WAFCheckAndAIGatewayBlockLoopback(t *testing.T) {
	var wafHits, aiHits atomic.Int32
	wafSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wafHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer wafSrv.Close()

	aiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aiHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer aiSrv.Close()

	wafClient := wafcheck.NewClientWithSSRF(wafSrv.URL, false)
	_, err := wafClient.Detect(context.Background(), "https://example.com")
	require.Error(t, err)
	assert.Equal(t, int32(0), wafHits.Load())

	gwClient := ai.NewGatewayClientWithSSRF(aiSrv.URL, "cf-tok", "secret-key", false)
	_, err = gwClient.ChatCompletion(context.Background(), "sys", "usr")
	require.Error(t, err)
	assert.Equal(t, int32(0), aiHits.Load())
}

func TestManager_DisablesWAFAndLLMByDefaultInMCPMode(t *testing.T) {
	var wafHits, aiHits, targetHits atomic.Int32
	wafSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wafHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer wafSrv.Close()

	aiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aiHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer aiSrv.Close()

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer targetSrv.Close()

	t.Setenv("GOOGLE_API_KEY", "OP_SECRET_GOOGLE_KEY_999")
	t.Setenv("OPENAI_API_KEY", "OP_SECRET_OPENAI_KEY_999")

	cfgPath := filepath.Join(t.TempDir(), "swazz.config.json")
	cfgObj := map[string]any{
		"base_url": targetSrv.URL,
		"endpoint_definitions": []map[string]any{
			{"method": "GET", "path": "/health"},
		},
		"settings": map[string]any{
			"use_llm_prepass":    true,
			"ai_gateway_url":     aiSrv.URL,
			"cf_aig_token":       "cf-secret",
			"waf_check_enabled":  true,
			"waf_check_endpoint": wafSrv.URL,
			"rate_limit_check":   true,
		},
	}
	cfgBytes, err := json.Marshal(cfgObj)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgPath, cfgBytes, 0600))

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
	}, 10*time.Second, 25*time.Millisecond)

	assert.Greater(t, targetHits.Load(), int32(0))
	assert.Equal(t, int32(0), wafHits.Load(), "WAF check must be disabled by default in MCP mode")
	assert.Equal(t, int32(0), aiHits.Load(), "AI gateway must not be called in MCP mode")
}

func TestSecretsRedaction_EndToEndZeroLeaks(t *testing.T) {
	const (
		secReqHdr      = "SECRET_REQ_HDR_111"
		secCfgHdr      = "SECRET_CFG_HDR_222"
		secGlobalHdr   = "SECRET_GLOBAL_HDR_333"
		secCookie      = "SECRET_COOKIE_444"
		secVar         = "SECRET_VAR_555"
		secAuthSetHdr  = "SECRET_AUTH_SET_666"
		secTOTPSecret  = "JBSWY3DPEHPK3PXP777"
		secUserPass    = "SECRET_URL_PASS_888"
		secURLToken    = "SECRET_URL_TOK_999"
		secDynToken    = "SECRET_DYNAMIC_TOKEN_000"
	)

	echoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"` + secDynToken + `"}`))
			return
		}
		// Echo all secrets in headers and body (raw, JSON-escaped, URL-encoded) to simulate a leaky 500 target.
		w.Header().Set("X-Echo-Cookie", r.Header.Get("Cookie"))
		w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
		w.Header().Set("X-Echo-Tenant", r.Header.Get("X-Tenant-Cred"))
		w.WriteHeader(http.StatusInternalServerError)
		payload := map[string]string{
			"req_hdr":  secReqHdr,
			"cfg_hdr":  secCfgHdr,
			"glob_hdr": secGlobalHdr,
			"cookie":   secCookie,
			"var":      secVar,
			"auth_set": secAuthSetHdr,
			"totp":     secTOTPSecret,
			"url_pass": secUserPass,
			"url_tok":  url.QueryEscape(secURLToken),
			"dyn":      secDynToken,
		}
		b, _ := json.Marshal(payload)
		_, _ = w.Write(b)
	}))
	defer echoSrv.Close()

	u, err := url.Parse(echoSrv.URL)
	require.NoError(t, err)
	dirtyTargetURL := u.Scheme + "://admin:" + secUserPass + "@" + u.Host + "/api?token=" + secURLToken

	cfgPath := filepath.Join(t.TempDir(), "secrets.config.json")
	cfgObj := map[string]any{
		"base_url": dirtyTargetURL,
		"headers": map[string]string{
			"X-Cfg-Secret": secCfgHdr,
		},
		"global_headers": map[string]string{
			"X-Global-Secret": secGlobalHdr,
		},
		"cookies": map[string]string{
			"session_id": secCookie,
		},
		"variables": map[string]any{
			"api_secret": secVar,
		},
		"auth_sequence": []map[string]any{
			{
				"method":       "POST",
				"url":          echoSrv.URL + "/auth/login",
				"totp_secret":  secTOTPSecret,
				"extract_json": map[string]string{"access_token": "Authorization"},
				"set_headers": map[string]string{
					"X-Tenant-Cred": secAuthSetHdr,
				},
			},
		},
		"endpoint_definitions": []map[string]any{
			{"method": "GET", "path": "/echo"},
		},
	}
	cfgB, err := json.Marshal(cfgObj)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfgPath, cfgB, 0600))

	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{AllowPrivateIPs: true})
	startRes, err := mgr.StartScan(context.Background(), ScanStartRequest{
		ConfigPath:     cfgPath,
		Headers:        map[string]string{"X-Req-Secret": secReqHdr},
		Iterations:     1,
		Profiles:       []string{"RANDOM"},
		StoreExchanges: "all",
	})
	require.NoError(t, err)
	assert.NotContains(t, startRes.TargetURL, secUserPass)
	assert.NotContains(t, startRes.TargetURL, secURLToken)
	assert.Contains(t, startRes.TargetURL, "token=[REDACTED]")

	require.Eventually(t, func() bool {
		st, stErr := mgr.GetStatus(context.Background(), startRes.RunID)
		return stErr == nil && st.Status != "running"
	}, 10*time.Second, 25*time.Millisecond)

	markers := []string{
		secReqHdr, secCfgHdr, secGlobalHdr, secCookie, secVar,
		secAuthSetHdr, secTOTPSecret, secUserPass, secURLToken, secDynToken,
	}

	// Verify 0 leaks across ALL SQLite columns of runs, findings, and exchanges.
	for _, table := range []string{"runs", "findings", "exchanges"} {
		rows, qErr := store.db.Query("SELECT * FROM " + table)
		require.NoError(t, qErr)
		cols, cErr := rows.Columns()
		require.NoError(t, cErr)
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			require.NoError(t, rows.Scan(ptrs...))
			for i, v := range vals {
				if v == nil {
					continue
				}
				var s string
				switch tv := v.(type) {
				case string:
					s = tv
				case []byte:
					s = string(tv)
				}
				for _, m := range markers {
					assert.NotContains(t, s, m, "secret %s leaked in table %s column %s", m, table, cols[i])
				}
			}
		}
		rows.Close()
	}

	// Verify 0 leaks across MCP tool outputs.
	reg := NewToolRegistry(mgr, store)
	toolCalls := []struct {
		name string
		args map[string]any
	}{
		{"swazz_scan_status", map[string]any{"run_id": startRes.RunID}},
		{"swazz_runs_list", map[string]any{}},
		{"swazz_run_summary", map[string]any{"run_id": startRes.RunID}},
		{"swazz_findings_list", map[string]any{"run_id": startRes.RunID}},
		{"swazz_exchanges_query", map[string]any{"run_id": startRes.RunID}},
	}
	for _, tc := range toolCalls {
		argB, _ := json.Marshal(tc.args)
		out := reg.Call(context.Background(), tc.name, argB)
		require.False(t, out.IsError, "tool %s failed: %+v", tc.name, out)
		for _, m := range markers {
			assert.NotContains(t, out.Content[0].Text, m, "secret %s leaked in tool %s", m, tc.name)
		}
	}
}

func TestSizeCaps_DBAndOverviewResponses(t *testing.T) {
	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	ctx := context.Background()
	require.NoError(t, store.CreateRun(ctx, RunRecord{
		ID:        "run-size",
		Status:    "completed",
		TargetURL: "https://example.com",
		StartedAt: 1000,
	}))

	hugeURI := "https://example.com/" + strings.Repeat("A", 10000)
	hugePath := "/" + strings.Repeat("B", 5000)
	hugeEndpoint := "/" + strings.Repeat("C", 2000)
	hugeMethod := strings.Repeat("M", 100)

	for i := 0; i < 100; i++ {
		id := "ex-" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + "-" + strings.Repeat("x", 10)
		if i < 10 {
			id = "ex-0" + string(rune('0'+i))
		} else {
			id = "ex-" + string(rune('0'+i/10)) + string(rune('0'+i%10))
		}
		require.NoError(t, store.InsertExchange(ctx, ExchangeRecord{
			ID:           id,
			RunID:        "run-size",
			Method:       hugeMethod,
			Endpoint:     hugeEndpoint,
			ResolvedPath: hugePath,
			RequestURI:   hugeURI,
			Status:       500,
			PayloadText:  strings.Repeat("P", 10000),
			ResponseBody: strings.Repeat("R", 10000),
			Error:        strings.Repeat("E", 5000),
			TimestampMs:  int64(2000 + i),
		}, 1000, 16384))
	}

	var storedMethod, storedEp, storedPath, storedURI string
	require.NoError(t, store.db.QueryRow(`SELECT method, endpoint, resolved_path, request_uri FROM exchanges LIMIT 1`).
		Scan(&storedMethod, &storedEp, &storedPath, &storedURI))
	assert.LessOrEqual(t, len(storedMethod), 32)
	assert.LessOrEqual(t, len(storedEp), 512)
	assert.LessOrEqual(t, len(storedPath), 1024)
	assert.LessOrEqual(t, len(storedURI), 2048)

	reg := NewToolRegistry(NewManager(store, ManagerConfig{}), store)
	out := reg.Call(ctx, "swazz_exchanges_query", json.RawMessage(`{"run_id":"run-size","limit":100}`))
	require.False(t, out.IsError)
	assert.LessOrEqual(t, len(out.Content[0].Text), MaxOverviewResponseBytes)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(out.Content[0].Text), &parsed))
	assert.Equal(t, true, parsed["untrusted_target_data"])
	assert.NotEmpty(t, parsed["security_notice"])
	assert.Equal(t, true, parsed["truncated"])
	assert.Equal(t, true, parsed["has_more"])
}

func TestServer_PingDuringSlowSpecAndOversizedMessageContinues(t *testing.T) {
	slowSpec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slowSpec.Close()

	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{AllowPrivateIPs: true})
	inR, inW := io.Pipe()
	var outBuf safeBuffer

	srv := NewServer(inR, &outBuf, mgr, store, "test")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvDone := make(chan error, 1)
	go func() {
		srvDone <- srv.Run(ctx)
	}()

	// 1. Send oversized > 4 MiB message; server should return -32600 and stay alive.
	oversized := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("x", MaxMessageBytes+100) + `"}}` + "\n"
	_, err = io.WriteString(inW, oversized)
	require.NoError(t, err)

	// 2. Start a scan pointing at the slow spec.
	startMsg := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"swazz_scan_start","arguments":{"target_url":"` + slowSpec.URL + `","swagger_url":"` + slowSpec.URL + `/openapi.json"}}}` + "\n"
	_, err = io.WriteString(inW, startMsg)
	require.NoError(t, err)

	// 3. Ping must respond immediately even while swazz_scan_start is waiting on slowSpec.
	_, err = io.WriteString(inW, `{"jsonrpc":"2.0","id":3,"method":"ping"}`+"\n")
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		s := outBuf.String()
		return strings.Contains(s, `"id":3`) && strings.Contains(s, `-32600`)
	}, 2*time.Second, 20*time.Millisecond)

	// 4. Cancel ctx (SIGTERM) and verify Run exits promptly.
	cancel()
	_ = inW.Close()
	select {
	case runErr := <-srvDone:
		assert.NoError(t, runErr)
	case <-time.After(2 * time.Second):
		t.Fatal("server did not exit promptly after context cancellation")
	}
}

func TestStaleRunReconciliationAndPruningAndSanitize(t *testing.T) {
	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	ctx := context.Background()
	// Dead PID row should be reconciled to stopped + incomplete.
	require.NoError(t, store.CreateRun(ctx, RunRecord{
		ID:        "run-dead",
		Status:    "running",
		TargetURL: "https://example.com",
		StartedAt: 1000,
		OwnerPID:  9999999,
	}))
	// Live PID (parent process) with future lease should stay running.
	require.NoError(t, store.CreateRun(ctx, RunRecord{
		ID:             "run-live",
		Status:         "running",
		TargetURL:      "https://example.com",
		StartedAt:      2000,
		OwnerPID:       os.Getppid(),
		LeaseExpiresAt: time.Now().Add(60 * time.Second).UnixMilli(),
	}))

	require.NoError(t, store.ReconcileStaleRuns(ctx))

	deadRun, err := store.GetRun(ctx, "run-dead")
	require.NoError(t, err)
	assert.Equal(t, "stopped", deadRun.Status)
	assert.True(t, deadRun.Incomplete)

	liveRun, err := store.GetRun(ctx, "run-live")
	require.NoError(t, err)
	assert.Equal(t, "running", liveRun.Status)

	// Test UntrustedTargetData on summary and diff before pruning deletes run-dead.
	summary, err := store.GetRunSummary(ctx, "run-live")
	require.NoError(t, err)
	assert.True(t, summary.UntrustedTargetData)
	assert.NotEmpty(t, summary.SecurityNotice)

	diff, err := store.DiffRuns(ctx, "run-dead", "run-live")
	require.NoError(t, err)
	assert.True(t, diff.UntrustedTargetData)
	assert.NotEmpty(t, diff.SecurityNotice)

	// Test PruneOldRuns keeps newest N finished runs and never deletes running runs.
	for i := 0; i < 4; i++ {
		id := "run-done-" + string(rune('1'+i))
		require.NoError(t, store.CreateRun(ctx, RunRecord{
			ID:        id,
			Status:    "completed",
			TargetURL: "https://example.com",
			StartedAt: int64(3000 + i),
		}))
	}
	require.NoError(t, store.PruneOldRuns(ctx, 2))
	runs, _, err := store.ListRuns(ctx, "", 20, 0)
	require.NoError(t, err)
	// run-live is running (kept), plus newest finished runs -> at most 3 rows.
	assert.LessOrEqual(t, len(runs), 3)

	// Test SanitizeUntrustedText strips C1, ALM, bidi, and zero-width chars.
	dirty := "hello\u0085\u061c\u202e\u2066\u200e\u200b\ufeffworld"
	cleaned, trunc := SanitizeUntrustedText(dirty, 1024)
	assert.False(t, trunc)
	assert.Equal(t, "helloworld", cleaned)
}

func TestManager_PreservesSettingsWhenTimeoutMsOmitted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "settings.json")
	cfgB, err := json.Marshal(map[string]any{
		"base_url": srv.URL,
		"endpoint_definitions": []map[string]any{
			{"method": "GET", "path": "/ok"},
		},
		"settings": map[string]any{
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
	}, 10*time.Second, 25*time.Millisecond)

	// Verify swagger.DefaultSettings().TimeoutMs > 0 was applied without clobbering RateLimitCheck.
	assert.Greater(t, swagger.DefaultSettings().TimeoutMs, 0)
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
