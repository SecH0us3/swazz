// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/runner"
	"swazz-engine/internal/safenet"
)

type retestReply struct {
	Type    string `json:"type"`
	ReqID   string `json:"reqId"`
	Payload struct {
		Error    string                 `json:"error"`
		Status   int                    `json:"status"`
		Verdicts []runner.RetestVerdict `json:"verdicts"`
	} `json:"payload"`
}

func dispatchRetest(t *testing.T, payload any) retestReply {
	t.Helper()
	outChan := make(chan interface{}, 16)
	d := NewAgentDispatcher("ws://localhost", "tok", false, outChan)
	t.Cleanup(d.Close)
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	d.Dispatch(context.Background(), WSMessageIn{Type: "retest_request", ReqID: "rt-1", Payload: raw})

	var out interface{}
	select {
	case out = <-outChan:
	case <-time.After(15 * time.Second):
		t.Fatal("no retest_result")
	}
	b, err := json.Marshal(out)
	require.NoError(t, err)
	var msg retestReply
	require.NoError(t, json.Unmarshal(b, &msg), "%s", b)
	assert.Equal(t, "retest_result", msg.Type)
	assert.Equal(t, "rt-1", msg.ReqID, "the reply answers the request it was asked")
	return msg
}

func TestAgentRetest_ReproducesThroughTheDispatcher(t *testing.T) {
	prev := safenet.AllowLocalNetwork
	safenet.AllowLocalNetwork = true
	t.Cleanup(func() { safenet.AllowLocalNetwork = prev })

	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"users":[1,2]}`))
	}))
	defer ts.Close()

	msg := dispatchRetest(t, map[string]any{
		"config": map[string]any{
			"base_url":        ts.URL,
			"global_headers":  map[string]string{"Authorization": "Bearer admin"},
			"settings":        map[string]any{"timeout_ms": 5000, "concurrency": 3},
			"auth_identities": map[string]any{"userB": map[string]any{"headers": map[string]string{"Authorization": "Bearer user-b"}}},
		},
		"request": map[string]any{
			"method": "GET", "endpoint": "/admin/users", "path": "/admin/users",
			"identity": "User B", "ruleIds": []string{"swazz/tenant-isolation-bypass"},
		},
	})
	assert.Empty(t, msg.Payload.Error)
	assert.Equal(t, 200, msg.Payload.Status)
	require.Len(t, msg.Payload.Verdicts, 1)
	assert.Equal(t, runner.VerdictReproduced, msg.Payload.Verdicts[0].Verdict)
	assert.Equal(t, "Bearer user-b", gotAuth)
}

func TestAgentRetest_RejectsAConfigWithoutBaseURL(t *testing.T) {
	msg := dispatchRetest(t, map[string]any{
		"config":  map[string]any{"global_headers": map[string]string{}},
		"request": map[string]any{"method": "GET", "path": "/x", "ruleIds": []string{"swazz/sql-error-leak"}},
	})
	assert.Contains(t, msg.Payload.Error, "base URL")
}

func TestAgentRetest_RejectsGarbage(t *testing.T) {
	outChan := make(chan interface{}, 4)
	d := NewAgentDispatcher("ws://localhost", "tok", false, outChan)
	t.Cleanup(d.Close)
	d.Dispatch(context.Background(), WSMessageIn{Type: "retest_request", ReqID: "bad", Payload: json.RawMessage(`[1,2`)})
	select {
	case out := <-outChan:
		b, _ := json.Marshal(out)
		assert.Contains(t, string(b), "invalid retest request")
	case <-time.After(5 * time.Second):
		t.Fatal("a malformed retest must still get an answer, or the dashboard waits for the timeout")
	}
}

func TestRetestConfigFromJSON(t *testing.T) {
	cfg, err := retestConfigFromJSON(json.RawMessage(`{"base_url":"https://api.example.com","headers":{"X-A":"1","Authorization":"old"},"global_headers":{"Authorization":"new"}}`))
	require.NoError(t, err)
	assert.Equal(t, "new", cfg.GlobalHeaders["Authorization"], "global_headers win over the headers alias")
	assert.Equal(t, "1", cfg.GlobalHeaders["X-A"])
	assert.NotZero(t, cfg.Settings.TimeoutMs, "missing settings take the defaults")

	_, err = retestConfigFromJSON(json.RawMessage(`{"base_url":"ftp://x"}`))
	assert.Error(t, err, "the base URL is validated as for a run")
	_, err = retestConfigFromJSON(json.RawMessage(`{"base_url":"https://x","settings":{"profiles":["NOPE"]}}`))
	assert.Error(t, err, "settings are validated as for a run")
}
