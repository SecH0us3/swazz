// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"swazz-engine/internal/generator/payloads"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/swagger"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandleOOBTrigger(t *testing.T) {
	// Setup Runner with config
	cfg := &swagger.Config{
		RunID: "test-run-id",
		Settings: swagger.Settings{
			OOBServerURL: "https://swazz.secmy.app",
		},
	}
	r := New(cfg, nil)
	defer r.Close()

	// Subscribe to runner events
	events := r.Subscribe()
	defer r.Unsubscribe(events)

	// Register a dummy OOB context
	uuid := "oob-test-uuid-999"
	ctx := &oob.OOBContext{
		SessionID: "session-1",
		Endpoint:  "POST /api/user",
		Payload:   "curl https://swazz.secmy.app/api/oob/test-run-id/oob-test-uuid-999",
		Request: &swagger.RequestLog{
			Method:       "POST",
			ResolvedPath: "/api/user",
			Headers:      map[string]string{"Content-Type": "application/json"},
		},
	}
	r.oobStore.RegisterUUID(uuid, ctx)

	// Call HandleOOBTrigger
	r.HandleOOBTrigger(uuid)

	// Verify we receive the result event with the finding
	select {
	case ev, ok := <-events:
		assert.True(t, ok)
		assert.Equal(t, EventResult, ev.Type)

		res, ok := ev.Data.(*swagger.FuzzResult)
		assert.True(t, ok)
		assert.Equal(t, "POST", res.Method)
		assert.Equal(t, "/api/user", res.ResolvedPath)
		assert.Equal(t, "/api/user", res.Endpoint)
		assert.Equal(t, "oob-"+uuid, res.ID)

		// A plain result, as every other: the agent makes its wire form, with the payload preview.
		assert.Contains(t, ToSSE(res).PayloadPreview, "oob-test-uuid-999")
	case <-time.After(2 * time.Second):
		t.Fatal("Timeout waiting for OOB event")
	}

	// Triggering the same UUID again should do nothing (already removed)
	r.HandleOOBTrigger(uuid)
	select {
	case <-events:
		t.Fatal("Expected no second event for same UUID")
	case <-time.After(100 * time.Millisecond):
		// OK
	}
}

func TestHandleOOBTrigger_MissingRequest(t *testing.T) {
	cfg := &swagger.Config{
		RunID: "test-run-id-2",
	}
	r := New(cfg, nil)
	defer r.Close()

	events := r.Subscribe()
	defer r.Unsubscribe(events)

	// Context with no Request (Request is nil)
	uuid := "oob-test-uuid-888"
	ctx := &oob.OOBContext{
		SessionID: "session-2",
		Endpoint:  "GET /api/status",
		Payload:   "http://localhost:8080/api/oob/test-run-id-2/oob-test-uuid-888",
		Request:   nil,
	}
	r.oobStore.RegisterUUID(uuid, ctx)

	r.HandleOOBTrigger(uuid)

	select {
	case ev, ok := <-events:
		assert.True(t, ok)
		assert.Equal(t, EventResult, ev.Type)

		res, ok := ev.Data.(*swagger.FuzzResult)
		assert.True(t, ok)
		assert.Equal(t, "GET", res.Method)
		assert.Equal(t, "/api/status", res.ResolvedPath)
		assert.Equal(t, "/api/status", res.Endpoint)
		assert.Equal(t, "oob-"+uuid, res.ID)
	case <-time.After(2 * time.Second):
		t.Fatal("Timeout waiting for OOB event")
	}
}

func TestHandleOOBTrigger_NotFound(t *testing.T) {
	cfg := &swagger.Config{
		RunID: "test-run-id-3",
	}
	r := New(cfg, nil)
	defer r.Close()

	events := r.Subscribe()
	defer r.Unsubscribe(events)

	// Call HandleOOBTrigger with a UUID that does not exist
	r.HandleOOBTrigger("non-existent-uuid")

	select {
	case <-events:
		t.Fatal("Expected no event for non-existent UUID")
	case <-time.After(100 * time.Millisecond):
		// OK
	}
}

// A run that ends with OOB tokens still unanswered hands them over in batches, before its end
// event: the coordinator accepts none of the run's events after that.
func TestFinalise_HandsOverPendingOOBTokensBeforeComplete(t *testing.T) {
	r := New(&swagger.Config{Endpoints: []swagger.EndpointConfig{{Method: "GET", Path: "/a"}}}, nil)
	defer r.Close()
	r.HandOverOOBTokens()
	_, err := r.initRun(context.Background())
	require.NoError(t, err)
	for i := range oobPendingBatchSize + 5 {
		r.oobStore.RegisterUUID(fmt.Sprintf("tok-%d", i), &oob.OOBContext{Endpoint: "GET /a", Payload: "http://x/{{OOB_URL}}"})
	}
	sub := r.Subscribe()
	r.finaliseRun()

	types, _ := runEvents(t, sub)
	require.Contains(t, types, EventComplete)
	complete := 0
	for i, typ := range types {
		if typ == EventComplete {
			complete = i
		}
	}
	batches := 0
	for i, typ := range types {
		if typ == EventOOBPending {
			batches++
			assert.Less(t, i, complete, "a batch came after the end event")
		}
	}
	assert.Equal(t, 2, batches)
}

func TestFinalise_NoPendingOOBEventWithoutTokens(t *testing.T) {
	r := New(&swagger.Config{Endpoints: []swagger.EndpointConfig{{Method: "GET", Path: "/a"}}}, nil)
	defer r.Close()
	r.HandOverOOBTokens()
	_, err := r.initRun(context.Background())
	require.NoError(t, err)
	sub := r.Subscribe()
	r.finaliseRun()
	types, _ := runEvents(t, sub)
	assert.NotContains(t, types, EventOOBPending)
}

// A run whose callbacks do not reach the coordinator (CLI mode, another OOB server) hands nothing
// over: nothing could report a later callback.
func TestFinalise_NoHandOverUnlessEnabled(t *testing.T) {
	r := New(&swagger.Config{Endpoints: []swagger.EndpointConfig{{Method: "GET", Path: "/a"}}}, nil)
	defer r.Close()
	_, err := r.initRun(context.Background())
	require.NoError(t, err)
	r.oobStore.RegisterUUID("tok", &oob.OOBContext{Endpoint: "GET /a"})
	sub := r.Subscribe()
	r.finaliseRun()
	types, _ := runEvents(t, sub)
	assert.NotContains(t, types, EventOOBPending)
}

// The worst-case batch, every byte escaped by JSON, stays under the coordinator's 128 KB message
// limit, with room for the event envelope.
func TestOOBPendingBatch_FitsTheCoordinatorMessageLimit(t *testing.T) {
	tokens := make([]oob.PendingToken, oobPendingBatchSize)
	for i := range tokens {
		tokens[i] = oob.PendingToken{
			UUID:     "00000000-0000-4000-8000-000000000000",
			Endpoint: strings.Repeat("<", oob.MaxPendingFieldBytes),
			Payload:  strings.Repeat("<", oob.MaxPendingFieldBytes),
		}
	}
	b, err := json.Marshal(Event{Type: EventOOBPending, Data: OOBPendingBatch{Tokens: tokens}})
	require.NoError(t, err)
	assert.Less(t, len(b), 112*1024)
}

// The announcement is an empty batch, and only a run that hands over sends it.
func TestAnnounceOOBHandOver(t *testing.T) {
	r := New(&swagger.Config{}, nil)
	defer r.Close()
	sub := r.Subscribe()
	r.announceOOBHandOver()
	r.HandOverOOBTokens()
	r.announceOOBHandOver()
	types, _ := runEvents(t, sub)
	assert.Equal(t, []string{EventOOBPending}, types)
}

// The engine never follows a redirect to one of its own OOB callback URLs: the callback would be
// its own request, reported as the target's SSRF.
func TestOOBRedirectGuard(t *testing.T) {
	var hits atomic.Int32
	cb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer cb.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("followed")) }))
	defer other.Close()
	var next atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, next.Load().(string), http.StatusFound)
	}))
	defer target.Close()

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	r := New(&swagger.Config{Settings: swagger.Settings{OOBServerURL: cb.URL}, Security: swagger.SecurityConfig{AllowPrivateIPs: true}}, client)
	defer r.Close()
	r.UseOOBListener("oob.example")
	tok := oob.NewToken()
	r.oobStore.RegisterUUID(tok, &oob.OOBContext{Endpoint: "GET /r"})

	for _, to := range []string{
		cb.URL + "/api/oob/run/" + tok,                     // the run's OOB server
		other.URL + "/elsewhere?u=" + tok,                  // a pending token, whatever the host
		"http://" + oob.TokenLabel(tok) + ".OOB.example/x", // the run's DNS zone
	} {
		next.Store(to)
		resp, err := r.client.Get(target.URL)
		require.NoError(t, err, to)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusFound, resp.StatusCode, "followed a redirect to %s", to)
	}
	assert.Zero(t, hits.Load(), "the engine requested its own callback URL")

	// Any other redirect is still followed.
	next.Store(other.URL + "/fine")
	resp, err := r.client.Get(target.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

// The finding names the parameter, says what the payload shows, and shows who called back.
func TestHandleOOBInteraction_Finding(t *testing.T) {
	r := New(&swagger.Config{RunID: "run"}, nil)
	defer r.Close()
	r.SetOOBWait(0) // a DNS lookup is reported at once, not held for an HTTP request (oob_review_test.go)
	events := r.Subscribe()
	defer r.Unsubscribe(events)

	cases := []struct {
		payload string
		in      oob.Interaction
		cwe     string
		want    []string
	}{
		{"{{OOB_URL}}", oob.Interaction{Protocol: oob.ProtocolHTTP, RemoteAddr: "198.51.100.7:4431", Method: "GET", UserAgent: "python-requests/2.31"},
			"CWE-918", []string{"server-side request forgery", "made an HTTP request", "source=198.51.100.7:4431", `user-agent="python-requests/2.31"`, "delay="}},
		{"curl {{OOB_URL}}", oob.Interaction{Protocol: oob.ProtocolHTTP, UserAgent: "curl/8.5"}, "CWE-78", []string{"command injection"}},
		{"<script src=\"{{OOB_URL}}\"></script>", oob.Interaction{}, "CWE-79", []string{"cross-site scripting"}},
		{`<!DOCTYPE r [<!ENTITY % x SYSTEM "{{OOB_URL}}"> %x;]>`, oob.Interaction{}, "CWE-611", []string{"XML external entity"}},
		{"{{OOB_URL}}", oob.Interaction{Protocol: oob.ProtocolDNS, QName: "abc.oob.example", QType: "A"}, "CWE-918", []string{"resolved the host name", "protocol=dns", "query=abc.oob.example A"}},
	}
	for _, c := range cases {
		tok := oob.NewToken()
		r.oobStore.RegisterUUID(tok, &oob.OOBContext{Endpoint: "POST /hook", Param: "field webhook", Payload: c.payload, SentAt: time.Now().Add(-1500 * time.Millisecond)})
		c.in.At = time.Now()
		// The token comes back in another case or form (a DNS label): it is still matched.
		r.HandleOOBInteraction(strings.ToUpper(oob.TokenLabel(tok)), c.in)
		ev := <-events
		res := ev.Data.(*swagger.FuzzResult)
		require.Len(t, res.AnalyzerFindings, 1)
		f := res.AnalyzerFindings[0]
		assert.Equal(t, "swazz/oob-interaction", f.RuleID)
		assert.Contains(t, f.CWEIDs, c.cwe)
		assert.Contains(t, f.Message, "POST /hook (field webhook)")
		for _, w := range c.want {
			assert.Contains(t, f.Message+" "+f.Evidence, w)
		}
		// A second callback for the token, or a forged one, adds nothing.
		r.HandleOOBInteraction(tok, c.in)
		r.HandleOOBInteraction(oob.NewToken(), c.in)
		select {
		case ev := <-events:
			t.Fatalf("unexpected event %v", ev.Type)
		case <-time.After(50 * time.Millisecond):
		}
	}
	assert.Equal(t, int64(len(cases)), r.OOBConfirmed())
}

// A parameterless endpoint gets its security-header iterations (Referer, X-Forwarded-For with an
// OOB URL, CORS Origin, Host, ...): the planner once planned fewer iterations than the generator
// counts body ones, so the header iterations (i >= BodyIterations) never came.
func TestSecurityHeaders_SentOnParameterlessEndpoint(t *testing.T) {
	var withReferer atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.Contains(req.Header.Get("Referer"), "/api/oob/") {
			withReferer.Add(1)
		}
	}))
	defer srv.Close()
	cfg := &swagger.Config{
		BaseURL:   srv.URL,
		Security:  swagger.SecurityConfig{AllowPrivateIPs: true},
		Endpoints: []swagger.EndpointConfig{{Method: "GET", Path: "/ping"}},
		Settings: swagger.Settings{
			OOBServerURL: "https://oob.example", Concurrency: 2, TimeoutMs: 5000,
			Profiles:          []swagger.FuzzingProfile{swagger.ProfileMalicious},
			PayloadCategories: map[swagger.FuzzingProfile][]string{swagger.ProfileMalicious: {payloads.CatOOBInteraction}},
		},
	}
	r := New(cfg, srv.Client())
	require.NoError(t, r.Start(context.Background()))
	r.Close()
	assert.Positive(t, withReferer.Load(), "no security-header iteration reached the endpoint")
}
