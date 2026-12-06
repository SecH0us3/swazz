// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	"swazz-engine/internal/generator"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/swagger"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The redirect guard and the listener read a URL the same way: a redirect that only rewrites
// the callback URL (a default port, a trailing dot, case, a dashless token, another path) is
// still refused, so the engine never calls its own listener and reports itself.
func TestIsOOBCallbackURL_NormalizedForms(t *testing.T) {
	newR := func(server string) *Runner {
		r := New(&swagger.Config{Settings: swagger.Settings{OOBServerURL: server}}, nil)
		t.Cleanup(r.Close)
		r.UseOOBListener("oob.example")
		return r
	}
	parse := func(s string) *url.URL {
		u, err := url.Parse(s)
		require.NoError(t, err, s)
		return u
	}

	r := newR("http://cb.example")
	tok := oob.NewToken()
	r.oobStore.RegisterUUID(tok, &oob.OOBContext{Endpoint: "GET /r"})
	for _, to := range []string{
		"http://cb.example:80/api/oob/run/x",
		"http://CB.EXAMPLE./api/oob/run/x",
		"HTTP://cb.example/anything",   // any path: the fuzzer never needs its own server
		"http://cb.example//api/oob/x", // the listener finds the prefix anywhere
		"http://elsewhere.example/x/api/oob/run/" + strings.ToUpper(tok),
		"http://elsewhere.example/?u=" + oob.TokenLabel(tok),
		"http://elsewhere.example/?u=" + url.QueryEscape(strings.ToUpper(oob.TokenLabel(tok))),
		"http://elsewhere.example/#" + tok,
		"http://" + strings.ToUpper(oob.TokenLabel(tok)) + ".elsewhere.example/",
		"http://x.OOB.example./",
	} {
		assert.True(t, r.isOOBCallbackURL(parse(to)), to)
	}
	for _, to := range []string{
		"http://cb.example:8080/api/oob/run/x", // another port is another server
		"http://cb.example.evil/",
		"http://elsewhere.example/api/oob/run/" + oob.NewToken(), // a token the run did not send
		"http://oob.example.evil/",
	} {
		assert.False(t, r.isOOBCallbackURL(parse(to)), to)
	}

	r = newR("https://cbs.example/prefix")
	assert.True(t, r.isOOBCallbackURL(parse("https://cbs.example:443/other")))
	assert.False(t, r.isOOBCallbackURL(parse("http://cbs.example/prefix")), "port 80 is not the server's 443")

	r = newR("http://[::1]:8099")
	assert.True(t, r.isOOBCallbackURL(parse("http://[0:0::1]:8099/x")), "IPs compare in canonical form")
}

func recvResult(t *testing.T, events <-chan Event, within time.Duration) *swagger.FuzzResult {
	t.Helper()
	deadline := time.After(within)
	for {
		select {
		case ev := <-events:
			if res, ok := ev.Data.(*swagger.FuzzResult); ok && ev.Type == EventResult {
				return res
			}
		case <-deadline:
			return nil
		}
	}
}

// A DNS lookup does not take the token from an HTTP request that follows it: the finding shows
// both (dns+http), at the HTTP request's level.
func TestHandleOOBInteraction_DNSThenHTTP(t *testing.T) {
	r := New(&swagger.Config{RunID: "run"}, nil)
	defer r.Close()
	r.SetOOBWait(10 * time.Second)
	events := r.Subscribe()
	defer r.Unsubscribe(events)

	tok := oob.NewToken()
	r.oobStore.RegisterUUID(tok, &oob.OOBContext{Endpoint: "POST /hook", Param: "field webhook", Payload: "{{OOB_URL}}", SentAt: time.Now()})
	r.HandleOOBInteraction(oob.TokenLabel(tok), oob.Interaction{Protocol: oob.ProtocolDNS, RemoteAddr: "198.51.100.53:5300", QName: oob.TokenLabel(tok) + ".oob.example", QType: "A", At: time.Now()})
	assert.Nil(t, recvResult(t, events, 100*time.Millisecond), "the DNS lookup is held for the HTTP request")
	assert.True(t, r.isOOBCallbackURL(&url.URL{Scheme: "http", Host: "x.example", Path: "/" + tok}), "a held token is still the run's")

	r.HandleOOBInteraction(tok, oob.Interaction{Protocol: oob.ProtocolHTTP, RemoteAddr: "203.0.113.9:4242", Method: "GET", UserAgent: "Go-http-client/1.1", At: time.Now()})
	res := recvResult(t, events, time.Second)
	require.NotNil(t, res)
	f := res.AnalyzerFindings[0]
	assert.Equal(t, "error", f.Level)
	for _, w := range []string{"protocol=dns+http", "param=field webhook", "source=203.0.113.9:4242", "resolver=198.51.100.53:5300", "method=GET", "query=" + oob.TokenLabel(tok)} {
		assert.Contains(t, f.Evidence, w)
	}
	assert.NotContains(t, f.Evidence, "note=a DNS lookup")
	assert.Contains(t, f.Message, "resolved the host name of, then made an HTTP request to")

	// The token is reported once.
	r.HandleOOBInteraction(tok, oob.Interaction{Protocol: oob.ProtocolHTTP})
	assert.Nil(t, recvResult(t, events, 50*time.Millisecond))
	assert.Equal(t, int64(1), r.OOBConfirmed())
}

// A DNS lookup with no HTTP request after it is reported alone when its window ends, as a warning.
func TestHandleOOBInteraction_DNSOnlyAfterWindow(t *testing.T) {
	r := New(&swagger.Config{RunID: "run"}, nil)
	defer r.Close()
	r.SetOOBWait(100 * time.Millisecond) // the window is never longer than the OOB wait
	events := r.Subscribe()
	defer r.Unsubscribe(events)

	tok := oob.NewToken()
	r.oobStore.RegisterUUID(tok, &oob.OOBContext{Endpoint: "GET /r", Payload: "{{OOB_URL}}"})
	r.HandleOOBInteraction(tok, oob.Interaction{Protocol: oob.ProtocolDNS, QName: "q", QType: "A"})
	res := recvResult(t, events, 2*time.Second)
	require.NotNil(t, res)
	f := res.AnalyzerFindings[0]
	assert.Equal(t, "warning", f.Level, "a lookup alone is a warning")
	assert.Contains(t, f.Evidence, "protocol=dns")
	assert.NotContains(t, f.Evidence, "dns+http")
}

// The run reports what it holds before its end event, and nothing after it.
func TestFlushHeldOOB_ReportsBeforeTheEnd(t *testing.T) {
	r := New(&swagger.Config{RunID: "run"}, nil)
	defer r.Close()
	r.SetOOBWait(time.Minute)
	events := r.Subscribe()
	defer r.Unsubscribe(events)

	tok := oob.NewToken()
	r.oobStore.RegisterUUID(tok, &oob.OOBContext{Endpoint: "GET /r", Payload: "{{OOB_URL}}"})
	r.HandleOOBInteraction(tok, oob.Interaction{Protocol: oob.ProtocolDNS})
	assert.Equal(t, 1, r.oobHeldCount())
	r.flushHeldOOB()
	require.NotNil(t, recvResult(t, events, time.Second))
	assert.Zero(t, r.oobHeldCount())

	late := oob.NewToken()
	r.oobStore.RegisterUUID(late, &oob.OOBContext{Endpoint: "GET /r"})
	r.HandleOOBInteraction(late, oob.Interaction{Protocol: oob.ProtocolHTTP})
	assert.Nil(t, recvResult(t, events, 50*time.Millisecond), "no report after the run's last results")

	r.resetOOB() // a new run
	r.HandleOOBInteraction(late, oob.Interaction{Protocol: oob.ProtocolHTTP})
	assert.NotNil(t, recvResult(t, events, time.Second))
	assert.Equal(t, int64(1), r.OOBConfirmed(), "a new run counts from zero")
}

// A parameterless MALICIOUS endpoint is planned only its security-header iterations: its body
// payloads have nowhere to go.
func TestCalcEffectiveIterations_ParameterlessMalicious(t *testing.T) {
	settings := swagger.Settings{OOBServerURL: "https://oob.example", IterationsPerProfile: 10}
	ep := &swagger.EndpointConfig{Method: "GET", Path: "/health"}
	got := calcEffectiveIterations(swagger.ProfileMalicious, settings, ep)
	headers := generator.MinSecurityHeaderIterations(swagger.ProfileMalicious, settings)
	require.Positive(t, headers)
	assert.Equal(t, headers, got)
	assert.Less(t, got, generator.MinIterationsNeeded(swagger.ProfileMalicious, settings))

	gen := generator.New(nil, swagger.ProfileMalicious, settings)
	for i := range got {
		assert.True(t, isSecurityHeaderIteration(gen, swagger.ProfileMalicious, ep, i), "iteration %d", i)
	}
	// An endpoint with fields still gets its body iterations first.
	withField := &swagger.EndpointConfig{Method: "GET", Path: "/q", QueryParams: map[string]*swagger.SchemaProperty{"q": {Type: "string"}}}
	assert.False(t, isSecurityHeaderIteration(gen, swagger.ProfileMalicious, withField, 0))
	assert.Equal(t, 1, calcEffectiveIterations(swagger.ProfileRandom, settings, ep))
}

// The dashboard shows an OOB callback under its finding's taxonomy, not as a network error.
func TestToSSE_OOBCallbackTaxonomy(t *testing.T) {
	res := &swagger.FuzzResult{Method: "POST", Endpoint: "/exec", AnalyzerFindings: []swagger.AnalysisFinding{
		oobFinding(&oob.OOBContext{Endpoint: "POST /exec", Param: "field host", Payload: "curl {{OOB_URL}}"}, oob.NewToken(), oob.Interaction{Protocol: oob.ProtocolHTTP}, nil),
	}}
	sse := ToSSE(res)
	assert.Equal(t, []string{"CWE-78"}, sse.CWEIDs)
	assert.NotContains(t, strings.Join(sse.OWASPCategory, ","), "A10")
	assert.Contains(t, res.AnalyzerFindings[0].Evidence, "param=field host")
}

// A listener whose connection cap is full drops the next callback, and the run's summary says its
// OOB results may be incomplete.
func TestOOBListener_ConnectionCapWarnsInSummary(t *testing.T) {
	l, err := oob.ListenHTTP("127.0.0.1:0", oob.HTTPOptions{}, nil)
	require.NoError(t, err)
	var conns []net.Conn
	defer func() {
		// Reset, not closed: a closed connection waits in TIME_WAIT, and a repeated run
		// (-count) of hundreds of them runs out of loopback ports.
		for _, c := range conns {
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
		}
		_ = l.Close()
	}()
	for range 256 + 1 { // the cap's idle connections, then one more
		c, err := net.Dial("tcp", l.Addr().String())
		require.NoError(t, err)
		conns = append(conns, c)
	}
	last := conns[len(conns)-1]
	_ = last.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = last.Read(make([]byte, 1))
	require.Positive(t, l.Dropped())

	r := New(&swagger.Config{BaseURL: "https://api.example.com"}, nil)
	defer r.Close()
	r.SetOOBDropCounter(l.Dropped)
	ch := r.Subscribe()
	defer r.Unsubscribe(ch)
	r.logCompletionSummary(swagger.RunStats{})
	var out strings.Builder
	deadline := time.After(time.Second)
	for !strings.Contains(out.String(), "callbacks dropped") {
		select {
		case evt := <-ch:
			if m, ok := evt.Data.(map[string]any); ok && evt.Type == "runner_log" {
				out.WriteString(fmt.Sprint(m["message"]) + "\n")
			}
		case <-deadline:
			t.Fatalf("no dropped-callbacks warning in the summary:\n%s", out.String())
		}
	}
	assert.Contains(t, out.String(), "OOB results may be incomplete")
}
