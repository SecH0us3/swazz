// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"swazz-engine/internal/generator/payloads"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/swagger"
)

// benchListener runs the self-hosted OOB listeners for a scan of b, as `start --oob-listen` does,
// and points b's target at them.
type benchListener struct {
	http      *oob.HTTPListener
	dns       *oob.DNSListener
	publicURL string
	runner    atomic.Pointer[Runner]
	runID     string
}

func startBenchListener(t *testing.T, b *ssrfBench, runID string, withDNS bool) *benchListener {
	t.Helper()
	l := &benchListener{runID: runID}
	sink := func(gotRun, token string, in oob.Interaction) {
		if gotRun != "" && gotRun != l.runID {
			return
		}
		if r := l.runner.Load(); r != nil {
			r.HandleOOBInteraction(token, in)
		}
	}
	var err error
	l.http, err = oob.ListenHTTP("127.0.0.1:0", oob.HTTPOptions{DNSDomain: benchDomainIf(withDNS)}, sink)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.http.Close() })
	l.publicURL = benchCallbackURL("http://" + l.http.Addr().String())
	if withDNS {
		l.dns, err = oob.ListenDNS("127.0.0.1:0", oob.DNSOptions{Domain: benchDomain, AnswerIPv4: net.IPv4(127, 0, 0, 1)}, sink)
		require.NoError(t, err)
		t.Cleanup(func() { _ = l.dns.Close() })
		res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", l.dns.Addr().String())
		}}
		b.lookupIP = func(ctx context.Context, host string) (string, error) {
			ips, err := res.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return "", &net.DNSError{Err: "no address", Name: host}
			}
			return ips[0].IP.String(), nil
		}
		b.resolve = func(ctx context.Context, host string) error {
			_, err := res.LookupHost(ctx, host)
			return err
		}
	}
	return l
}

func benchDomainIf(on bool) string {
	if on {
		return benchDomain
	}
	return ""
}

// newBenchRunner makes the runner for a scan of b that uses l, waiting wait for late callbacks.
func newBenchRunner(b *ssrfBench, l *benchListener, withDNS bool, wait time.Duration, categories ...string) *Runner {
	cfg := b.config(categories...)
	cfg.RunID = l.runID
	cfg.Settings.OOBServerURL = l.publicURL
	r := New(cfg, b.client())
	r.UseOOBListener(benchDomainIf(withDNS))
	r.SetOOBWait(wait)
	l.runner.Store(r)
	return r
}

// The bench scanned with the self-hosted listeners: every blind SSRF it has is found by its
// callback alone, at the endpoint and parameter it was sent to; the open redirect and the endpoint
// that never fetches are not reported; nor are forged or foreign callbacks.
func TestOOBListener_BenchEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("scans the SSRF bench")
	}
	b := newSSRFBench(t)
	l := startBenchListener(t, b, "bench-run", true)
	r := newBenchRunner(b, l, true, 3*time.Second)

	// Forged callbacks while the scan runs: a token nobody sent, and one for another run.
	noKeepAlive := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	forgedDone := make(chan struct{})
	forged := func() {
		defer close(forgedDone)
		for _, p := range []string{
			"/api/oob/bench-run/" + oob.NewToken(),
			"/api/oob/other-run/" + oob.NewToken(),
			"/api/oob/" + oob.NewToken(),
		} {
			resp, err := noKeepAlive.Get("http://" + l.http.Addr().String() + p)
			if err == nil {
				_ = resp.Body.Close()
			}
		}
	}
	go forged()

	s := runBench(t, r)
	<-forgedDone
	tp, _, fp := b.report(t, s)
	assert.Zero(t, fp, "a clean endpoint was reported")

	for _, ep := range []string{"/fetch", "/blind", "/hook", "/referer", "/json", "/xml", "/import", "/filtered", "/delayed", "/dns"} {
		require.NotEmpty(t, s.oob[ep], "%s: blind SSRF not found by its callback", ep)
		f := s.oob[ep][0]
		assert.Contains(t, f.Message, ep, "the finding names the endpoint")
		assert.Contains(t, f.Evidence, "source=127.0.0.1", "the finding shows who called back")
	}
	assert.Contains(t, s.oob["/fetch"][0].Message, "field url")
	assert.Contains(t, s.oob["/hook"][0].Message, "X-Webhook-Url")
	assert.Contains(t, s.oob["/referer"][0].Message, "header Referer")
	assert.Contains(t, s.oob["/dns"][0].Evidence, "protocol=dns")
	assert.Contains(t, s.oob["/import"][0].CWEIDs, "CWE-611")
	assert.Contains(t, s.oob["/blind"][0].CWEIDs, "CWE-918")
	assert.Empty(t, s.oob["/late"], "a callback after the wait cannot be reported")
	assert.Equal(t, len(ssrfBenchVulnerable)-1, tp)
	assert.Equal(t, int64(tp), r.OOBConfirmed()-int64(extraFindings(s)))
}

// extraFindings is the number of OOB findings past the first of each endpoint (several payloads
// of one endpoint can each call back).
func extraFindings(s benchScore) int {
	n := 0
	for _, fs := range s.oob {
		n += len(fs) - 1
	}
	return n
}

// Without an OOB server a scan sends no OOB payload at all: none would be seen, and before, they
// pointed at the target's own loopback.
func TestOOB_NoServerSendsNoOOBPayloads(t *testing.T) {
	b := newSSRFBench(t)
	var sawCallbackURL atomic.Bool
	wrapped := b.srv.Config.Handler
	b.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.Contains(req.URL.String(), "api/oob") || strings.Contains(req.Header.Get("Referer"), "api/oob") {
			sawCallbackURL.Store(true)
		}
		wrapped.ServeHTTP(w, req)
	})
	cfg := b.config()
	cfg.Endpoints = cfg.Endpoints[:2] // /fetch, /blind
	r := New(cfg, b.client())
	status, ok := r.oobStatus()
	assert.False(t, ok)
	assert.Contains(t, status, "OFF")
	s := runBench(t, r)
	assert.Empty(t, s.oob)
	assert.False(t, sawCallbackURL.Load(), "an OOB payload was sent without an OOB server")
}

// The run's log says whether OOB detection is on: a server whose callbacks the scan does not
// receive is reported as unseen, never as a clean scan.
func TestOOBStatus(t *testing.T) {
	r := New(&swagger.Config{Settings: swagger.Settings{OOBServerURL: "https://collab.example"}}, nil)
	defer r.Close()
	status, ok := r.oobStatus()
	assert.False(t, ok)
	assert.Contains(t, status, "does not receive")

	r.UseOOBListener("Oob.Example.")
	status, ok = r.oobStatus()
	assert.True(t, ok)
	assert.Contains(t, status, "on (HTTP https://collab.example, DNS *.oob.example)")

	off := New(&swagger.Config{Settings: swagger.Settings{
		Profiles:          []swagger.FuzzingProfile{swagger.ProfileMalicious},
		PayloadCategories: map[swagger.FuzzingProfile][]string{swagger.ProfileMalicious: {payloads.CatMaliciousSQLi}},
	}}, nil)
	defer off.Close()
	status, ok = off.oobStatus()
	assert.True(t, ok)
	assert.Contains(t, status, "not selected")
}

// TestOOBBench prints the bench's scores, for the PR's measurements:
// SWAZZ_OOB_BENCH=1 go test ./internal/runner -run TestOOBBench -v
func TestOOBBench(t *testing.T) {
	if os.Getenv("SWAZZ_OOB_BENCH") == "" {
		t.Skip("set SWAZZ_OOB_BENCH=1")
	}
	for _, mode := range []struct {
		name string
		dns  bool
		wait time.Duration
	}{{"http", false, 5 * time.Second}, {"http+dns", true, 5 * time.Second}, {"http+dns, 25s wait", true, 25 * time.Second}} {
		t.Run(mode.name, func(t *testing.T) {
			b := newSSRFBench(t)
			b.lateDelay = 12 * time.Second
			l := startBenchListener(t, b, "bench-run", mode.dns)
			r := newBenchRunner(b, l, mode.dns, mode.wait)
			start := time.Now()
			s := runBench(t, r)
			b.report(t, s)
			t.Logf("  scan took %s, requests %d", time.Since(start).Round(time.Second), r.GetStats().TotalRequests)
		})
	}
}
