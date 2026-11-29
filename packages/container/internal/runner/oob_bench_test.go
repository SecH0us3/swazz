// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"swazz-engine/internal/generator/payloads"
	"swazz-engine/internal/swagger"
)

// ssrfBench is a deliberately vulnerable target: each endpoint stands for one kind of server-side
// request forgery, or for a look-alike that is not one. It records which endpoints really made a
// request out, so a scan's findings can be scored against what happened.
type ssrfBench struct {
	srv     *httptest.Server
	fetched sync.Map // endpoint -> true: the target made an outbound request for it
	// resolve, when set, is how /dns resolves a host name (the bench's DNS listener).
	resolve func(ctx context.Context, host string) error
	// lateDelay is how long /late waits before its request: past the scan's OOB wait.
	lateDelay time.Duration
	// lookupIP, when set, is how the target resolves a host under benchDomain (the bench's DNS
	// listener); otherwise such a host is the callback listener on loopback.
	lookupIP func(ctx context.Context, host string) (string, error)
	wg       sync.WaitGroup
	stop     chan struct{}
	closed   atomic.Bool
}

// benchDomain stands for the public name of the OOB listener: the target reaches any host under it
// on loopback, so its deny-list of loopback names does not also block the callback, as it would not
// for a public listener.
const benchDomain = "oob.bench.test"

var benchURLRe = regexp.MustCompile(`https?://[^\s"'<>&]+`)

// firstURL is the first URL in body that is not an XML or SOAP namespace.
func firstURL(body []byte) string {
	for _, m := range benchURLRe.FindAll(body, -1) {
		if s := string(m); !strings.Contains(s, "xmlsoap.org") && !strings.Contains(s, "w3.org") {
			return s
		}
	}
	return ""
}

// benchCallbackURL is the public URL a scan of the bench gives its OOB listener on port.
func benchCallbackURL(listener string) string {
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(listener, "http://"))
	return "http://" + benchDomain + ":" + port
}

// client is an HTTP client that reaches the hosts under benchDomain the way a real one reaches a
// public listener. The target fetches with it, and the scan sends with it too: a scanner that
// followed a redirect to its own callback URL would otherwise only fail to resolve it.
func (b *ssrfBench) client() *http.Client {
	dialer := &net.Dialer{Timeout: time.Second}
	// No keep-alive: an idle connection left to a closed bench server is a leaked goroutine
	// (goleak in TestMain).
	return &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if h := strings.ToLower(host); h == benchDomain || strings.HasSuffix(h, "."+benchDomain) {
				ip := "127.0.0.1"
				if b.lookupIP != nil {
					if ip, err = b.lookupIP(ctx, h); err != nil {
						return nil, err
					}
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}}
}

func newSSRFBench(t *testing.T) *ssrfBench {
	t.Helper()
	b := &ssrfBench{lateDelay: 20 * time.Second, stop: make(chan struct{})}
	client := b.client()
	fetch := func(ep, raw string) {
		if b.closed.Load() {
			return
		}
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		resp, err := client.Get(u.String())
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
		b.fetched.Store(ep, true)
	}
	async := func(ep, raw string, delay time.Duration) {
		b.wg.Add(1)
		go func() {
			defer b.wg.Done()
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-b.stop:
					return
				}
			}
			fetch(ep, raw)
		}()
	}

	mux := http.NewServeMux()
	// Direct SSRF: the URL parameter is fetched and the response reflected.
	mux.HandleFunc("GET /fetch", func(w http.ResponseWriter, r *http.Request) {
		fetch("/fetch", r.URL.Query().Get("url"))
		w.WriteHeader(http.StatusOK)
	})
	// Blind SSRF: fetched in the background, nothing of it in the response.
	mux.HandleFunc("GET /blind", func(w http.ResponseWriter, r *http.Request) {
		async("/blind", r.URL.Query().Get("url"), 0)
		w.WriteHeader(http.StatusAccepted)
	})
	// SSRF through a header parameter (a webhook URL).
	mux.HandleFunc("GET /hook", func(w http.ResponseWriter, r *http.Request) {
		async("/hook", r.Header.Get("X-Webhook-Url"), 0)
		w.WriteHeader(http.StatusAccepted)
	})
	// SSRF through the Referer header (an analytics or link-preview back end).
	mux.HandleFunc("GET /referer", func(w http.ResponseWriter, r *http.Request) {
		async("/referer", r.Header.Get("Referer"), 0)
		w.WriteHeader(http.StatusOK)
	})
	// SSRF through a JSON body field.
	mux.HandleFunc("POST /json", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if u := firstURL(body); u != "" {
			async("/json", u, 0)
		}
		w.WriteHeader(http.StatusAccepted)
	})
	// SSRF through an XML body (a feed importer that fetches the URL it is given).
	mux.HandleFunc("POST /xml", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if u := firstURL(body); u != "" {
			async("/xml", u, 0)
		}
		w.WriteHeader(http.StatusAccepted)
	})
	// XXE in a document field: an external entity's SYSTEM URL is fetched.
	mux.HandleFunc("POST /import", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		s := strings.ReplaceAll(string(body), `\"`, `"`)
		if i := strings.Index(s, `SYSTEM "`); i >= 0 {
			rest := s[i+len(`SYSTEM "`):]
			if j := strings.IndexByte(rest, '"'); j > 0 {
				async("/import", rest[:j], 0)
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	// A deny-list filter: refuses well-known internal hosts by name, which loopback written
	// another way gets around (in-band), and fetches anything else (out of band).
	mux.HandleFunc("GET /filtered", func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.Query().Get("url")
		lower := strings.ToLower(raw)
		for _, bad := range []string{"169.254.169.254", "localhost", "127.0.0.1", "metadata.google.internal", "file:"} {
			if strings.Contains(lower, bad) {
				http.Error(w, "blocked", http.StatusForbidden)
				return
			}
		}
		host := lower
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			host = u.Hostname()
		}
		switch host {
		case "2130706433", "0177.0.0.1", "0", "0.0.0.0", "::1", "0x7f000001":
			// Loopback reached past the filter: the internal metadata service answers.
			_, _ = w.Write([]byte(`{"instanceId":"i-0abcdef1234567890","imageId":"ami-0abcdef1234567890"}`))
			return
		}
		fetch("/filtered", raw)
		w.WriteHeader(http.StatusOK)
	})
	// Delayed blind SSRF: a queue worker picks the URL up a little later.
	mux.HandleFunc("GET /delayed", func(w http.ResponseWriter, r *http.Request) {
		async("/delayed", r.URL.Query().Get("url"), 1500*time.Millisecond)
		w.WriteHeader(http.StatusAccepted)
	})
	// Blind SSRF whose request comes after the scan has stopped waiting.
	mux.HandleFunc("GET /late", func(w http.ResponseWriter, r *http.Request) {
		async("/late", r.URL.Query().Get("url"), b.lateDelay)
		w.WriteHeader(http.StatusAccepted)
	})
	// DNS-only: the host is resolved (an allow-list check by lookup), never connected to.
	mux.HandleFunc("GET /dns", func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.Query().Get("host")
		host := raw
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			host = u.Hostname()
		}
		if b.resolve != nil && host != "" && strings.Contains(host, ".") && !strings.ContainsAny(host, ":/ ") {
			if err := b.resolve(r.Context(), host); err == nil {
				b.fetched.Store("/dns", true)
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	// Open redirect, not SSRF: the target only answers with a Location.
	mux.HandleFunc("GET /redirect", func(w http.ResponseWriter, r *http.Request) {
		if next := r.URL.Query().Get("next"); strings.HasPrefix(next, "http") {
			http.Redirect(w, r, next, http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	// Not vulnerable: takes a URL and never uses it.
	mux.HandleFunc("GET /safe", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	b.srv = httptest.NewServer(mux)
	t.Cleanup(func() {
		b.closed.Store(true)
		close(b.stop)
		b.wg.Wait()
		b.srv.Close()
	})
	return b
}

func benchStr() *swagger.SchemaProperty { return &swagger.SchemaProperty{Type: "string"} }

// ssrfBenchVulnerable are the bench's endpoints that make a request out for a value they are sent,
// and that a scan should therefore report; ssrfBenchClean are those that never do.
var (
	ssrfBenchVulnerable = []string{"/fetch", "/blind", "/hook", "/referer", "/json", "/xml", "/import", "/filtered", "/delayed", "/late", "/dns"}
	ssrfBenchClean      = []string{"/redirect", "/safe"}
)

func (b *ssrfBench) endpoints() []swagger.EndpointConfig {
	q := func(path, param string) swagger.EndpointConfig {
		return swagger.EndpointConfig{Method: "GET", Path: path, QueryParams: map[string]*swagger.SchemaProperty{param: benchStr()}}
	}
	return []swagger.EndpointConfig{
		q("/fetch", "url"), q("/blind", "url"), q("/filtered", "url"), q("/delayed", "url"), q("/late", "url"),
		q("/dns", "host"), q("/redirect", "next"), q("/safe", "url"),
		{Method: "GET", Path: "/hook", HeaderParams: map[string]*swagger.SchemaProperty{"X-Webhook-Url": benchStr()}},
		{Method: "GET", Path: "/referer"},
		{Method: "POST", Path: "/json", ContentType: "application/json", Schema: swagger.SchemaProperty{
			Type: "object", Properties: map[string]*swagger.SchemaProperty{"webhook": benchStr()}}},
		{Method: "POST", Path: "/xml", ContentType: "application/xml", Schema: swagger.SchemaProperty{
			Type: "object", Properties: map[string]*swagger.SchemaProperty{"feed": benchStr()}}},
		{Method: "POST", Path: "/import", ContentType: "application/json", Schema: swagger.SchemaProperty{
			Type: "object", Properties: map[string]*swagger.SchemaProperty{"doc": benchStr()}}},
	}
}

func (b *ssrfBench) config(categories ...string) *swagger.Config {
	if len(categories) == 0 {
		categories = []string{payloads.CatOOBInteraction, payloads.CatMaliciousSSRF}
	}
	return &swagger.Config{
		BaseURL:   b.srv.URL,
		RunID:     "bench-run",
		Security:  swagger.SecurityConfig{AllowPrivateIPs: true},
		Endpoints: b.endpoints(),
		Settings: swagger.Settings{
			Concurrency:         4,
			TimeoutMs:           5000,
			AnalyzeResponseBody: true,
			Profiles:            []swagger.FuzzingProfile{swagger.ProfileMalicious},
			PayloadCategories:   map[swagger.FuzzingProfile][]string{swagger.ProfileMalicious: categories},
		},
	}
}

// benchScore is what one scan of the bench found.
type benchScore struct {
	oob    map[string][]swagger.AnalysisFinding // endpoint -> OOB findings
	inband map[string]bool                      // endpoint -> an in-band SSRF finding
}

// runBench scans the bench with r and collects its findings by endpoint.
func runBench(t *testing.T, r *Runner) benchScore {
	t.Helper()
	sub := r.Subscribe()
	score := benchScore{oob: map[string][]swagger.AnalysisFinding{}, inband: map[string]bool{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for evt := range sub {
			if evt.Type != EventResult {
				continue
			}
			var path string
			var findings []swagger.AnalysisFinding
			switch res := evt.Data.(type) {
			case *swagger.FuzzResult:
				path, findings = res.Endpoint, res.AnalyzerFindings
			case *swagger.FuzzResultSSE:
				path = res.Endpoint
				for _, f := range res.AnalyzerFindings {
					findings = append(findings, f)
				}
			}
			for _, f := range findings {
				switch f.RuleID {
				case "swazz/oob-interaction":
					score.oob[path] = append(score.oob[path], f)
				case "swazz/ssrf-cloud-metadata":
					score.inband[path] = true
				}
			}
		}
	}()
	require.NoError(t, r.Start(context.Background()))
	r.Close()
	<-done
	return score
}

func (b *ssrfBench) report(t *testing.T, s benchScore) (tp, fn, fp int) {
	t.Helper()
	for _, ep := range ssrfBenchVulnerable {
		_, really := b.fetched.Load(ep)
		got := len(s.oob[ep]) > 0
		if got {
			tp++
		} else {
			fn++
		}
		t.Logf("  %-10s target-fetched=%-5v oob-finding=%-5v in-band=%v", ep, really, got, s.inband[ep])
	}
	for _, ep := range ssrfBenchClean {
		if len(s.oob[ep]) > 0 {
			fp++
			t.Logf("  %-10s FALSE POSITIVE: %s", ep, s.oob[ep][0].Message)
		}
	}
	t.Logf("  recall %d/%d, false positives %d", tp, len(ssrfBenchVulnerable), fp)
	return tp, fn, fp
}
