// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package oob

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/time/rate"
)

// The self-hosted OOB listener (swazz-engine start --oob-listen) receives the callbacks of the
// payloads a CLI scan sends, as the coordinator's /api/oob route does for dashboard scans.
//
// Threat model. Anyone who can reach the listener can send it anything: it is a public endpoint
// by design, since the target must reach it.
//   - It only records. It never makes a request, follows a redirect or resolves a name for a
//     caller, so it cannot be used as a proxy or to reach what only the scanner can reach.
//   - Its answer is the same constant text whether the token exists or not, so it cannot be used
//     to learn which tokens are live, nor to reflect content to a third party.
//   - A callback counts only for a token the run itself sent and has not yet matched (122 random
//     bits), and only for that run: forged and replayed callbacks are ignored by the run.
//   - It keeps no request body, and of the rest only short, cleaned fields (Interaction.Clean).
//   - Requests are rate limited and time limited: a flood is answered 429 and dropped, it does
//     not grow memory or reach the run.
// Non-goals: it does not tell the target apart from anything else that acted on the payload (a
// proxy, a link scanner, a log pipeline); the finding shows the peer address and User-Agent for
// that. It does not use TLS: put a TLS-terminating proxy in front for an https callback URL.

// CallbackPathPrefix is the path a callback URL starts with, the same as the coordinator's route.
const CallbackPathPrefix = "/api/oob/"

// constantReply is the body of every listener answer.
const constantReply = "ok\n"

// HTTPOptions configures an HTTP listener.
type HTTPOptions struct {
	// DNSDomain, when set, also matches a token given as the first label of the Host header
	// (<token>.<DNSDomain>), for a callback that came through the DNS listener's answer.
	DNSDomain string
	// RatePerSecond and Burst bound the callbacks accepted; 0 uses the defaults.
	RatePerSecond float64
	Burst         int
}

const (
	defaultHTTPRate  = 50
	defaultHTTPBurst = 200
)

// NewHTTPHandler returns the handler of an HTTP OOB listener, passing each callback that names a
// token to sink.
func NewHTTPHandler(opts HTTPOptions, sink Sink) http.Handler {
	limit := opts.RatePerSecond
	if limit <= 0 {
		limit = defaultHTTPRate
	}
	burst := opts.Burst
	if burst <= 0 {
		burst = defaultHTTPBurst
	}
	limiter := rate.NewLimiter(rate.Limit(limit), burst)
	domain := normalizeDomain(opts.DNSDomain)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		if !limiter.Allow() {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		runID, token, ok := tokenFromPath(r.URL.Path)
		if !ok && domain != "" {
			token, ok = tokenFromName(hostOnly(r.Host), domain)
		}
		if ok && sink != nil {
			sink(runID, token, Interaction{
				Protocol:   ProtocolHTTP,
				RemoteAddr: r.RemoteAddr,
				Method:     r.Method,
				UserAgent:  r.UserAgent(),
				At:         time.Now(),
			}.Clean())
		}
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(constantReply))
		}
	})
}

// tokenFromPath reads /api/oob/<runId>/<token> or /api/oob/<token>; anything after the token is
// ignored, since a vulnerable target may append to the URL it was given.
func tokenFromPath(path string) (runID, token string, ok bool) {
	i := strings.Index(path, CallbackPathPrefix)
	if i < 0 {
		return "", "", false
	}
	parts := strings.Split(path[i+len(CallbackPathPrefix):], "/")
	if len(parts) >= 2 {
		if tok, ok := ParseToken(parts[1]); ok && parts[0] != "" {
			return parts[0], tok, true
		}
	}
	if tok, ok := ParseToken(parts[0]); ok {
		return "", tok, true
	}
	return "", "", false
}

// tokenFromName reads the token from the label directly left of domain in name (both already
// normalized): <token>.<domain>, or <anything>.<token>.<domain>.
func tokenFromName(name, domain string) (string, bool) {
	if domain == "" || !strings.HasSuffix(name, "."+domain) {
		return "", false
	}
	rest := strings.TrimSuffix(name, "."+domain)
	if i := strings.LastIndexByte(rest, '.'); i >= 0 {
		rest = rest[i+1:]
	}
	return ParseToken(rest)
}

// normalizeDomain lowercases a DNS name and drops its trailing dot, so names are compared in one
// form whatever case a resolver sends them in (DNS 0x20 mixes it on purpose).
func normalizeDomain(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		hostport = h
	}
	return normalizeDomain(hostport)
}

// HTTPListener is a running HTTP OOB listener.
type HTTPListener struct {
	srv *http.Server
	ln  net.Listener
}

// ListenHTTP starts an HTTP OOB listener on addr.
func ListenHTTP(addr string, opts HTTPOptions, sink Sink) (*HTTPListener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           NewHTTPHandler(opts, sink),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	l := &HTTPListener{srv: srv, ln: ln}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = ln.Close()
		}
	}()
	return l, nil
}

// Addr is the address the listener is bound to.
func (l *HTTPListener) Addr() net.Addr { return l.ln.Addr() }

// Close stops the listener, waiting briefly for callbacks being answered.
func (l *HTTPListener) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return l.srv.Shutdown(ctx)
}
