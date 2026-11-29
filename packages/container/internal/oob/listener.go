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
	"sync"
	"sync/atomic"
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
//   - Requests are rate limited and time limited, and at most maxHTTPConns connections are open
//     at once: a flood is answered 429 and dropped, it does not grow memory or reach the run.
//     Drops are counted (Dropped), and the run warns that its results may be incomplete.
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
	// OnFirstDrop, when set, is called once, the first time a callback is dropped by the rate
	// limit or the connection cap, so the run can warn that its results may be incomplete.
	OnFirstDrop func()
}

const (
	defaultHTTPRate  = 50
	defaultHTTPBurst = 200
	// maxHTTPConns bounds the connections a listener holds open at once: the rate limit counts
	// requests, and a slow or idle connection costs a goroutine and a descriptor without one. A
	// connection over the cap is closed at once and counted as a drop (connLimitListener).
	maxHTTPConns = 256
)

// dropCounter counts callbacks a listener dropped, calling onFirst at the first.
type dropCounter struct {
	n       atomic.Int64
	once    sync.Once
	onFirst func()
}

func (d *dropCounter) drop() {
	d.n.Add(1)
	if d.onFirst != nil {
		d.once.Do(d.onFirst)
	}
}

type httpHandler struct {
	limiter *rate.Limiter
	domain  string
	sink    Sink
	dropped dropCounter
}

// NewHTTPHandler returns the handler of an HTTP OOB listener, passing each callback that names a
// token to sink.
func NewHTTPHandler(opts HTTPOptions, sink Sink) http.Handler { return newHTTPHandler(opts, sink) }

func newHTTPHandler(opts HTTPOptions, sink Sink) *httpHandler {
	limit := opts.RatePerSecond
	if limit <= 0 {
		limit = defaultHTTPRate
	}
	burst := opts.Burst
	if burst <= 0 {
		burst = defaultHTTPBurst
	}
	h := &httpHandler{limiter: rate.NewLimiter(rate.Limit(limit), burst), domain: normalizeDomain(opts.DNSDomain), sink: sink}
	h.dropped.onFirst = opts.OnFirstDrop
	return h
}

func (h *httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	if !h.limiter.Allow() {
		h.dropped.drop()
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	runID, token, ok := tokenFromPath(r.URL.Path)
	if !ok && h.domain != "" {
		token, ok = tokenFromName(hostOnly(r.Host), h.domain)
	}
	if ok && h.sink != nil {
		h.sink(runID, token, Interaction{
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
}

// tokenFromPath reads /api/oob/<runId>/<token> or /api/oob/<token>; anything after the token is
// ignored, since a vulnerable target may append to the URL it was given. The run ID is cleaned
// (CleanRunID): it is attacker-controlled and gets logged.
func tokenFromPath(path string) (runID, token string, ok bool) {
	i := strings.Index(path, CallbackPathPrefix)
	if i < 0 {
		return "", "", false
	}
	parts := strings.Split(path[i+len(CallbackPathPrefix):], "/")
	if len(parts) >= 2 {
		if tok, ok := ParseToken(parts[1]); ok && parts[0] != "" {
			return CleanRunID(parts[0]), tok, true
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
	srv     *http.Server
	ln      net.Listener
	handler *httpHandler
	done    chan struct{} // closed when Serve has returned
}

// ListenHTTP starts an HTTP OOB listener on addr.
func ListenHTTP(addr string, opts HTTPOptions, sink Sink) (*HTTPListener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	h := newHTTPHandler(opts, sink)
	srv := &http.Server{
		Handler: h,
		// A callback is one short request: a connection that sends nothing, or stays open after
		// its request, gives its place under maxHTTPConns back quickly.
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	l := &HTTPListener{srv: srv, ln: ln, handler: h, done: make(chan struct{})}
	go func() {
		defer close(l.done)
		if err := srv.Serve(newConnLimitListener(ln, maxHTTPConns, &h.dropped)); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = ln.Close()
		}
	}()
	return l, nil
}

// Addr is the address the listener is bound to.
func (l *HTTPListener) Addr() net.Addr { return l.ln.Addr() }

// Dropped is the number of callbacks the listener dropped at its rate limit or connection cap.
func (l *HTTPListener) Dropped() int64 { return l.handler.dropped.n.Load() }

// Close stops the listener: it waits briefly for callbacks being answered, then closes the
// connections still open, and returns once the server has stopped.
func (l *HTTPListener) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := l.srv.Shutdown(ctx)
	if err != nil {
		err = l.srv.Close()
	}
	<-l.done
	return err
}

// connLimitListener holds at most limit connections open at once. One accepted over the cap is
// closed at once and counted in dropped, with the rate limit's drops: unlike a listener that
// waits for a free place (netutil.LimitListener), a flood of idle connections cannot hold back
// callbacks unseen.
type connLimitListener struct {
	net.Listener
	sem     chan struct{}
	dropped *dropCounter
}

func newConnLimitListener(ln net.Listener, limit int, dropped *dropCounter) *connLimitListener {
	return &connLimitListener{Listener: ln, sem: make(chan struct{}, limit), dropped: dropped}
}

func (l *connLimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitedConn{Conn: c, release: func() { <-l.sem }}, nil
		default:
			l.dropped.drop()
			_ = c.Close()
		}
	}
}

// limitedConn gives its place under the cap back when it is closed, once.
type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
