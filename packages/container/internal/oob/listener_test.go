// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package oob

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

// Tokens are unguessable and parse back to themselves in every form a callback brings them in.
// Run with -count=100: generation is random.
func TestNewToken_UniqueAndParsable(t *testing.T) {
	seen := make(map[string]bool, 2000)
	for range 2000 {
		tok := NewToken()
		require.False(t, seen[tok], "duplicate token")
		seen[tok] = true
		require.Len(t, tok, 36)
		assert.Equal(t, byte('4'), tok[14], "a version 4 (random) UUID")
		for _, form := range []string{tok, strings.ToUpper(tok), TokenLabel(tok), strings.ToUpper(TokenLabel(tok))} {
			got, ok := ParseToken(form)
			require.True(t, ok, form)
			require.Equal(t, tok, got)
		}
	}
}

func TestParseToken_RejectsOtherForms(t *testing.T) {
	tok := NewToken()
	for _, bad := range []string{"", "x", "urn:uuid:" + tok, "{" + tok + "}", tok + "0", tok[:35], strings.Repeat("g", 32), "../" + tok} {
		_, ok := ParseToken(bad)
		assert.False(t, ok, bad)
	}
}

type sinkRec struct {
	mu   sync.Mutex
	got  []string
	runs []string
	ins  []Interaction
}

// tokens is what the sink got so far, read under its lock: the listeners call it from their own
// goroutines.
func (s *sinkRec) tokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

func (s *sinkRec) sink(runID, token string, in Interaction) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, token)
	s.runs = append(s.runs, runID)
	s.ins = append(s.ins, in)
}

func TestHTTPHandler_TokenForms(t *testing.T) {
	tok := NewToken()
	cases := []struct {
		name, method, path, host, wantRun string
		want                              bool
	}{
		{"run and token", "GET", "/api/oob/run-1/" + tok, "", "run-1", true},
		{"token only", "POST", "/api/oob/" + tok, "", "", true},
		{"suffix appended by the target", "GET", "/api/oob/run-1/" + tok + "/x.dtd", "", "run-1", true},
		{"behind a path prefix", "GET", "/hooks/api/oob/run-1/" + tok, "", "run-1", true},
		{"upper-case token", "GET", "/api/oob/run-1/" + strings.ToUpper(tok), "", "run-1", true},
		{"host label", "GET", "/", TokenLabel(tok) + ".OOB.Example.:8099", "", true},
		{"no token", "GET", "/api/oob/run-1/not-a-token", "", "", false},
		{"other path", "GET", "/" + tok, "", "", false},
		{"host outside the zone", "GET", "/", TokenLabel(tok) + ".evil.example", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &sinkRec{}
			h := NewHTTPHandler(HTTPOptions{DNSDomain: "oob.example"}, rec.sink)
			req := httptest.NewRequest(c.method, "http://listener"+c.path, strings.NewReader("body is not kept"))
			if c.host != "" {
				req.Host = c.host
			}
			req.Header.Set("User-Agent", "Java/17\x00\x1b[31m")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			// The same answer whatever came in: no oracle for live tokens, nothing reflected.
			assert.Equal(t, http.StatusOK, w.Code)
			assert.Equal(t, constantReply, w.Body.String())
			if !c.want {
				assert.Empty(t, rec.got)
				return
			}
			require.Equal(t, []string{tok}, rec.got)
			assert.Equal(t, c.wantRun, rec.runs[0])
			in := rec.ins[0]
			assert.Equal(t, ProtocolHTTP, in.Protocol)
			assert.Equal(t, c.method, in.Method)
			assert.Equal(t, "Java/17[31m", in.UserAgent, "control characters are stripped")
			assert.NotEmpty(t, in.RemoteAddr)
			assert.False(t, in.At.IsZero())
		})
	}
}

func TestHTTPHandler_RateLimited(t *testing.T) {
	rec := &sinkRec{}
	h := NewHTTPHandler(HTTPOptions{RatePerSecond: 0.001, Burst: 3}, rec.sink)
	codes := map[int]int{}
	for range 10 {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/api/oob/"+NewToken(), nil))
		codes[w.Code]++
	}
	assert.Equal(t, 3, codes[http.StatusOK])
	assert.Equal(t, 7, codes[http.StatusTooManyRequests])
	assert.Len(t, rec.got, 3, "a callback over the limit does not reach the run")
}

func TestHTTPHandler_DropsAreCounted(t *testing.T) {
	var first atomic.Int32
	h := newHTTPHandler(HTTPOptions{RatePerSecond: 0.001, Burst: 1, OnFirstDrop: func() { first.Add(1) }}, nil)
	for range 4 {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/oob/"+NewToken(), nil))
	}
	assert.EqualValues(t, 3, h.dropped.n.Load())
	assert.EqualValues(t, 1, first.Load(), "the first drop is announced once")
}

func TestHTTPHandler_RunIDCleaned(t *testing.T) {
	rec := &sinkRec{}
	h := NewHTTPHandler(HTTPOptions{}, rec.sink)
	tok := NewToken()
	run := "evil%1b%5b31m%0d%0a" + strings.Repeat("r", 500)
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/oob/"+run+"/"+tok, nil))
	require.Len(t, rec.runs, 1)
	assert.LessOrEqual(t, len(rec.runs[0]), MaxRunIDBytes)
	assert.True(t, strings.HasPrefix(rec.runs[0], "evil[31m"), "control characters are stripped: %q", rec.runs[0])
}

func TestTokensIn(t *testing.T) {
	tok := NewToken()
	label := TokenLabel(tok)
	for _, s := range []string{
		"/api/oob/run/" + tok,
		"/api/oob/run/" + strings.ToUpper(tok),
		"//api/oob/" + label,
		strings.ToUpper(label) + ".oob.example",
		"x?u=" + tok + "&y",
	} {
		assert.Equal(t, []string{tok}, TokensIn(s), s)
	}
	assert.Empty(t, TokensIn("/api/oob/run/not-a-token"))
	assert.Empty(t, TokensIn(tok[:35]))
}

func TestListenHTTP_CloseEndsStalledConnections(t *testing.T) {
	l, err := ListenHTTP("127.0.0.1:0", HTTPOptions{}, nil)
	require.NoError(t, err)
	conn, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	// Half a request: the connection is active, and Shutdown alone would wait for it.
	_, err = conn.Write([]byte("GET /api/oob/x HTTP/1.1\r\nHost: a\r\n"))
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	_ = l.Close()
	assert.Less(t, time.Since(start), 4*time.Second)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	assert.Error(t, err, "the stalled connection is closed")
}

func TestListenHTTP_ServesAndCloses(t *testing.T) {
	rec := &sinkRec{}
	l, err := ListenHTTP("127.0.0.1:0", HTTPOptions{}, rec.sink)
	require.NoError(t, err)
	tok := NewToken()
	resp, err := http.Get("http://" + l.Addr().String() + "/api/oob/r/" + tok)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, constantReply, string(body))
	assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	require.NoError(t, l.Close())
	assert.Equal(t, []string{tok}, rec.tokens())
	_, err = http.Get("http://" + l.Addr().String() + "/api/oob/r/" + tok)
	assert.Error(t, err, "closed")
}

func query(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	require.NoError(t, b.StartQuestions())
	require.NoError(t, b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET}))
	out, err := b.Finish()
	require.NoError(t, err)
	return out
}

func parseReply(t *testing.T, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	require.NoError(t, m.Unpack(b))
	return m
}

func TestDNSHandler(t *testing.T) {
	tok := NewToken()
	rec := &sinkRec{}
	h := newDNSHandler(DNSOptions{Domain: "OOB.example.", AnswerIPv4: net.IPv4(203, 0, 113, 5)}, rec.sink)

	// A token's name, in the mixed case a resolver sends (DNS 0x20): answered, and reported.
	q := query(t, strings.ToUpper(TokenLabel(tok)[:8])+TokenLabel(tok)[8:]+".oOb.ExAmple.", dnsmessage.TypeA)
	reply := h.answer(q, "198.51.100.9:5353")
	m := parseReply(t, reply)
	assert.Equal(t, uint16(0x1234), m.ID)
	assert.True(t, m.Response)
	assert.True(t, m.Authoritative)
	assert.Equal(t, dnsmessage.RCodeSuccess, m.RCode)
	require.Len(t, m.Answers, 1)
	assert.Equal(t, [4]byte{203, 0, 113, 5}, m.Answers[0].Body.(*dnsmessage.AResource).A)
	assert.Zero(t, m.Answers[0].Header.TTL, "not cached: every lookup reaches the listener")
	// No amplification: the answer is about the size of the question.
	assert.LessOrEqual(t, len(reply), len(q)+20)
	require.Equal(t, []string{tok}, rec.got)
	assert.Equal(t, ProtocolDNS, rec.ins[0].Protocol)
	assert.Equal(t, "A", rec.ins[0].QType)
	assert.Equal(t, "198.51.100.9:5353", rec.ins[0].RemoteAddr)

	// AAAA without an IPv6 answer: the name exists, with no address.
	m = parseReply(t, h.answer(query(t, "x."+TokenLabel(tok)+".oob.example.", dnsmessage.TypeAAAA), "p"))
	assert.Equal(t, dnsmessage.RCodeSuccess, m.RCode)
	assert.Empty(t, m.Answers)

	// Not a token: does not exist, not reported.
	m = parseReply(t, h.answer(query(t, "www.oob.example.", dnsmessage.TypeA), "p"))
	assert.Equal(t, dnsmessage.RCodeNameError, m.RCode)
	assert.Empty(t, m.Answers, "an NXDOMAIN carries no address")
	m = parseReply(t, h.answer(query(t, "www.oob.example.", dnsmessage.TypeAAAA), "p"))
	assert.Equal(t, dnsmessage.RCodeNameError, m.RCode)
	assert.Empty(t, m.Answers)
	// The zone itself exists and answers with the listener's address.
	m = parseReply(t, h.answer(query(t, "oob.example.", dnsmessage.TypeA), "p"))
	assert.Equal(t, dnsmessage.RCodeSuccess, m.RCode)
	assert.Len(t, m.Answers, 1)
	// Outside the zone: refused, never resolved elsewhere (not an open resolver).
	m = parseReply(t, h.answer(query(t, TokenLabel(tok)+".example.com.", dnsmessage.TypeA), "p"))
	assert.Equal(t, dnsmessage.RCodeRefused, m.RCode)
	assert.Empty(t, m.Answers)
	m = parseReply(t, h.answer(query(t, "evil-oob.example.", dnsmessage.TypeA), "p"))
	assert.Equal(t, dnsmessage.RCodeRefused, m.RCode, "a name that only ends like the zone is outside it")
	assert.Len(t, rec.got, 2, "only the two token lookups were reported")

	// Garbage and responses get no answer.
	assert.Nil(t, h.answer([]byte{1, 2, 3}, "p"))
	resp := parseReply(t, reply)
	resp.Response = true
	packed, _ := resp.Pack()
	assert.Nil(t, h.answer(packed, "p"))
}

func TestDNSHandler_RateLimited(t *testing.T) {
	h := newDNSHandler(DNSOptions{Domain: "oob.example", RatePerSecond: 0.001, Burst: 2}, nil)
	answered := 0
	for range 5 {
		if h.answer(query(t, TokenLabel(NewToken())+".oob.example.", dnsmessage.TypeA), "p") != nil {
			answered++
		}
	}
	assert.Equal(t, 2, answered)
	assert.EqualValues(t, 3, h.dropped.n.Load())
}

func TestListenDNS_OverUDP(t *testing.T) {
	rec := &sinkRec{}
	l, err := ListenDNS("127.0.0.1:0", DNSOptions{Domain: "oob.example", AnswerIPv4: net.IPv4(127, 0, 0, 1)}, rec.sink)
	require.NoError(t, err)
	defer func() { require.NoError(t, l.Close()) }()
	conn, err := net.Dial("udp", l.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	tok := NewToken()
	_, err = conn.Write(query(t, TokenLabel(tok)+".oob.example.", dnsmessage.TypeA))
	require.NoError(t, err)
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	require.NoError(t, err)
	m := parseReply(t, buf[:n])
	require.Len(t, m.Answers, 1)
	assert.Equal(t, []string{tok}, rec.tokens())

	_, err = ListenDNS("127.0.0.1:0", DNSOptions{}, nil)
	assert.Error(t, err, "a zone is required")
}

func TestInteractionClean_Bounds(t *testing.T) {
	in := Interaction{Protocol: "gopher", UserAgent: strings.Repeat("é", 400), Method: "GET\r\nX: y"}.Clean()
	assert.Equal(t, ProtocolHTTP, in.Protocol)
	assert.LessOrEqual(t, len(in.UserAgent), MaxInteractionFieldBytes)
	assert.True(t, strings.HasPrefix(in.UserAgent, "éé"))
	assert.Equal(t, "GETX: y", in.Method)
	assert.False(t, in.At.IsZero())
}

// Connections over the cap are closed and counted with the rate limit's drops: a flood of idle
// connections cannot hold callbacks back unseen.
func TestListenHTTP_ConnectionCapCountsDrops(t *testing.T) {
	var first atomic.Int32
	l, err := ListenHTTP("127.0.0.1:0", HTTPOptions{OnFirstDrop: func() { first.Add(1) }}, nil)
	require.NoError(t, err)
	conns := make([]net.Conn, 0, maxHTTPConns)
	defer func() {
		// Reset, not closed: a closed connection waits in TIME_WAIT, and a repeated run
		// (-count) of hundreds of them runs out of loopback ports.
		for _, c := range conns {
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
		}
		_ = l.Close()
	}()
	for range maxHTTPConns {
		c, err := net.Dial("tcp", l.Addr().String())
		require.NoError(t, err)
		conns = append(conns, c) // idle: sends nothing
	}
	over, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	conns = append(conns, over)
	_ = over.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = over.Read(make([]byte, 1))
	require.Error(t, err, "the connection over the cap is closed")
	assert.NotErrorIs(t, err, os.ErrDeadlineExceeded, "closed at once, not left waiting")
	assert.GreaterOrEqual(t, l.Dropped(), int64(1))
	assert.EqualValues(t, 1, first.Load(), "the run is warned that results may be incomplete")
}

// pipeListener hands out the server ends of in-memory connections.
type pipeListener struct{ conns chan net.Conn }

func (p *pipeListener) Accept() (net.Conn, error) {
	c, ok := <-p.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (p *pipeListener) Close() error   { return nil }
func (p *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

// The first connection over the cap is closed and counted; a place is given back when its
// connection closes, once.
func TestConnLimitListener_ReleasesOnClose(t *testing.T) {
	inner := &pipeListener{conns: make(chan net.Conn, 8)}
	var d dropCounter
	l := newConnLimitListener(inner, 2, &d)
	push := func() net.Conn {
		srv, cli := net.Pipe()
		inner.conns <- srv
		return cli
	}
	push()
	push()
	a, err := l.Accept()
	require.NoError(t, err)
	b, err := l.Accept()
	require.NoError(t, err)
	defer b.Close()

	over := push()
	got := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			got <- c
		}
	}()
	_ = over.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = over.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF, "the connection over the cap is closed at once")
	assert.EqualValues(t, 1, d.n.Load())

	require.NoError(t, a.Close())
	_ = a.Close() // a second close gives nothing more back
	push()
	select {
	case c := <-got:
		defer c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("the place a closed connection gave back was not reused")
	}
	// Both places are taken again: the next one is dropped.
	go func() { _, _ = l.Accept() }() // returns net.ErrClosed once inner is closed
	next := push()
	_ = next.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = next.Read(make([]byte, 1))
	assert.ErrorIs(t, err, io.EOF)
	assert.EqualValues(t, 2, d.n.Load())
	close(inner.conns)
}
