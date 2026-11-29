// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package oob

import (
	"errors"
	"net"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/time/rate"
)

// The DNS listener (swazz-engine start --oob-dns-domain) is the authoritative name server of a
// zone the user delegates to it, so a target that only resolves a callback host name (and never
// connects, or cannot) is still seen.
//
// Threat model, beyond the HTTP listener's (listener.go):
//   - It answers only for names in its own zone, and REFUSED for any other: it is not a
//     recursive resolver, and never asks another server anything.
//   - An answer is at most one A or AAAA record for the one question asked, so it is about the
//     size of the query: the listener is no use as a reflection or amplification source. Queries
//     past the rate limit are dropped without an answer.
//   - Names are compared lowercased (resolvers mix case on purpose, DNS 0x20).
// Non-goals: TCP, EDNS and DNSSEC are not served; a resolver that needs them only fails to
// resolve, which a callback does not depend on. A DNS interaction only shows that something
// resolved the name, usually the target's resolver, not that the target connected.

const (
	defaultDNSRate  = 100
	defaultDNSBurst = 200
	// maxDNSPacket is the largest query read; a longer one is cut and fails to parse.
	maxDNSPacket = 512
)

// DNSOptions configures a DNS listener.
type DNSOptions struct {
	// Domain is the delegated zone: a query for <token>.<Domain> is a callback for token.
	Domain string
	// AnswerIPv4 and AnswerIPv6, when set, answer A and AAAA queries in the zone, so a target
	// can go on to connect to the HTTP listener there.
	AnswerIPv4 net.IP
	AnswerIPv6 net.IP
	// RatePerSecond and Burst bound the queries answered; 0 uses the defaults.
	RatePerSecond float64
	Burst         int
	// OnFirstDrop, when set, is called once, the first time a query is dropped by the rate limit.
	OnFirstDrop func()
}

// DNSListener is a running DNS OOB listener.
type DNSListener struct {
	conn    net.PacketConn
	handler *dnsHandler
	wg      sync.WaitGroup
}

// readErrorBackoff is how long the read loop pauses after a read error that is not the socket
// closing, so a persistent error does not spin it.
const readErrorBackoff = 50 * time.Millisecond

// ListenDNS starts a DNS OOB listener on the UDP address addr.
func ListenDNS(addr string, opts DNSOptions, sink Sink) (*DNSListener, error) {
	domain := normalizeDomain(opts.Domain)
	if domain == "" {
		return nil, errors.New("oob: a DNS listener needs a domain")
	}
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	h := newDNSHandler(opts, sink)
	l := &DNSListener{conn: conn, handler: h}
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		buf := make([]byte, maxDNSPacket)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(readErrorBackoff)
				continue
			}
			if reply := h.answer(buf[:n], peer.String()); reply != nil {
				_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = conn.WriteTo(reply, peer)
			}
		}
	}()
	return l, nil
}

// Addr is the address the listener is bound to.
func (l *DNSListener) Addr() net.Addr { return l.conn.LocalAddr() }

// Dropped is the number of queries the listener dropped at its rate limit.
func (l *DNSListener) Dropped() int64 { return l.handler.dropped.n.Load() }

// Close stops the listener.
func (l *DNSListener) Close() error {
	err := l.conn.Close()
	l.wg.Wait()
	return err
}

type dnsHandler struct {
	domain  string
	v4, v6  net.IP
	limiter *rate.Limiter
	sink    Sink
	dropped dropCounter
}

func newDNSHandler(opts DNSOptions, sink Sink) *dnsHandler {
	limit := opts.RatePerSecond
	if limit <= 0 {
		limit = defaultDNSRate
	}
	burst := opts.Burst
	if burst <= 0 {
		burst = defaultDNSBurst
	}
	h := &dnsHandler{domain: normalizeDomain(opts.Domain), limiter: rate.NewLimiter(rate.Limit(limit), burst), sink: sink}
	h.dropped.onFirst = opts.OnFirstDrop
	if v4 := opts.AnswerIPv4.To4(); v4 != nil {
		h.v4 = v4
	}
	if v6 := opts.AnswerIPv6; v6 != nil && v6.To4() == nil && v6.To16() != nil {
		h.v6 = v6.To16()
	}
	return h
}

// answer returns the reply to the query packet from peer, or nil when it gets none (not a query,
// unparsable, or over the rate limit).
func (h *dnsHandler) answer(packet []byte, peer string) []byte {
	if !h.limiter.Allow() {
		h.dropped.drop()
		return nil
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(packet)
	if err != nil || hdr.Response || hdr.OpCode != 0 {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return h.reply(hdr, nil, dnsmessage.RCodeFormatError, nil)
	}
	q := qs[0]
	if q.Class != dnsmessage.ClassINET {
		return h.reply(hdr, &q, dnsmessage.RCodeRefused, nil)
	}
	name := normalizeDomain(q.Name.String())
	if name != h.domain && !hasSuffixLabel(name, h.domain) {
		return h.reply(hdr, &q, dnsmessage.RCodeRefused, nil)
	}
	token, isToken := tokenFromName(name, h.domain)
	if isToken && h.sink != nil {
		h.sink("", token, Interaction{
			Protocol:   ProtocolDNS,
			RemoteAddr: peer,
			QName:      name,
			QType:      typeName(q.Type),
			At:         time.Now(),
		}.Clean())
	}
	// A name under the zone that is not a token's (nor the zone itself) does not exist, and an
	// NXDOMAIN carries no answer. A token's name exists even when there is no address to give, so
	// a resolver does not cache it as absent.
	if !isToken && name != h.domain {
		return h.reply(hdr, &q, dnsmessage.RCodeNameError, nil)
	}
	var answer *dnsmessage.Resource
	hdrRR := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 0}
	switch {
	case q.Type == dnsmessage.TypeA && h.v4 != nil:
		var a dnsmessage.AResource
		copy(a.A[:], h.v4)
		answer = &dnsmessage.Resource{Header: hdrRR, Body: &a}
	case q.Type == dnsmessage.TypeAAAA && h.v6 != nil:
		var a dnsmessage.AAAAResource
		copy(a.AAAA[:], h.v6)
		answer = &dnsmessage.Resource{Header: hdrRR, Body: &a}
	}
	return h.reply(hdr, &q, dnsmessage.RCodeSuccess, answer)
}

func (h *dnsHandler) reply(query dnsmessage.Header, q *dnsmessage.Question, rcode dnsmessage.RCode, answer *dnsmessage.Resource) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, maxDNSPacket), dnsmessage.Header{
		ID:               query.ID,
		Response:         true,
		Authoritative:    rcode != dnsmessage.RCodeRefused,
		RecursionDesired: query.RecursionDesired,
		RCode:            rcode,
	})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil
	}
	if q != nil {
		if err := b.Question(*q); err != nil {
			return nil
		}
	}
	if err := b.StartAnswers(); err != nil {
		return nil
	}
	if answer != nil {
		var err error
		switch body := answer.Body.(type) {
		case *dnsmessage.AResource:
			err = b.AResource(answer.Header, *body)
		case *dnsmessage.AAAAResource:
			err = b.AAAAResource(answer.Header, *body)
		}
		if err != nil {
			return nil
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func hasSuffixLabel(name, domain string) bool {
	return len(name) > len(domain)+1 && name[len(name)-len(domain)-1] == '.' && name[len(name)-len(domain):] == domain
}

func typeName(t dnsmessage.Type) string {
	s := t.String()
	if len(s) > 4 && s[:4] == "Type" {
		return s[4:]
	}
	return s
}
