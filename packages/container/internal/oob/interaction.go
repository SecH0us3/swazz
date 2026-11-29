// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package oob

import (
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
)

// Protocols an interaction can arrive over.
const (
	ProtocolHTTP = "http"
	ProtocolDNS  = "dns"
)

// MaxInteractionFieldBytes bounds each attacker-influenced field of an Interaction: they are
// shown in findings and reports, and nothing in them needs more.
const MaxInteractionFieldBytes = 256

// Interaction is one request that reached an OOB listener for a token: what the target (or
// whatever acted on the payload) sent. Every field is attacker-influenced input: it is cut and
// cleaned by Clean, and the report formatters escape it like any other evidence.
type Interaction struct {
	Protocol   string    `json:"protocol"`             // ProtocolHTTP or ProtocolDNS
	RemoteAddr string    `json:"remoteAddr,omitempty"` // the peer that connected (a DNS resolver for DNS)
	Method     string    `json:"method,omitempty"`     // HTTP method
	UserAgent  string    `json:"userAgent,omitempty"`  // HTTP User-Agent
	QName      string    `json:"qname,omitempty"`      // DNS name queried
	QType      string    `json:"qtype,omitempty"`      // DNS record type queried
	At         time.Time `json:"at"`
}

// Clean returns in with every text field cut to MaxInteractionFieldBytes and stripped of control
// characters, and with a protocol it does not know reported as HTTP.
func (in Interaction) Clean() Interaction {
	if in.Protocol != ProtocolDNS {
		in.Protocol = ProtocolHTTP
	}
	in.RemoteAddr = cleanField(in.RemoteAddr)
	in.Method = cleanField(in.Method)
	in.UserAgent = cleanField(in.UserAgent)
	in.QName = cleanField(in.QName)
	in.QType = cleanField(in.QType)
	if in.At.IsZero() {
		in.At = time.Now()
	}
	return in
}

func cleanField(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	return cutUTF8(s, MaxInteractionFieldBytes)
}

// Sink receives an interaction for a token. runID is the run the callback URL names, or "" when
// it names none (a DNS name, or a URL without a run). It is called from the listener's
// goroutines, so it must be safe for concurrent use and must not block for long.
type Sink func(runID, token string, in Interaction)

// NewToken returns a new OOB token: a random (version 4) UUID, 122 bits from crypto/rand, in its
// canonical lowercase form. The token is the only thing that ties a callback to a request, and a
// callback for a token the run did not send is ignored, so it must not be guessable.
func NewToken() string { return uuid.New().String() }

// ParseToken returns the canonical form of a token written as a UUID, with or without its dashes
// (a DNS label carries it without), and false for anything else. Tokens are compared only in this
// form, whatever the case or form they came back in.
func ParseToken(s string) (string, bool) {
	if len(s) != 36 && len(s) != 32 {
		return "", false
	}
	u, err := uuid.Parse(s)
	if err != nil {
		return "", false
	}
	return u.String(), true
}

// TokenLabel is a token as a DNS label: its 32 hex digits, without dashes.
func TokenLabel(token string) string { return strings.ReplaceAll(token, "-", "") }
