// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package main

import (
	"flag"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"swazz-engine/internal/swagger"
)

func prepareOOB(t *testing.T, args ...string) (*oobSetup, *swagger.Config, error) {
	t.Helper()
	fs := flag.NewFlagSet("start", flag.ContinueOnError)
	f := registerOOBFlags(fs)
	require.NoError(t, fs.Parse(args))
	set := map[string]bool{}
	fs.Visit(func(fl *flag.Flag) { set[fl.Name] = true })
	cfg := &swagger.Config{BaseURL: "https://api.example.com"}
	s, err := f.prepare(cfg, set)
	return s, cfg, err
}

func TestOOBFlags_NoListenerLeavesConfig(t *testing.T) {
	s, cfg, err := prepareOOB(t)
	require.NoError(t, err)
	assert.Nil(t, s)
	assert.Empty(t, cfg.Settings.OOBServerURL)
	assert.Empty(t, cfg.RunID)
}

func TestOOBFlags_ListenerPointsPayloadsAtIt(t *testing.T) {
	s, cfg, err := prepareOOB(t, "--oob-listen", "0.0.0.0:8099", "--oob-public-url", "http://203.0.113.5:8099/", "--oob-wait", "30s")
	require.NoError(t, err)
	assert.Equal(t, "http://203.0.113.5:8099", cfg.Settings.OOBServerURL)
	assert.True(t, strings.HasPrefix(cfg.RunID, "cli-"), "callback URLs name the run")
	assert.Equal(t, "30s", s.wait.String())

	// A specific IP is its own public URL.
	_, cfg, err = prepareOOB(t, "--oob-listen", "203.0.113.5:8099")
	require.NoError(t, err)
	assert.Equal(t, "http://203.0.113.5:8099", cfg.Settings.OOBServerURL)
}

func TestOOBFlags_DNS(t *testing.T) {
	s, _, err := prepareOOB(t, "--oob-listen", "0.0.0.0:8099", "--oob-public-url", "http://203.0.113.5:8099", "--oob-dns-domain", "OOB.Example.com.")
	require.NoError(t, err)
	assert.Equal(t, "oob.example.com", s.dnsDomain)
	assert.Equal(t, ":53", s.dnsListen)
	assert.True(t, s.dnsIPv4.Equal(net.ParseIP("203.0.113.5")), "answers with the public URL's IP")

	s, _, err = prepareOOB(t, "--oob-listen", "0.0.0.0:8099", "--oob-public-url", "https://cb.example.com",
		"--oob-dns-domain", "oob.example.com", "--oob-dns-ip", "2001:db8::5", "--oob-dns-listen", "127.0.0.1:5353")
	require.NoError(t, err)
	assert.True(t, s.dnsIPv6.Equal(net.ParseIP("2001:db8::5")))
	assert.Equal(t, "127.0.0.1:5353", s.dnsListen)
}

// Settings that would leave callbacks unseen are refused, not run silently.
func TestOOBFlags_FailClosed(t *testing.T) {
	for _, args := range [][]string{
		{"--oob-listen", "0.0.0.0:8099"},                                      // where does the target reach it?
		{"--oob-listen", ":8099"},                                             // same
		{"--oob-listen", "8099"},                                              // not host:port
		{"--oob-listen", "0.0.0.0:8099", "--oob-public-url", "ftp://x"},       // not http(s)
		{"--oob-listen", "0.0.0.0:8099", "--oob-public-url", "http://u:p@x"},  // credentials
		{"--oob-listen", "0.0.0.0:8099", "--oob-public-url", "http://x/?q=1"}, // query
		{"--oob-listen", "0.0.0.0:8099", "--oob-public-url", "http://x", "--oob-wait", "2h"},
		{"--oob-listen", "0.0.0.0:8099", "--oob-public-url", "http://x", "--oob-dns-domain", "bad_name"},
		{"--oob-listen", "0.0.0.0:8099", "--oob-public-url", "http://x", "--oob-dns-domain", "a.example", "--oob-dns-ip", "nope"},
		{"--oob-listen", "0.0.0.0:8099", "--oob-public-url", "http://x", "--oob-dns-ip", "1.2.3.4"}, // no zone
		{"--oob-listen", "127.0.0.1:0"},                                                             // payloads could not name the bound port
		{"--oob-listen", "0.0.0.0:0", "--oob-public-url", "http://x"},                               // same
		{"--oob-listen", "127.0.0.1:99999"},                                                         // no such port
		{"--oob-listen", "0.0.0.0:8099", "--oob-public-url", "http://x", "--oob-dns-domain", strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 40) + ".example"}, // no room for the token label
		{"--oob-public-url", "http://x"}, // no listener
		{"--oob-dns-domain", "a.example"},
		{"--oob-wait", "1m"},
	} {
		_, _, err := prepareOOB(t, args...)
		assert.Error(t, err, "%v", args)
	}
}

func TestOOBFlags_DNSListenFollowsLoopback(t *testing.T) {
	s, _, err := prepareOOB(t, "--oob-listen", "127.0.0.1:8099", "--oob-dns-domain", "oob.example.com")
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:53", s.dnsListen, "a loopback listener keeps its DNS listener on loopback")

	s, _, err = prepareOOB(t, "--oob-listen", "127.0.0.1:8099", "--oob-dns-domain", "oob.example.com", "--oob-dns-listen", ":5353")
	require.NoError(t, err)
	assert.Equal(t, ":5353", s.dnsListen, "an explicit --oob-dns-listen wins")

	// The longest zone that leaves room for <32 hex>.<zone> within 253 characters is accepted.
	zone := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", maxOOBDNSDomain-63*3-3-8) + ".example"
	require.Len(t, zone, maxOOBDNSDomain)
	_, _, err = prepareOOB(t, "--oob-listen", "203.0.113.5:8099", "--oob-dns-domain", zone)
	require.NoError(t, err)
	assert.LessOrEqual(t, len("0123456789abcdef0123456789abcdef."+zone), 253)
}
