// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"swazz-engine/internal/logger"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/runner"
	"swazz-engine/internal/safenet"
	"swazz-engine/internal/swagger"
)

// oobFlags are the start command's flags for its own OOB listener: the CLI counterpart of the
// coordinator's /api/oob route, so a CLI scan can confirm blind SSRF by the target's callback.
type oobFlags struct {
	listen    *string
	publicURL *string
	wait      *time.Duration
	dnsListen *string
	dnsDomain *string
	dnsIP     *string
}

// defaultCLIOOBWait is how long a CLI scan with a listener waits for late callbacks.
const defaultCLIOOBWait = 10 * time.Second

func registerOOBFlags(fs *flag.FlagSet) *oobFlags {
	return &oobFlags{
		listen:    fs.String("oob-listen", "", "Start an OOB callback listener on this address (e.g. 0.0.0.0:8099) to confirm blind SSRF by the target's callback; the target must be able to reach it"),
		publicURL: fs.String("oob-public-url", "", "URL the target reaches the --oob-listen listener at (e.g. http://203.0.113.5:8099); required unless --oob-listen names a specific IP"),
		wait:      fs.Duration("oob-wait", defaultCLIOOBWait, "How long to wait for late OOB callbacks after the last request (with --oob-listen; max 1h)"),
		dnsListen: fs.String("oob-dns-listen", ":53", "UDP address of the OOB DNS listener (with --oob-dns-domain; default :53, or port 53 of --oob-listen's host when that is a loopback address)"),
		dnsDomain: fs.String("oob-dns-domain", "", "A zone delegated (NS record) to this host: callback hosts become <token>.<zone>, so a target that only resolves the name is seen too"),
		dnsIP:     fs.String("oob-dns-ip", "", "Address the DNS listener answers for callback hosts (default: the --oob-public-url host when it is an IP)"),
	}
}

// oobSetup is a CLI scan's validated listener configuration.
type oobSetup struct {
	listen, dnsListen string
	publicURL         string
	dnsDomain         string
	dnsIPv4, dnsIPv6  net.IP
	wait              time.Duration

	http *oob.HTTPListener
	dns  *oob.DNSListener
}

var dnsNameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// maxOOBDNSDomain is the longest zone a callback host fits under: <32 hex digits>.<zone> must
// stay within a DNS name's 253 characters.
const maxOOBDNSDomain = 253 - 33

// prepare validates the flags and, when a listener is asked for, points runCfg's OOB payloads at
// it. It returns nil when no listener is asked for. It fails closed: a listener the target could
// not reach, or a callback URL that is not the listener's, is an error, not a silent miss.
func (f *oobFlags) prepare(runCfg *swagger.Config, setFlags map[string]bool) (*oobSetup, error) {
	listen := strings.TrimSpace(*f.listen)
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(*f.dnsDomain)), ".")
	if listen == "" {
		for _, name := range []string{"oob-public-url", "oob-dns-domain", "oob-dns-listen", "oob-dns-ip", "oob-wait"} {
			if setFlags[name] {
				return nil, fmt.Errorf("--%s needs --oob-listen", name)
			}
		}
		return nil, nil
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return nil, fmt.Errorf("--oob-listen %q: want host:port, e.g. 0.0.0.0:8099", listen)
	}
	// Payloads name the listener's port before it binds, so it must be a fixed one: port 0 would
	// bind a random port no payload names.
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("--oob-listen %q: want a port from 1 to 65535 (payloads name it before the listener binds)", listen)
	}

	public := strings.TrimSpace(*f.publicURL)
	if public == "" {
		ip := net.ParseIP(host)
		if ip == nil || ip.IsUnspecified() {
			return nil, errors.New("--oob-listen binds every address or a name: set --oob-public-url to the URL the target reaches it at")
		}
		public = "http://" + net.JoinHostPort(host, port)
	}
	pu, err := url.Parse(public)
	if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") || pu.Hostname() == "" ||
		pu.User != nil || pu.RawQuery != "" || pu.Fragment != "" {
		return nil, fmt.Errorf("--oob-public-url %q: want an http(s) URL with a host and no credentials, query or fragment", public)
	}

	s := &oobSetup{listen: listen, publicURL: strings.TrimRight(pu.String(), "/"), wait: *f.wait}
	if s.wait < 0 || s.wait > runner.MaxOOBWait {
		return nil, fmt.Errorf("--oob-wait %s: want 0 to %s", s.wait, runner.MaxOOBWait)
	}

	if domain != "" {
		if len(domain) > maxOOBDNSDomain || !dnsNameRe.MatchString(domain) {
			return nil, fmt.Errorf("--oob-dns-domain %q is not a DNS name of at most %d characters (a callback host adds a 33-character label)", domain, maxOOBDNSDomain)
		}
		s.dnsDomain = domain
		s.dnsListen = strings.TrimSpace(*f.dnsListen)
		if !setFlags["oob-dns-listen"] && isLoopbackHost(host) {
			// A listener kept on loopback keeps its DNS listener there too, not on every address.
			s.dnsListen = net.JoinHostPort(host, "53")
		}
		if _, _, err := net.SplitHostPort(s.dnsListen); err != nil {
			return nil, fmt.Errorf("--oob-dns-listen %q: want host:port, e.g. :53", s.dnsListen)
		}
		answer := strings.TrimSpace(*f.dnsIP)
		if answer == "" {
			answer = pu.Hostname()
		}
		if ip := net.ParseIP(answer); ip != nil {
			if ip.To4() != nil {
				s.dnsIPv4 = ip
			} else {
				s.dnsIPv6 = ip
			}
		} else if *f.dnsIP != "" {
			return nil, fmt.Errorf("--oob-dns-ip %q is not an IP address", *f.dnsIP)
		} else {
			logger.Warn("[OOB] The DNS listener has no address to answer with (--oob-dns-ip): lookups are still seen, but a target cannot go on to connect")
		}
	} else if setFlags["oob-dns-listen"] || setFlags["oob-dns-ip"] {
		return nil, errors.New("--oob-dns-listen and --oob-dns-ip need --oob-dns-domain")
	}

	if prev := runCfg.Settings.OOBServerURL; prev != "" && prev != s.publicURL {
		logger.Warn("[OOB] --oob-listen replaces settings.oob_server_url (%s): callbacks go to %s", prev, s.publicURL)
	}
	runCfg.Settings.OOBServerURL = s.publicURL
	if runCfg.RunID == "" {
		// Callback URLs name the run, and a callback for another run is ignored.
		runCfg.RunID = "cli-" + oob.TokenLabel(oob.NewToken())[:12]
	}
	warnUnreachableCallback(pu.Hostname(), runCfg.BaseURL)
	return s, nil
}

// isLoopbackHost reports whether host is localhost or a loopback IP.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// warnUnreachableCallback warns when the callback host is a loopback, private or otherwise
// reserved address (safenet.IsReservedOrPrivate) and the target is not on one too: the target
// can then almost certainly not call back.
func warnUnreachableCallback(callbackHost, targetBase string) {
	local := func(host string) bool {
		if strings.EqualFold(host, "localhost") {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && safenet.IsReservedOrPrivate(ip)
	}
	tu, err := url.Parse(targetBase)
	if err != nil || tu.Hostname() == "" {
		return
	}
	if local(callbackHost) && !local(tu.Hostname()) {
		logger.Warn("[OOB] The callback host %s is a local address but the target %s is not: it can probably not reach the listener, and blind SSRF would go unseen. Set --oob-public-url to an address the target reaches", callbackHost, tu.Hostname())
	}
}

// start starts the listeners, delivering each callback for runID to r.
func (s *oobSetup) start(r *runner.Runner, runID string) error {
	sink := func(gotRun, token string, in oob.Interaction) {
		if gotRun != "" && gotRun != runID {
			// gotRun is attacker-controlled: the listener cleans and cuts it, and it is quoted.
			logger.Debug("[OOB] Ignoring a callback for another run (%q)", oob.CleanRunID(gotRun))
			return
		}
		r.HandleOOBInteraction(token, in)
	}
	onDrop := func(listener string) func() {
		return func() {
			logger.Warn("[OOB] The %s listener is dropping callbacks at its rate limit or connection cap; OOB results may be incomplete", listener)
		}
	}
	var err error
	s.http, err = oob.ListenHTTP(s.listen, oob.HTTPOptions{DNSDomain: s.dnsDomain, OnFirstDrop: onDrop("HTTP")}, sink)
	if err != nil {
		return fmt.Errorf("--oob-listen: %w", err)
	}
	if s.dnsDomain != "" {
		s.dns, err = oob.ListenDNS(s.dnsListen, oob.DNSOptions{Domain: s.dnsDomain, AnswerIPv4: s.dnsIPv4, AnswerIPv6: s.dnsIPv6, OnFirstDrop: onDrop("DNS")}, sink)
		if err != nil {
			_ = s.http.Close()
			return fmt.Errorf("--oob-dns-listen: %w (port 53 needs root or CAP_NET_BIND_SERVICE)", err)
		}
		logger.Info("[OOB] DNS listener on %s for *.%s", s.dns.Addr(), s.dnsDomain)
	}
	logger.Info("[OOB] Callback listener on %s, reached by targets at %s", s.http.Addr(), s.publicURL)
	r.UseOOBListener(s.dnsDomain)
	r.SetOOBWait(s.wait)
	r.SetOOBDropCounter(s.dropped)
	return nil
}

// dropped is the number of callbacks the listeners dropped at their rate limit or connection cap.
func (s *oobSetup) dropped() int64 {
	var n int64
	if s.http != nil {
		n += s.http.Dropped()
	}
	if s.dns != nil {
		n += s.dns.Dropped()
	}
	return n
}

func (s *oobSetup) close() {
	if s == nil {
		return
	}
	if s.http != nil {
		_ = s.http.Close()
	}
	if s.dns != nil {
		_ = s.dns.Close()
	}
}
