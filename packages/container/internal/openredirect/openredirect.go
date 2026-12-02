// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// Package openredirect detects path-based open redirects: a server that answers a request for
// https://target/%2fevil.com with a redirect whose Location a browser resolves to evil.com
// (typically "//evil.com" — a trailing-slash or path-normalising handler that decodes %2f and
// echoes the path back as a protocol-relative URL).
//
// Threat model. The probe URLs are built here from the configured base URL and the spec's paths;
// the attacker-controlled input is the target's response, above all its Location header. The
// invariant: a finding is reported only when the Location, resolved exactly as a browser would
// resolve it against the probe URL, names the canary host and the canary host is not the target's.
// The engine never follows the redirect (the caller's client must not), so no request ever
// reaches the canary host.
//
// Non-goals: redirects through query or body parameters (?next=, ?url=) are left to the fuzz
// profiles; meta-refresh and JavaScript redirects in a 200 body are not recognised; a Location
// is not percent-decoded before resolution, because a browser does not decode it either.
package openredirect

import (
	"errors"
	"net/url"
	"strings"
)

// RuleID is the analyzer rule a confirmed path-based open redirect is reported under.
const RuleID = "swazz/open-redirect"

// CanaryHost is the foreign host the probes try to redirect to.
const CanaryHost = "evil.com"

// MaxPrefixes bounds how many distinct path prefixes are probed, so a large spec cannot turn the
// check into thousands of requests.
const MaxPrefixes = 16

// variants are appended to each probed prefix. The first is the canonical pattern
// https://target/%2fevil.com; the others are its common spellings: a doubled encoded slash, an
// encoded backslash (browsers treat "/\evil.com" as "//evil.com") and a raw double slash.
var variants = []string{
	"/%2f" + CanaryHost,
	"/%2f%2f" + CanaryHost,
	"/%5c" + CanaryHost,
	"//" + CanaryHost + "/",
}

// Variants returns the path suffixes appended to every probed prefix.
func Variants() []string { return append([]string(nil), variants...) }

// Prefixes returns the distinct path prefixes worth probing on a target whose spec declares
// paths under baseURL: the origin root, the base URL's path, and each path's static part (the
// segments before its first templated one, or its parent directory when it has none). At most
// MaxPrefixes are returned, root first; each has no trailing slash ("" is the root).
func Prefixes(baseURL string, paths []string) []string {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	basePath := strings.TrimRight(base.EscapedPath(), "/")

	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		p = strings.TrimRight(p, "/")
		if seen[p] || len(out) >= MaxPrefixes {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	add("")
	add(basePath)
	for _, p := range paths {
		if strings.Contains(p, "://") {
			continue // mcp://, webmcp:// and other non-HTTP pseudo-paths
		}
		add(basePath + staticDir(p))
	}
	return out
}

// staticDir returns the part of a spec path before its first templated segment, or its parent
// directory when no segment is templated: "/files/{name}" -> "/files", "/api/users" -> "/api".
func staticDir(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i, s := range segs {
		if strings.ContainsAny(s, "{}:*") {
			segs = segs[:i]
			return joinSegs(segs)
		}
	}
	if len(segs) > 0 {
		segs = segs[:len(segs)-1]
	}
	return joinSegs(segs)
}

func joinSegs(segs []string) string {
	var b strings.Builder
	for _, s := range segs {
		if s == "" {
			continue
		}
		b.WriteByte('/')
		b.WriteString(url.PathEscape(s))
	}
	return b.String()
}

// ProbeURL returns the probe URL for prefix and variant on baseURL's origin. The variant's
// percent-encoding is kept on the wire: the returned URL's RawPath carries it.
func ProbeURL(baseURL, prefix, variant string) (*url.URL, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	if base.Scheme != "http" && base.Scheme != "https" || base.Host == "" {
		return nil, &url.Error{Op: "parse", URL: baseURL, Err: errNotHTTP}
	}
	return url.Parse(base.Scheme + "://" + base.Host + prefix + variant)
}

var errNotHTTP = errors.New("base URL is not an http(s) URL")

// Redirected reports whether a response with status and Location to a request for reqURL
// redirects a browser to the canary host, and returns the URL the browser would go to.
func Redirected(reqURL *url.URL, status int, location string) (string, bool) {
	if reqURL == nil || status < 300 || status > 399 {
		return "", false
	}
	loc := browserNormalize(location, reqURL.Scheme)
	if loc == "" {
		return "", false
	}
	target, err := reqURL.Parse(loc)
	if err != nil {
		return "", false // fail closed: an unparsable Location is not reported
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return "", false
	}
	host := normHost(target.Hostname())
	if host == "" || host == normHost(reqURL.Hostname()) {
		return "", false
	}
	if host != CanaryHost && !strings.HasSuffix(host, "."+CanaryHost) {
		return "", false
	}
	return target.String(), true
}

// browserNormalize applies what the WHATWG URL parser does to a Location before resolving it:
// leading and trailing C0 controls and spaces are stripped, tabs and newlines anywhere are
// removed, a backslash counts as a slash in http(s) URLs, and any run of two or more slashes
// before the authority counts as two ("///evil.com" and "https:///evil.com" both go to evil.com,
// where Go's parser would read an empty host). An http(s) Location with another scheme than the
// request's starts an authority after any number of slashes ("https:/evil.com" from an http page);
// with the same scheme, one slash starts a path on the request's own origin.
func browserNormalize(s, reqScheme string) string {
	s = mapBrowserChars(s)
	scheme, rest := "", s
	if i := strings.IndexByte(s, ':'); i > 0 {
		if sc := strings.ToLower(s[:i]); sc == "http" || sc == "https" {
			scheme, rest = s[:i+1], s[i+1:]
		}
	}
	otherScheme := scheme != "" && !strings.EqualFold(scheme[:len(scheme)-1], reqScheme)
	if strings.HasPrefix(rest, "//") || otherScheme {
		return scheme + "//" + strings.TrimLeft(rest, "/")
	}
	return s
}

func mapBrowserChars(s string) string {
	s = strings.TrimFunc(s, func(r rune) bool { return r <= 0x20 })
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\t', '\n', '\r':
			return -1
		case '\\':
			return '/'
		}
		return r
	}, s)
	return s
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}
