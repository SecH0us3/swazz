// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"fmt"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"swazz-engine/internal/analyzer"
	"swazz-engine/internal/swagger"
)

// sessionProfile is the profile of the results that report the scan's own session credentials.
const sessionProfile = swagger.FuzzingProfile("SESSION")

// credentialOrigin is the auth-sequence step whose response a session header or cookie came from.
type credentialOrigin struct {
	method, path string
	status       int
}

// credentialKey keys authIssued: header names are case-insensitive, cookie names are not.
func credentialKey(kind, name string) string {
	if kind == "header" {
		name = strings.ToLower(name)
	}
	return kind + ":" + name
}

// isDeprecatedOp reports whether the spec marks the operation deprecated.
func (r *Runner) isDeprecatedOp(method, path string) bool {
	m := r.deprecatedOps.Load()
	return m != nil && (*m)[method+" "+path]
}

// indexDeprecatedOps records the run's deprecated operations for isDeprecatedOp.
func (r *Runner) indexDeprecatedOps() {
	r.configMu.RLock()
	defer r.configMu.RUnlock()
	ops := make(map[string]bool)
	for _, ep := range r.config.Endpoints {
		if ep.Deprecated {
			ops[ep.Method+" "+ep.Path] = true
		}
	}
	r.deprecatedOps.Store(&ops)
}

// inspectSessionCredentials runs the weak-token checks once, at the start of a run, on the
// session the scan sends with every request: its global headers and cookies. A credential the
// auth sequence obtained was issued by the API and gets every check; one written into the scan
// configuration gets only the JWT checks, since a static opaque value (an API key, a test
// session) says nothing about how the API makes tokens. Each credential with a weakness becomes
// one result, streamed like any other; it carries no response body or request headers, so the
// token appears only in the masked evidence.
func (r *Runner) inspectSessionCredentials() {
	r.configMu.RLock()
	if !r.config.Settings.AnalyzeResponseBody {
		r.configMu.RUnlock()
		return
	}
	headers := maps.Clone(r.config.GlobalHeaders)
	cookies := maps.Clone(r.config.Cookies)
	issued := maps.Clone(r.authIssued)
	settings := r.config.Settings
	r.configMu.RUnlock()

	authHeaders := make(map[string]bool, len(settings.AuthHeaders))
	for _, h := range settings.AuthHeaders {
		authHeaders[strings.ToLower(h)] = true
	}
	authCookies := make(map[string]bool, len(settings.AuthCookies))
	for _, c := range settings.AuthCookies {
		authCookies[c] = true
	}

	for _, name := range sortedKeys(headers) {
		credential := analyzer.IsSessionCredentialName(name) || authHeaders[strings.ToLower(name)]
		r.reportCredential("header", name, headers[name], credential, issued, settings)
	}
	for _, name := range sortedKeys(cookies) {
		credential := analyzer.IsSessionCredentialName(name) || authCookies[name]
		r.reportCredential("cookie", name, cookies[name], credential, issued, settings)
	}
}

func (r *Runner) reportCredential(kind, name, value string, credential bool, issued map[string]credentialOrigin, settings swagger.Settings) {
	origin, fromAuth := issued[credentialKey(kind, name)]
	label := "global header"
	if kind == "cookie" {
		label = "cookie"
	}
	src := analyzer.TokenSource{
		Refresh: strings.Contains(strings.ToLower(name), "refresh"),
		// A JWT is checked whatever carries it; the entropy checks are only for a session
		// credential the API itself issued.
		Opaque: fromAuth && credential,
	}
	res := &swagger.FuzzResult{
		ID:        uuid.New().String(),
		Profile:   sessionProfile,
		Timestamp: time.Now().UnixMilli(),
	}
	if fromAuth {
		src.Location = fmt.Sprintf("auth_sequence %s %q (from %s %s)", label, name, origin.method, origin.path)
		res.Method, res.Endpoint, res.ResolvedPath, res.Status = origin.method, origin.path, origin.path, origin.status
	} else {
		src.Location = fmt.Sprintf("scan configuration %s %q", label, name)
		src.Configured = true
		// No request was sent for it. Status 200 keeps the status-code rule quiet (2xx is ignored
		// by default) where 0 would read as a network error. No space in the endpoint: SARIF
		// writes it into an artifact URI.
		res.Method, res.Endpoint, res.Status = "CONFIG", "(scan-configuration)", 200
	}
	findings := analyzer.InspectToken(value, src, settings)
	if len(findings) == 0 {
		return
	}
	for i := range findings {
		findings[i].ID = uuid.New().String()
	}
	// A weak session credential is masked in every result of the run from now on: the request
	// headers that carry it, and any response that echoes it.
	r.weakTokens.add([]string{analyzer.NormalizeTokenValue(value)})
	res.AnalyzerFindings = findings
	r.logInfo("[Session] %d weak-token finding(s) for %s", len(findings), src.Location)
	r.BroadcastResult(res)
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
