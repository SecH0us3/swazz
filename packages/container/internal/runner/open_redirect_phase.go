// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"swazz-engine/internal/openredirect"
	"swazz-engine/internal/swagger"

	"github.com/google/uuid"
)

// openRedirectProfile labels the requests of the open-redirect phase.
const openRedirectProfile = swagger.FuzzingProfile("OPEN-REDIRECT")

// openRedirectProbes returns the probe paths (prefix + variant) the phase sends, or nil when the
// phase does not run: it is part of the MALICIOUS profile and needs an http(s) base URL.
func (r *Runner) openRedirectProbes() []string {
	r.configMu.RLock()
	baseURL := r.config.BaseURL
	malicious := slices.Contains(r.config.Settings.Profiles, swagger.ProfileMalicious)
	r.configMu.RUnlock()
	if !malicious || !(strings.HasPrefix(baseURL, "http://") || strings.HasPrefix(baseURL, "https://")) {
		return nil
	}
	endpoints := r.activeEndpoints()
	paths := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		paths = append(paths, ep.Path)
	}
	var probes []string
	for _, prefix := range openredirect.Prefixes(baseURL, paths) {
		for _, v := range openredirect.Variants() {
			probes = append(probes, prefix+v)
		}
	}
	return probes
}

// openRedirectPhase probes the target for path-based open redirects
// (https://target/%2fevil.com answered with "Location: //evil.com/"). The probes go to the
// target's own origin only and are never followed: the client returns the redirect response
// itself, so no request reaches the canary host.
func (r *Runner) openRedirectPhase(ctx context.Context) {
	probes := r.openRedirectProbes()
	if len(probes) == 0 {
		return
	}
	r.progress.currentProfile.Store(string(openRedirectProfile))
	r.Broadcast(Event{Type: EventProgress, Data: r.GetStats()})

	noFollow := *r.client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	r.configMu.RLock()
	baseURL := r.config.BaseURL
	timeoutMs := r.config.Settings.TimeoutMs
	headers := make(map[string]string, len(r.config.GlobalHeaders)+1)
	for k, v := range r.config.GlobalHeaders {
		headers[k] = r.subStateVars(r.subVarsLocked(v))
	}
	cookies := maps.Clone(r.config.Cookies)
	r.configMu.RUnlock()
	if timeoutMs <= 0 {
		timeoutMs = 10000
	}
	if !hasHeaderFold(headers, "User-Agent") {
		headers["User-Agent"] = "Swazz/1.0 (+https://github.com/SecH0us3/swazz)"
	}

	reported := false
	for _, probe := range probes {
		if r.stopped() || ctx.Err() != nil {
			return
		}
		if reported {
			// One confirmed open redirect per run is enough; the remaining probes are not sent.
			r.progress.totalPlanned.Add(-1)
			continue
		}
		result := r.sendOpenRedirectProbe(ctx, &noFollow, baseURL, probe, headers, cookies, timeoutMs)
		if result == nil {
			r.progress.totalPlanned.Add(-1)
			continue
		}
		reported = len(result.AnalyzerFindings) > 0
		// Counted, without an iteration: the probes are not iterations of an endpoint × profile,
		// and must not move the resume watermark of the last fuzzed one.
		if !r.sendStatsUntil(ctx, statsMsg{result: result}) {
			return
		}
		r.Broadcast(Event{Type: EventResult, Data: result})
	}
	r.progress.completedEndpoints.Add(1)
	r.Broadcast(Event{Type: EventProgress, Data: r.GetStats()})
}

// sendOpenRedirectProbe sends one GET for probe (prefix + variant) and returns its result, with an
// open-redirect finding when the response redirects to the canary host. It returns nil when the
// probe URL cannot be built.
func (r *Runner) sendOpenRedirectProbe(ctx context.Context, client *http.Client, baseURL, probe string,
	headers, cookies map[string]string, timeoutMs int) *swagger.FuzzResult {
	if r.waitWhileHeld(ctx) {
		return nil
	}
	u, err := openredirect.ProbeURL(baseURL, "", probe)
	if err != nil {
		return nil
	}
	result := &swagger.FuzzResult{
		ID:             uuid.New().String(),
		Endpoint:       probe,
		ResolvedPath:   probe,
		RequestURI:     u.RequestURI(),
		Method:         http.MethodGet,
		Profile:        openRedirectProfile,
		Timestamp:      time.Now().UnixMilli(),
		RequestHeaders: maps.Clone(headers),
	}

	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Host") {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v}) // #nosec G124
	}

	start := time.Now()
	resp, err := client.Do(req) // #nosec G107 -- probe URL is the target's own origin
	result.Duration = time.Since(start).Milliseconds()
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	result.Status = resp.StatusCode
	result.ResponseBody = string(body)
	result.ResponseSize = int64(len(body))
	result.ResponseHeaders = resp.Header

	location := resp.Header.Get("Location")
	if dest, ok := openredirect.Redirected(u, resp.StatusCode, location); ok {
		result.AnalyzerFindings = []swagger.AnalysisFinding{{
			RuleID: openredirect.RuleID,
			Level:  "error",
			Message: fmt.Sprintf("Open redirect: GET %s is redirected to the external host %s.",
				u.RequestURI(), openredirect.CanaryHost),
			Evidence:         fmt.Sprintf("HTTP %d, Location: %s (resolves to %s)", resp.StatusCode, location, dest),
			OWASPAPICategory: []string{"API8:2023 Security Misconfiguration"},
			OWASPCategory:    []string{"A01:2025 Broken Access Control"},
			CWEIDs:           []string{"CWE-601"},
		}}
	}
	return result
}

func hasHeaderFold(h map[string]string, name string) bool {
	for k := range h {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}
