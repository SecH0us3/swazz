// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// auth.go: Handles authentication sequences and variable management.
// It provides functionality to run multi-step authentication flows, substitute
// variables in requests, and extract values from responses.

package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
	"swazz-engine/internal/mcp"
	"swazz-engine/internal/safenet"
	"swazz-engine/internal/swagger"
)

func (r *Runner) ExecuteAuthSequence(ctx context.Context, sequence []swagger.AuthStep, initialHeaders map[string]string, initialCookies map[string]string) (map[string]string, map[string]string, error) {
	return r.executeAuthSequence(ctx, sequence, initialHeaders, initialCookies, nil)
}

// executeAuthSequence is ExecuteAuthSequence that, with a non-nil issued, also records in it
// which headers and cookies the sequence set, and the step whose response they came from (see
// credentialKey).
func (r *Runner) executeAuthSequence(ctx context.Context, sequence []swagger.AuthStep, initialHeaders map[string]string, initialCookies map[string]string, issued map[string]credentialOrigin) (map[string]string, map[string]string, error) {
	cfg := r.config
	headers := make(map[string]string)
	cookies := make(map[string]string)
	maps.Copy(headers, initialHeaders)
	maps.Copy(cookies, initialCookies)

	if len(sequence) == 0 {
		return headers, cookies, nil
	}

	r.logInfo("Running authentication sequence (%d steps)...", len(sequence))

	reqCtx, reqCancel := context.WithTimeout(ctx, 30*time.Second)
	defer reqCancel()

	for i, step := range sequence {

		if step.Type == "totp" {
			if step.TOTPVariable == "" {
				return nil, nil, fmt.Errorf("auth step %d: totp_variable is required", i+1)
			}
			secretStr := r.subVars(step.TOTPSecret)
			if strings.HasPrefix(secretStr, "otpauth://") {
				u, err := url.Parse(secretStr)
				if err != nil || u.Scheme != "otpauth" {
					return nil, nil, fmt.Errorf("auth step %d: failed to parse otpauth URL: %w", i+1, err)
				}
				secretStr = u.Query().Get("secret")
				if secretStr == "" {
					return nil, nil, fmt.Errorf("auth step %d: otpauth URL missing secret parameter", i+1)
				}
			} else if secretStr == "" {
				return nil, nil, fmt.Errorf("auth step %d: totp secret is required", i+1)
			}
			code, err := totp.GenerateCode(secretStr, time.Now())
			if err != nil {
				return nil, nil, fmt.Errorf("auth step %d: failed to generate TOTP code: %w", i+1, err)
			}

			r.configMu.Lock()
			if cfg.Variables == nil {
				cfg.Variables = make(map[string]any)
			}
			cfg.Variables[step.TOTPVariable] = code
			r.configMu.Unlock()

			r.updateReplacer()
			r.logDebug("[Auth] totp: generated code for %s", step.TOTPVariable)
			continue
		} else if step.Type != "" && step.Type != "request" {
			return nil, nil, fmt.Errorf("auth step %d: unsupported type %q", i+1, step.Type)
		}

		if len(step.SetVariables) > 0 {
			cache := make(map[string]string) // кэш вызовов функций на этот шаг

			r.configMu.Lock()
			if cfg.Variables == nil {
				cfg.Variables = make(map[string]any)
			}
			r.configMu.Unlock()

			pending := maps.Clone(step.SetVariables)
			for len(pending) > 0 {
				progress := false
				var lastErr error
				var lastVar string

				for varName, expr := range pending {
					var result string
					var err error

					expr = strings.TrimSpace(expr)
					if looksLikeFuncCall(expr) {
						node, parseErr := parseExpression(expr)
						if parseErr != nil {
							return nil, nil, fmt.Errorf("auth step %d: set_variables[%q]: parse error: %w",
								i+1, varName, parseErr)
						}
						result, err = r.evalExpr(node, cache)
					} else {
						r.configMu.RLock()
						result = r.subVarsLocked(expr)
						r.configMu.RUnlock()
					}

					if err != nil {
						lastErr = err
						lastVar = varName
						continue
					}

					r.configMu.Lock()
					cfg.Variables[varName] = result
					r.configMu.Unlock()
					r.updateReplacer()

					r.logDebug("[Auth] set_variables: {{%s}} = %q", varName, result)
					delete(pending, varName)
					progress = true
				}

				if !progress {
					return nil, nil, fmt.Errorf("auth step %d: set_variables[%q]: eval error: %w",
						i+1, lastVar, lastErr)
				}
			}
		}

		fullURL := r.subVars(step.URL)
		if !strings.HasPrefix(fullURL, "http://") && !strings.HasPrefix(fullURL, "https://") {
			fullURL = strings.TrimRight(cfg.BaseURL, "/") + "/" + strings.TrimLeft(fullURL, "/")
		}

		var bodyReader io.Reader
		if step.Body != nil {
			r.configMu.RLock()
			subBody := r.substituteInObject(step.Body)
			r.configMu.RUnlock()
			if strBody, ok := subBody.(string); ok {
				bodyReader = strings.NewReader(strBody)
			} else {
				b, err := json.Marshal(subBody)
				if err != nil {
					return nil, nil, fmt.Errorf("auth step %d: failed to marshal body: %w", i+1, err)
				}
				bodyReader = bytes.NewReader(b)
			}
		}

		req, err := http.NewRequestWithContext(reqCtx, step.Method, fullURL, bodyReader)
		if err != nil {
			return nil, nil, fmt.Errorf("auth step %d: failed to create request: %w", i+1, err)
		}

		if step.Body != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		r.configMu.RLock()
		for k, v := range step.Headers {
			req.Header.Set(k, r.subVarsLocked(v))
		}
		// Apply accumulated headers and cookies for this sequence
		if len(headers) > 0 {
			for k, v := range headers {
				req.Header.Set(k, v)
			}
		}
		if len(cookies) > 0 {
			for k, v := range cookies {
				req.AddCookie(&http.Cookie{Name: k, Value: v}) // #nosec G124
			}
		}
		hasUA := false
		for k := range req.Header {
			if strings.EqualFold(k, "User-Agent") {
				hasUA = true
				break
			}
		}
		if !hasUA {
			req.Header.Set("User-Agent", "Swazz/1.0 (+https://github.com/SecH0us3/swazz)")
		}
		r.configMu.RUnlock()

		if cfg.Settings.Debug {
			// codeql[go/request-forgery] false positive: fuzzer auth
			dump, _ := httputil.DumpRequestOut(req, true) //lgtm[go/request-forgery]
			r.logDebug("--- [DEBUG] Auth Request ---\n%s\n----------------------------", string(dump))
		}

		// codeql[go/request-forgery] false positive: fuzzer auth process needs to request user-specified URLs
		resp, err := r.client.Do(req)
		if err != nil {
			return nil, nil, fmt.Errorf("auth step %d: request failed: %w", i+1, err)
		}

		if cfg.Settings.Debug {
			// codeql[go/request-forgery] false positive: fuzzer auth
			dump, _ := httputil.DumpResponse(resp, false) //lgtm[go/request-forgery]
			r.logDebug("--- [DEBUG] Auth Response ---\n%s\n-----------------------------", string(dump))
		}

		r.logDebug("[Auth] Step %d: %s %s -> %d", i+1, step.Method, fullURL, resp.StatusCode)
		origin := credentialOrigin{method: strings.ToUpper(req.Method), path: req.URL.Path, status: resp.StatusCode}
		record := func(key string) {
			if issued != nil {
				issued[key] = origin
			}
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, 1*1024*1024))
		safenet.DrainBody(resp.Body, safenet.MaxDrainBytes)
		_ = resp.Body.Close()

		if err != nil {
			return nil, nil, fmt.Errorf("auth step %d: failed to read response: %w", i+1, err)
		}

		if resp.StatusCode >= 400 {
			errBody := string(body)
			if len(errBody) > 1024 {
				errBody = errBody[:1024]
			}
			return nil, nil, fmt.Errorf("auth step %d failed with status %d: %s", i+1, resp.StatusCode, errBody)
		}

		// Collect cookies
		for _, cookie := range resp.Cookies() {
			shouldSave := true
			if len(step.ExtractCookies) > 0 {
				shouldSave = slices.Contains(step.ExtractCookies, cookie.Name)
			}

			if shouldSave {
				cookies[cookie.Name] = cookie.Value
				record(credentialKey("cookie", cookie.Name))
				r.logDebug("[Auth] Saved cookie: %s", cookie.Name)
			}
		}

		// Extract JSON fields & Variables
		if len(step.ExtractJSON) > 0 || len(step.ExtractVariables) > 0 {
			var parsed map[string]any
			if err := json.Unmarshal(body, &parsed); err != nil {
				return nil, nil, fmt.Errorf("auth step %d: failed to parse JSON response for value extraction: %w", i+1, err)
			}

			r.configMu.Lock()
			if cfg.Variables == nil {
				cfg.Variables = make(map[string]any)
			}

			for jsonKey, headerName := range step.ExtractJSON {
				val := extractJSONPath(parsed, jsonKey)
				if val != nil {
					strVal := fmt.Sprintf("%v", val)
					headers[headerName] = strVal
					record(credentialKey("header", headerName))
					r.logDebug("[Auth] Extracted %s -> Header %s", jsonKey, headerName)
				}
			}

			varsUpdated := false
			for jsonKey, varName := range step.ExtractVariables {
				val := extractJSONPath(parsed, jsonKey)
				if val != nil {
					cfg.Variables[varName] = val
					r.logDebug("[Auth] Extracted %s -> Variable {{%s}}", jsonKey, varName)
					varsUpdated = true
				}
			}
			r.configMu.Unlock()

			if varsUpdated {
				r.updateReplacer()
			}
		}

		if len(step.SetHeaders) > 0 {
			r.configMu.RLock()
			for hName, hValExpr := range step.SetHeaders {
				headers[hName] = r.subVarsLocked(hValExpr)
				record(credentialKey("header", hName))
				r.logDebug("[Auth] Set Header %s = %q", hName, maskSensitiveString(headers[hName]))
			}
			r.configMu.RUnlock()
		}
	}

	r.logInfo("Authentication sequence complete.")
	return headers, cookies, nil
}

func (r *Runner) RunAuthSequence(ctx context.Context) error {
	if len(r.config.AuthSequence) == 0 {
		return nil
	}
	issued := make(map[string]credentialOrigin)
	headers, cookies, err := r.executeAuthSequence(ctx, r.config.AuthSequence, r.config.GlobalHeaders, r.config.Cookies, issued)
	if err != nil {
		return err
	}
	r.configMu.Lock()
	r.config.GlobalHeaders = headers
	r.config.Cookies = cookies
	r.authIssued = issued
	r.configMu.Unlock()

	if r.config.MCPServer != nil {
		if cli, err := mcp.NewClientFromConfig(
			r.config.MCPServer, headers, cookies,
			r.config.Security.AllowPrivateIPs, nil); err == nil {
			r.mcpClient = cli
		}
	}
	return nil
}

// extractJSONPath allows retrieving a nested value from a JSON map using dot notation (e.g., "data.token" or "data.users[0].id").
func extractJSONPath(data map[string]any, path string) any {
	parts := strings.Split(path, ".")
	var current any = data
	for i, part := range parts {
		var key = part
		var arrIdx = -1
		if start := strings.IndexByte(part, '['); start >= 0 {
			if end := strings.IndexByte(part, ']'); end > start {
				if idx, err := strconv.Atoi(part[start+1 : end]); err == nil {
					arrIdx = idx
					key = part[:start]
				}
			}
		}

		if m, ok := current.(map[string]any); ok {
			current = m[key]
		} else {
			return nil
		}

		if current != nil && arrIdx >= 0 {
			if arr, ok := current.([]any); ok && arrIdx < len(arr) {
				current = arr[arrIdx]
			} else {
				return nil
			}
		}

		if current == nil {
			return nil
		}
		if i == len(parts)-1 {
			return current
		}
	}
	return nil
}

// substituteInObject deeply substitutes string variables inside maps/slices.
// Must be called while holding configMu.RLock.
func (r *Runner) substituteInObject(v any) any {
	switch val := v.(type) {
	case string:
		return r.subVarsLocked(val)
	case map[string]any:
		res := make(map[string]any)
		for k, v := range val {
			res[k] = r.substituteInObject(v)
		}
		return res
	case []any:
		res := make([]any, len(val))
		for i, v := range val {
			res[i] = r.substituteInObject(v)
		}
		return res
	default:
		return v
	}
}

// exprNode — узел AST выражения из set_variables.
// Если Args == nil — это ссылка на переменную (varRef).
// Если Args != nil (включая пустой срез) — вызов функции (funcCall).
func (r *Runner) isUsingActiveSession(reqHeaders, reqCookies map[string]string) bool {
	r.configMu.RLock()
	defer r.configMu.RUnlock()

	// If no auth headers or cookies are configured, we assume it's always using active session
	if len(r.config.Settings.AuthHeaders) == 0 && len(r.config.Settings.AuthCookies) == 0 {
		return true
	}

	// Check headers
	for _, hName := range r.config.Settings.AuthHeaders {
		cfgVal := r.config.GlobalHeaders[hName]
		reqVal := reqHeaders[hName]
		if cfgVal != "" && reqVal != "" {
			return true
		}
	}

	// Check cookies
	for _, cName := range r.config.Settings.AuthCookies {
		cfgVal := r.config.Cookies[cName]
		reqVal := reqCookies[cName]
		if cfgVal != "" && reqVal != "" {
			return true
		}
	}

	return false
}

func (r *Runner) isSessionExpired(resp *http.Response, bodyBytes []byte, reqHeaders, reqCookies map[string]string, profile swagger.FuzzingProfile) bool {
	if resp == nil {
		return false
	}

	// Skip session expiration checks for BOLA/IDOR scans to preserve expected vulnerability findings
	if profile == swagger.FuzzingProfile("BOLA") {
		return false
	}

	// 1. HTTP 401 or 403
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return r.isUsingActiveSession(reqHeaders, reqCookies)
	}

	// 2. Redirect to login page in Location header or final URL
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := resp.Header.Get("Location")
		if loc != "" {
			locLower := strings.ToLower(loc)
			if strings.Contains(locLower, "/login") || strings.Contains(locLower, "/signin") || strings.Contains(locLower, "/auth") {
				return r.isUsingActiveSession(reqHeaders, reqCookies)
			}
		}
	}
	if resp.Request != nil && resp.Request.URL != nil {
		path := strings.ToLower(resp.Request.URL.Path)
		if strings.Contains(path, "/login") || strings.Contains(path, "/signin") || strings.Contains(path, "/auth") {
			return r.isUsingActiveSession(reqHeaders, reqCookies)
		}
	}

	// 3. Response body contains typical login form indicators
	if len(bodyBytes) > 0 {
		if (containsFoldASCII(bodyBytes, "login-form") || containsFoldASCII(bodyBytes, "sign in")) &&
			containsFoldASCII(bodyBytes, "<form") &&
			(containsFoldASCII(bodyBytes, "password") || containsFoldASCII(bodyBytes, "username") || containsFoldASCII(bodyBytes, "email")) {
			return r.isUsingActiveSession(reqHeaders, reqCookies)
		}
	}
	return false
}

func (r *Runner) extractAndSaveCSRFToken(resp *http.Response, bodyBytes []byte) {
	if resp == nil {
		return
	}

	var token string

	// 1. Check cookies first
	for _, cookie := range resp.Cookies() {
		name := strings.ToLower(cookie.Name)
		if strings.Contains(name, "csrf") || strings.Contains(name, "xsrf") {
			token = cookie.Value
			break
		}
	}

	// 2. Check response headers
	if token == "" {
		var keys []string
		for k := range resp.Header {
			kLower := strings.ToLower(k)
			if strings.Contains(kLower, "csrf") || strings.Contains(kLower, "xsrf") {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			slices.Sort(keys)
			for _, k := range keys {
				values := resp.Header[k]
				if len(values) > 0 && values[0] != "" {
					token = values[0]
					break
				}
			}
		}
	}

	// 3. Check HTML body meta tags or inputs (fast path: only if body mentions csrf/xsrf)
	if token == "" && len(bodyBytes) > 0 && (containsFoldASCII(bodyBytes, "csrf") || containsFoldASCII(bodyBytes, "xsrf")) {
		if matches := csrfMetaRegex.FindSubmatch(bodyBytes); len(matches) > 0 {
			for i := 1; i < len(matches); i++ {
				if len(matches[i]) > 0 {
					token = string(matches[i])
					break
				}
			}
		}
		if token == "" {
			if matches := csrfInputRegex.FindSubmatch(bodyBytes); len(matches) > 0 {
				for i := 1; i < len(matches); i++ {
					if len(matches[i]) > 0 {
						token = string(matches[i])
						break
					}
				}
			}
		}
	}

	if token != "" {
		r.csrfMu.Lock()
		r.activeCSRFToken = token
		r.csrfMu.Unlock()
	}
}

func (r *Runner) MaybeReauthenticate(ctx context.Context, reqHeaders, reqCookies map[string]string) (map[string]string, map[string]string, bool, error) {
	r.reauthMu.Lock()
	defer r.reauthMu.Unlock()

	// Double check: check if the session has already been refreshed since this request started/failed.
	isFresh := false
	r.configMu.RLock()
	for _, hName := range r.config.Settings.AuthHeaders {
		if r.config.GlobalHeaders[hName] != reqHeaders[hName] {
			isFresh = true
			break
		}
	}
	for _, cName := range r.config.Settings.AuthCookies {
		if r.config.Cookies[cName] != reqCookies[cName] {
			isFresh = true
			break
		}
	}
	if len(r.config.Settings.AuthHeaders) == 0 && len(r.config.Settings.AuthCookies) == 0 {
		for k, v := range r.config.GlobalHeaders {
			if reqHeaders[k] != v {
				isFresh = true
				break
			}
		}
		for k, v := range r.config.Cookies {
			if reqCookies[k] != v {
				isFresh = true
				break
			}
		}
	}

	if isFresh {
		headersCopy := maps.Clone(r.config.GlobalHeaders)
		cookiesCopy := maps.Clone(r.config.Cookies)
		r.configMu.RUnlock()
		return headersCopy, cookiesCopy, true, nil
	}
	r.configMu.RUnlock()

	// Check if probe is configured and session is still alive
	r.configMu.RLock()
	hasProbe := r.config.Settings.AuthProbeURL != ""
	r.configMu.RUnlock()

	if hasProbe {
		if time.Since(r.lastProbeTime) < 5*time.Second {
			r.logDebug("[Auth] Session considered alive (cached probe check within 5s).")
			return nil, nil, false, nil
		}

		if r.isSessionAliveViaProbe(ctx) {
			r.logDebug("[Auth] Session is still alive via probe, skipping re-authentication.")
			r.lastProbeTime = time.Now()
			return nil, nil, false, nil
		}
	}

	r.logInfo("[Session] Session expired. Initiating automatic re-authentication...")
	if err := r.RunAuthSequence(ctx); err != nil {
		return nil, nil, false, fmt.Errorf("re-authentication failed: %w", err)
	}
	r.lastProbeTime = time.Now()

	r.configMu.RLock()
	defer r.configMu.RUnlock()
	return maps.Clone(r.config.GlobalHeaders), maps.Clone(r.config.Cookies), true, nil

}

func (r *Runner) isSessionAliveViaProbe(ctx context.Context) bool {
	r.configMu.RLock()
	probePath := r.config.Settings.AuthProbeURL
	baseURL := r.config.BaseURL
	globalHeaders := maps.Clone(r.config.GlobalHeaders)
	cookies := maps.Clone(r.config.Cookies)
	r.configMu.RUnlock()

	if probePath == "" {
		return false
	}

	probeURL := probePath
	if !strings.HasPrefix(probeURL, "http://") && !strings.HasPrefix(probeURL, "https://") {
		probeURL = strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(probeURL, "/")
	}

	reqCtx, reqCancel := context.WithTimeout(ctx, 10*time.Second)
	defer reqCancel()

	req, err := http.NewRequestWithContext(reqCtx, "GET", probeURL, nil)
	if err != nil {
		r.logDebug("[Auth] Failed to create auth probe request: %v", err)
		return false
	}

	for k, v := range globalHeaders {
		req.Header.Set(k, v)
	}
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v}) // #nosec G124
	}

	hasUA := false
	for k := range req.Header {
		if strings.EqualFold(k, "User-Agent") {
			hasUA = true
			break
		}
	}
	if !hasUA {
		req.Header.Set("User-Agent", "Swazz/1.0 (+https://github.com/SecH0us3/swazz)")
	}

	r.logDebug("[Auth] Sending probe request to %s to check session validity...", probeURL)
	resp, err := r.client.Do(req)
	if err != nil {
		r.logDebug("[Auth] Probe request failed: %v", err)
		return false
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close() // #nosec G104
	}()

	r.logDebug("[Auth] Probe response status: %d", resp.StatusCode)
	return resp.StatusCode >= 200 && resp.StatusCode < 300

}
