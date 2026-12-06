// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httputil"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"swazz-engine/internal/analyzer"
	"swazz-engine/internal/autochain"
	"swazz-engine/internal/generator"
	"swazz-engine/internal/generator/payloads"
	"swazz-engine/internal/logger"
	"swazz-engine/internal/safenet"
	"swazz-engine/internal/swagger"
)

// maxResponseRead is how much of a response body is read in all: the analyzers' prefix and then
// the drain that keeps the connection reusable and measures a body sent without a Content-Length.
// The target controls the body; past this much it is dropped with its connection. It sits well
// above the size baselines the response-size-anomaly analyzer compares against.
const maxResponseRead = 8 << 20

// sentOOBTokens is what the caller of a request knows of the OOB callback tokens it carries.
type sentOOBTokens struct {
	ids []string
	// known is false when the caller cannot say: a MALICIOUS request is then searched for UUIDs.
	known bool
}

// executeRequest sends a request whose OOB tokens its caller does not know (a replay through
// ExecuteRequest, a test): a MALICIOUS one is searched for them.
func (r *Runner) executeRequest(
	ctx context.Context,
	baseURL, resolvedPath, originalPath, method string,
	headers, cookies map[string]string,
	payload any,
	profile swagger.FuzzingProfile,
	queryParams map[string]any,
	generatedHeaders map[string]string,
	contentType string,
) *swagger.FuzzResult {
	return r.sendRequest(ctx, baseURL, resolvedPath, originalPath, method, headers, cookies,
		payload, profile, queryParams, generatedHeaders, contentType, sentOOBTokens{}, nil)
}

// executeGeneratedRequest sends a request built by the run's generators, which carries exactly the
// OOB tokens oobTokens (generatedPayload.oobTokens): the request is logged for each of them, and
// is not searched for others.
//
// A token reaches the wire request unchanged on every path a generated value takes: path params
// and query values are escaped, and a UUID's hex digits and hyphens are unreserved; variable
// substitution only replaces {{name}} references. A value can be dropped before sending (a global
// header or the CSRF token overwriting a generated one, a path param cut at 256 bytes): its token
// then never reaches the target, so no callback ever shows the request logged for it. A token
// echoed by the target and sent again through a chaining variable keeps the request that first
// carried it.
func (r *Runner) executeGeneratedRequest(
	ctx context.Context,
	baseURL, resolvedPath, originalPath, method string,
	headers, cookies map[string]string,
	payload any,
	profile swagger.FuzzingProfile,
	queryParams map[string]any,
	generatedHeaders map[string]string,
	contentType string,
	oobTokens []string,
) *swagger.FuzzResult {
	return r.executeGeneratedRequestPinned(ctx, baseURL, resolvedPath, originalPath, method, headers, cookies,
		payload, profile, queryParams, generatedHeaders, contentType, oobTokens, nil)
}

func (r *Runner) executeGeneratedRequestPinned(
	ctx context.Context,
	baseURL, resolvedPath, originalPath, method string,
	headers, cookies map[string]string,
	payload any,
	profile swagger.FuzzingProfile,
	queryParams map[string]any,
	generatedHeaders map[string]string,
	contentType string,
	oobTokens []string,
	pinned []autochain.PinnedBinding,
) *swagger.FuzzResult {
	return r.sendRequest(ctx, baseURL, resolvedPath, originalPath, method, headers, cookies,
		payload, profile, queryParams, generatedHeaders, contentType, sentOOBTokens{ids: oobTokens, known: true}, pinned)
}

// sendRequest sends one request with sendRequestUnmasked and masks every weak token the run has
// seen in its result: the one place every executor's result passes on its way out.
func (r *Runner) sendRequest(
	ctx context.Context,
	baseURL, resolvedPath, originalPath, method string,
	headers, cookies map[string]string,
	payload any,
	profile swagger.FuzzingProfile,
	queryParams map[string]any,
	generatedHeaders map[string]string,
	contentType string,
	oobTokens sentOOBTokens,
	pinned []autochain.PinnedBinding,
) *swagger.FuzzResult {
	res := r.sendRequestUnmasked(ctx, baseURL, resolvedPath, originalPath, method, headers, cookies,
		payload, profile, queryParams, generatedHeaders, contentType, oobTokens, pinned)
	r.maskRunTokens(res)
	return res
}

func (r *Runner) sendRequestUnmasked(
	ctx context.Context,
	baseURL, resolvedPath, originalPath, method string,
	headers, cookies map[string]string,
	payload any,
	profile swagger.FuzzingProfile,
	queryParams map[string]any,
	generatedHeaders map[string]string,
	contentType string,
	oobTokens sentOOBTokens,
	pinned []autochain.PinnedBinding,
) *swagger.FuzzResult {
	if r.waitWhileHeld(ctx) {
		// Stopped while held: the request was never sent, and must not pass for a timeout.
		return &swagger.FuzzResult{
			ID:           uuid.New().String(),
			Endpoint:     originalPath,
			ResolvedPath: resolvedPath,
			Method:       method,
			Profile:      profile,
			Error:        "not sent: the scan stopped while it was held",
			NotSent:      true,
			Timestamp:    time.Now().UnixMilli(),
		}
	}
	if strings.HasPrefix(originalPath, "mcp://") {
		return r.executeMCPRequest(ctx, originalPath, payload, profile, headers, cookies)
	}
	if strings.HasPrefix(originalPath, "webmcp://") {
		// WebMCP tools live inside a browser page (navigator.modelContext) and can
		// only be invoked from that page. There is no network executor for them yet,
		// so fail closed: falling through would send a nonsense "CALL <base>/webmcp://..."
		// HTTP request to the target and feed its error page to the MCP analyzers.
		return &swagger.FuzzResult{
			ID:           uuid.New().String(),
			Endpoint:     originalPath,
			ResolvedPath: originalPath,
			Method:       method,
			Profile:      profile,
			Payload:      payload,
			Error:        "webmcp:// endpoints require a browser-side executor and are not fuzzed over HTTP",
			Timestamp:    time.Now().UnixMilli(),
		}
	}
	if method == "GRPC" || strings.HasPrefix(baseURL, "grpc://") || strings.HasPrefix(baseURL, "grpcs://") {
		return r.executeGRPCRequest(ctx, baseURL, resolvedPath, originalPath, payload, profile, generatedHeaders)
	}
	if method == "WS" || strings.HasPrefix(baseURL, "ws://") || strings.HasPrefix(baseURL, "wss://") {
		return r.executeWebSocketRequest(ctx, baseURL, resolvedPath, originalPath, method, payload, profile, headers, generatedHeaders)
	}

	// Merge headers: generatedHeaders < global headers
	isBody := !isNoBodyMethod(method)
	mergedHeaders := make(map[string]string, len(generatedHeaders)+len(headers)+2)
	for k, v := range generatedHeaders {
		mergedHeaders[k] = r.subStateVars(v)
	}

	r.configMu.RLock()
	for k, v := range headers {
		// Apply variable substitution to global headers too
		mergedHeaders[k] = r.subStateVars(r.subVarsLocked(v))
	}

	hasUA := false
	for k := range mergedHeaders {
		if strings.EqualFold(k, "user-agent") {
			hasUA = true
			break
		}
	}

	randomizeUA := r.config.Settings.RandomizeUserAgent
	proxyList := r.config.Settings.ProxyList
	enableAdaptiveRateLimit := r.config.Settings.EnableAdaptiveRateLimit

	if !hasUA {
		if randomizeUA {
			mergedHeaders["User-Agent"] = getRandomUserAgent()
		} else {
			mergedHeaders["User-Agent"] = "Swazz/1.0 (+https://github.com/SecH0us3/swazz)"
		}
	}

	effectiveCT := contentType
	if effectiveCT == "" {
		effectiveCT = "application/json"
	}
	hasContentType := false
	payload = r.subStateVarsAny(payload)
	for k := range mergedHeaders {
		if strings.EqualFold(k, "content-type") {
			hasContentType = true
			break
		}
	}
	if isBody && !hasContentType {
		mergedHeaders["Content-Type"] = effectiveCT
	}

	base, err := url.Parse(strings.TrimRight(baseURL, "/"))
	var rawURL string
	if err == nil {
		rawURL = base.JoinPath(resolvedPath).String() // #nosec G125 -- fuzzer intentionally constructs target request paths
	} else {
		rawURL = strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(resolvedPath, "/")
	}
	rawURL = r.subStateVars(r.subVarsLocked(rawURL))

	if len(queryParams) > 0 {
		if parsedURL, err := url.Parse(rawURL); err == nil {
			query := parsedURL.Query()
			for k, v := range queryParams {
				query.Set(k, r.subStateVars(toString(v)))
			}
			parsedURL.RawQuery = query.Encode()
			rawURL = parsedURL.String()
		}
	}

	timeoutMs := r.config.Settings.TimeoutMs
	r.configMu.RUnlock()
	if timeoutMs <= 0 {
		timeoutMs = 10000
	}

	for attempt := 0; ; attempt++ {
		payloadSize := 0
		reqCtx, reqCancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)

		// Clone cookies on the first attempt to prevent concurrent map read/write races
		if attempt == 0 {
			r.configMu.RLock()
			cookies = maps.Clone(cookies)
			r.configMu.RUnlock()
		}

		// Inject CSRF token if active and request is unsafe (POST, PUT, DELETE, PATCH)
		r.csrfMu.RLock()
		activeCSRF := r.activeCSRFToken
		r.csrfMu.RUnlock()

		if activeCSRF != "" && (method == "POST" || method == "PUT" || method == "DELETE" || method == "PATCH") {
			// 1. Inject into mergedHeaders
			hasCSRFHeader := false
			for k := range mergedHeaders {
				kLower := strings.ToLower(k)
				if strings.Contains(kLower, "csrf") || strings.Contains(kLower, "xsrf") {
					mergedHeaders[k] = activeCSRF
					hasCSRFHeader = true
				}
			}
			if !hasCSRFHeader {
				mergedHeaders["X-CSRF-Token"] = activeCSRF
			}

			// 2. Inject into payload body if payload is map[string]any
			if m, ok := payload.(map[string]any); ok {
				// Make a copy of map to avoid mutating the shared configuration definition
				mCopy := make(map[string]any)
				for k, v := range m {
					mCopy[k] = v
				}
				for k := range mCopy {
					kLower := strings.ToLower(k)
					if strings.Contains(kLower, "csrf") || strings.Contains(kLower, "xsrf") {
						mCopy[k] = activeCSRF
					}
				}
				payload = mCopy
			}
		}

		var bodyReader io.Reader
		var reqBody []byte
		fileUploadSent := false
		if isBody && payload != nil {
			if strings.Contains(effectiveCT, "x-www-form-urlencoded") {
				if m, ok := payload.(map[string]any); ok {
					vals := url.Values{}
					for k, v := range m {
						vals.Set(k, formFieldValue(v))
					}
					reqBody = []byte(vals.Encode())
					bodyReader = bytes.NewReader(reqBody)
				}
			}
			if bodyReader == nil && strings.Contains(effectiveCT, "xml") {
				if m, ok := payload.(map[string]any); ok {
					xmlContent, _ := generator.ToXML(m, "request")
					soapBody, _ := generator.WrapInSOAP(xmlContent)
					reqBody = []byte(soapBody)
					bodyReader = bytes.NewReader(reqBody)
				}
			}

			if bodyReader == nil && strings.Contains(effectiveCT, "multipart/form-data") {
				if m, ok := payload.(map[string]any); ok {
					var mpBuf bytes.Buffer
					mw := multipart.NewWriter(&mpBuf)
					keys := make([]string, 0, len(m))
					for k := range m {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					mpOk := true
					mpFilesWritten := 0
					for _, k := range keys {
						v := m[k]
						switch tv := v.(type) {
						case swagger.UploadFile:
							if err := writeMultipartFile(mw, k, tv); err != nil {
								mpOk = false
							} else {
								mpFilesWritten++
							}
						case *swagger.UploadFile:
							if tv != nil {
								if err := writeMultipartFile(mw, k, *tv); err != nil {
									mpOk = false
								} else {
									mpFilesWritten++
								}
							}
						case []any:
							for _, item := range tv {
								switch uf := item.(type) {
								case swagger.UploadFile:
									if err := writeMultipartFile(mw, k, uf); err != nil {
										mpOk = false
									} else {
										mpFilesWritten++
									}
								case *swagger.UploadFile:
									if uf != nil {
										if err := writeMultipartFile(mw, k, *uf); err != nil {
											mpOk = false
										} else {
											mpFilesWritten++
										}
									}
								default:
									if err := mw.WriteField(k, multipartFieldValue(item)); err != nil {
										mpOk = false
									}
								}
							}
						default:
							if err := mw.WriteField(k, multipartFieldValue(v)); err != nil {
								mpOk = false
							}
						}
					}
					if err := mw.Close(); err == nil && mpOk {
						reqBody = mpBuf.Bytes()
						bodyReader = bytes.NewReader(reqBody)
						// Ensure Content-Type includes the exact multipart boundary.
						setContentTypeHeader(mergedHeaders, mw.FormDataContentType())
						fileUploadSent = mpFilesWritten > 0
					}
				}
			}

			if bodyReader == nil && !strings.Contains(effectiveCT, "multipart/form-data") {
				var rawUF *swagger.UploadFile
				switch tv := payload.(type) {
				case swagger.UploadFile:
					rawUF = &tv
				case *swagger.UploadFile:
					rawUF = tv
				}
				if rawUF != nil {
					reqBody = rawUF.Data
					bodyReader = bytes.NewReader(reqBody)
					fileUploadSent = true
					// Intentionally override application/octet-stream with the probe's Content-Type
					// so raw binary upload endpoints are tested for MIME/magic-byte validation.
					ct := strings.TrimSpace(rawUF.ContentType)
					if ct == "" {
						if effectiveCT != "" && !strings.Contains(strings.ToLower(effectiveCT), "json") {
							ct = effectiveCT
						} else {
							ct = "application/octet-stream"
						}
					}
					setContentTypeHeader(mergedHeaders, ct)
				}
			}

			if bodyReader == nil {
				for hk, hv := range mergedHeaders {
					if strings.EqualFold(hk, "content-type") && strings.Contains(strings.ToLower(hv), "multipart/form-data") {
						setContentTypeHeader(mergedHeaders, "application/json")
						break
					}
				}
				reqBody, _ = json.Marshal(payload)
				bodyReader = bytes.NewReader(reqBody)
			}
			payloadSize = len(reqBody)
		}

		if len(cookies) > 0 {
			var sb strings.Builder
			i := 0
			for k, v := range cookies {
				if i > 0 {
					sb.WriteString("; ")
				}
				sb.WriteString(k)
				sb.WriteByte('=')
				sb.WriteString(v)
				i++
			}
			mergedHeaders["Cookie"] = sb.String()
		}

		req, err := http.NewRequestWithContext(reqCtx, method, rawURL, bodyReader)
		if err != nil {
			reqCancel()
			return &swagger.FuzzResult{
				ID: uuid.New().String(), Endpoint: originalPath, ResolvedPath: resolvedPath,
				RequestURI: requestURIOf(rawURL),
				Method:     method, Profile: profile, Status: 0, Payload: mergePayload(payload, queryParams), PayloadSize: payloadSize,
				Error: err.Error(), Timestamp: time.Now().UnixMilli(), Retries: attempt,
				RequestHeaders: mergedHeaders,
			}
		}

		for k, v := range mergedHeaders {
			if strings.EqualFold(k, "Host") {
				req.Host = v
			} else if !strings.EqualFold(k, "Cookie") || len(cookies) == 0 {
				req.Header.Set(k, v)
			}
		}
		if len(cookies) > 0 {
			for k, v := range cookies {
				req.AddCookie(&http.Cookie{Name: k, Value: v}) // #nosec G124
			}
		}

		if logger.IsDebugEnabled() || r.config.Settings.Debug {
			if reqDump, dumpErr := httputil.DumpRequestOut(req, true); dumpErr == nil {
				r.logDebug("\n--- Fuzz Request ---\n%s\n--------------------", string(reqDump))
			}
		}

		// Log the request for the OOB tokens it carries, so a callback shows what was sent.
		tokens := oobTokens.ids
		if !oobTokens.known && profile == swagger.ProfileMalicious && r.oobStore.Size() > 0 {
			tokens = oobUUIDsInRequest(rawURL, mergedHeaders, reqBody)
		}
		if len(tokens) > 0 {
			reqLog := &swagger.RequestLog{
				Method:       method,
				URL:          rawURL,
				Headers:      mergedHeaders,
				OriginalPath: originalPath,
				ResolvedPath: req.URL.RequestURI(),
				Body:         string(reqBody),
			}
			for _, token := range tokens {
				r.oobStore.UpdateRequest(token, reqLog)
			}
		}

		clientToUse := r.client
		if len(proxyList) > 0 {
			clientToUse = r.proxiedClient()
		}

		start := time.Now()
		// codeql[go/request-forgery] false positive: fuzzer needs to request arbitrary user URLs
		resp, err := clientToUse.Do(req)
		duration := time.Since(start).Milliseconds()

		if err == nil && (logger.IsDebugEnabled() || r.config.Settings.Debug) {
			r.logDebug("\n--- Fuzz Response ---\n%s\n---------------------", dumpResponseMasked(resp))
		}

		if err != nil {
			reqCancel()
			errMsg := err.Error()
			if ctx.Err() != nil {
				errMsg = fmt.Sprintf("Request timed out after %dms", timeoutMs)
			}
			return &swagger.FuzzResult{
				ID: uuid.New().String(), Endpoint: originalPath, ResolvedPath: resolvedPath,
				RequestURI: req.URL.RequestURI(),
				Method:     method, Profile: profile, Status: 0, Duration: duration,
				Payload: mergePayload(payload, queryParams), PayloadSize: payloadSize, Error: errMsg, Timestamp: time.Now().UnixMilli(), Retries: attempt,
				RequestHeaders: mergedHeaders,
			}
		}

		// Handle 429 with backoff
		if resp.StatusCode == 429 && attempt < maxRetriesOn429 {
			// Drained before closing so the connection is kept for the retry.
			safenet.DrainBody(resp.Body, maxResponseRead)
			resp.Body.Close() // #nosec G104 -- error from Body.Close irrelevant after 429 backoff
			reqCancel()

			var backoff time.Duration
			if enableAdaptiveRateLimit {
				retryAfter := resp.Header.Get("Retry-After")
				if retryAfter != "" {
					if seconds, err := strconv.Atoi(retryAfter); err == nil {
						backoff = time.Duration(seconds) * time.Second
					} else if httpDate, err := http.ParseTime(retryAfter); err == nil {
						backoff = time.Until(httpDate)
					}
					const maxBackoff = 30 * time.Second
					if backoff > maxBackoff {
						backoff = maxBackoff
					}
				}
			}

			if backoff <= 0 {
				backoff = time.Duration(defaultBackoffMs*(attempt+1)) * time.Millisecond
			}

			jitter := time.Duration(payloads.IntRange(0, 500)) * time.Millisecond
			timer := time.NewTimer(backoff + jitter)
			select {
			case <-timer.C:
				timer.Stop()
				continue
			case <-ctx.Done():
				timer.Stop()
				return &swagger.FuzzResult{
					ID: uuid.New().String(), Endpoint: originalPath, ResolvedPath: resolvedPath,
					RequestURI: req.URL.RequestURI(),
					Method:     method, Profile: profile, Status: 429, Duration: duration,
					Payload: mergePayload(payload, queryParams), PayloadSize: payloadSize, Timestamp: time.Now().UnixMilli(), Retries: attempt,
					RequestHeaders: mergedHeaders,
				}
			}
		}

		var respBody any
		var rawBodyBytes []byte
		needsBody := resp.StatusCode >= 400 || r.config.Settings.AnalyzeResponseBody || r.hasChainingRuleFor(originalPath) || r.shouldHarvestAutoChain(originalPath, method, resp.StatusCode, profile)
		if needsBody {
			buf := bufPool.Get().(*bytes.Buffer)
			buf.Reset()
			io.Copy(buf, io.LimitReader(resp.Body, 51200)) // #nosec G104 -- error intentionally ignored; buf.Len() check handles empty reads
			if buf.Len() > 0 {
				rawBodyBytes = bytes.Clone(buf.Bytes())
				var parsed any
				if json.Unmarshal(rawBodyBytes, &parsed) == nil {
					respBody = parsed
				} else {
					respBody = string(rawBodyBytes)
				}
			}
			PutBuffer(buf)
		}
		discarded := safenet.DrainBody(resp.Body, maxResponseRead-int64(len(rawBodyBytes)))
		resp.Body.Close() // #nosec G104 -- close error irrelevant once the body is no longer read
		reqCancel()

		// Extract and save CSRF token if present
		r.extractAndSaveCSRFToken(resp, rawBodyBytes)
		r.extractChainingVariables(originalPath, resp, rawBodyBytes)

		// Check for session expiration and trigger re-auth
		if r.isSessionExpired(resp, rawBodyBytes, mergedHeaders, cookies, profile) && attempt < 1 {
			newHeaders, newCookies, refreshed, reauthErr := r.MaybeReauthenticate(ctx, mergedHeaders, cookies)
			if reauthErr != nil {
				r.logError("Automatic re-authentication failed: %v", reauthErr)
			} else if refreshed {
				// Update cookies/headers for retry
				cookies = newCookies
				mergedHeaders = make(map[string]string)
				for k, v := range generatedHeaders {
					mergedHeaders[k] = r.subStateVars(v)
				}
				r.configMu.RLock()
				for k, v := range newHeaders {
					mergedHeaders[k] = r.subStateVars(r.subVarsLocked(v))
				}
				hasCT := false
				for k := range mergedHeaders {
					if strings.EqualFold(k, "content-type") {
						hasCT = true
						break
					}
				}
				if isBody && !hasCT {
					mergedHeaders["Content-Type"] = effectiveCT
				}
				// Re-calculate rawURL with new variables if any
				base, parseErr := url.Parse(strings.TrimRight(baseURL, "/"))
				if parseErr == nil {
					rawURL = base.JoinPath(resolvedPath).String() // #nosec G125 -- fuzzer intentionally constructs target request paths
				} else {
					rawURL = strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(resolvedPath, "/")
				}
				rawURL = r.subStateVars(r.subVarsLocked(rawURL))
				r.configMu.RUnlock()

				if len(queryParams) > 0 {
					if parsedURL, err := url.Parse(rawURL); err == nil {
						query := parsedURL.Query()
						for k, v := range queryParams {
							query.Set(k, r.subStateVars(toString(v)))
						}
						parsedURL.RawQuery = query.Encode()
						rawURL = parsedURL.String()
					}
				}

				continue // Retry request with new auth session
			}
		}

		// Without a Content-Length this is what was read: for a body cut off past maxResponseRead,
		// a lower bound.
		responseSize := resp.ContentLength
		if responseSize < 0 {
			responseSize = int64(len(rawBodyBytes)) + discarded
		}
		if logger.IsDebugEnabled() && originalPath == "/users" {
			r.logDebug("Users response: status=%d ContentLength=%d len(rawBodyBytes)=%d discarded=%d AnalyzeResponseBody=%t",
				resp.StatusCode, resp.ContentLength, len(rawBodyBytes), discarded, r.config.Settings.AnalyzeResponseBody)
		}

		result := &swagger.FuzzResult{
			ID:              uuid.New().String(),
			Endpoint:        originalPath,
			ResolvedPath:    resolvedPath,
			RequestURI:      req.URL.RequestURI(),
			Method:          method,
			Profile:         profile,
			Status:          resp.StatusCode,
			Duration:        duration,
			Payload:         mergePayload(payload, queryParams),
			Body:            payload,
			PayloadSize:     payloadSize,
			ResponseBody:    respBody,
			ResponseSize:    responseSize,
			ResponseHeaders: resp.Header,
			RequestHeaders:  mergedHeaders,
			Timestamp:       time.Now().UnixMilli(),
		}

		// Only responses to the scan's own identity feed it: BOLA and DIFFERENTIAL probes go out
		// as other identities or anonymously, and must not set User A's variables.
		switch profile {
		case swagger.ProfileRandom, swagger.FuzzingProfile("BASELINE"):
			r.detector.Load().HarvestFromResponse(originalPath, method, resp.StatusCode, respBody, payload, queryParams)
		case swagger.ProfileMalicious, swagger.ProfileBoundary:
			// The target may echo these payloads in ID-like fields: not IDs to replay.
			r.detector.Load().ExtractVariablesFromResponse(originalPath, method, resp.StatusCode, respBody)
		}
		r.harvestAutoChain(originalPath, resolvedPath, method, resp.StatusCode, profile, resp.Header, rawBodyBytes, payload, queryParams, pinned)
		r.recordAutoChainOutcome(originalPath, method, resp.StatusCode, pinned)

		if r.config.Settings.AnalyzeResponseBody {
			baselineSize, multiplier, baselineTime := r.anomalyBaselines(method, originalPath, profile, r.config.Settings)
			input := analyzer.AcquireInput(analyzer.AnalysisInput{
				SentPayload:     result.Payload,
				ResponseBody:    rawBodyBytes,
				ResponseHeaders: resp.Header,
				Duration:        duration,
				Profile:         profile,
				Endpoint:        originalPath,
				Method:          method,
				StatusCode:      resp.StatusCode,
				FileUploadSent:  fileUploadSent,
				ResponseSize:    responseSize,
				BaselineSize:    baselineSize,
				SizeMultiplier:  multiplier,
				BaselineTimeMs:  baselineTime,
				TimeThresholdMs: r.config.Settings.TimeAnomalyThresholdMs,
				Settings:        r.config.Settings,
				Deprecated:      r.isDeprecatedOp(method, originalPath),
				SentHeaders:     mergedHeaders,
				SentCookies:     cookies,
			})
			result.AnalyzerFindings = r.analyzer.Analyze(input)
			r.recordWeakTokens(result, input.TokenRedactions())
			analyzer.ReleaseInput(input)
			if fileUploadSent && profile == swagger.ProfileMalicious && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				r.maybeVerifyUploadedFile(ctx, clientToUse, baseURL, req.URL, originalPath, method, mergedHeaders, cookies, payload, profile, resp.Header, respBody, result)
			}
			if (logger.IsDebugEnabled() || r.config.Settings.Debug) && len(result.AnalyzerFindings) > 0 {
				r.logDebug("Analyzer: Found findings for %s %s: %v", method, originalPath, result.AnalyzerFindings)
			}
			if logger.IsDebugEnabled() && profile == swagger.ProfileMalicious && originalPath == "/users" {
				r.logDebug("Users anomaly check: method=%s baseline=%d observed=%d mult=%.1f findings=%d payload=%v",
					method, baselineSize, responseSize, multiplier, len(result.AnalyzerFindings), result.Payload)
			}
		}

		return result
	}
}

// mayHoldUUID reports whether s has length of at least 36 and contains at least 4 hyphens,
// the minimum required for a canonical UUID (8-4-4-4-12).
func mayHoldUUID[T ~string | ~[]byte](s T) bool {
	if len(s) < 36 {
		return false
	}
	count := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '-' {
			count++
			if count == 4 {
				return true
			}
		}
	}
	return false
}

// oobUUIDsInRequest returns the UUIDs (OOB callback tokens) a request carries in its URL, header
// names and values, and body: every part of the wire request a payload can reach.
func oobUUIDsInRequest(rawURL string, headers map[string]string, body []byte) []string {
	var matches []string
	if mayHoldUUID(rawURL) {
		matches = uuidRegex.FindAllString(rawURL, -1)
	}
	for k, v := range headers {
		if mayHoldUUID(k) {
			matches = append(matches, uuidRegex.FindAllString(k, -1)...)
		}
		if mayHoldUUID(v) {
			matches = append(matches, uuidRegex.FindAllString(v, -1)...)
		}
	}
	if mayHoldUUID(body) {
		for _, m := range uuidRegex.FindAll(body, -1) {
			matches = append(matches, string(m))
		}
	}
	return matches
}

var multipartQuoteEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "")
var headerCRLFSanitizer = strings.NewReplacer("\r", "", "\n", "")

func setContentTypeHeader(headers map[string]string, ct string) {
	for hk := range headers {
		if strings.EqualFold(hk, "content-type") && hk != "Content-Type" {
			delete(headers, hk)
		}
	}
	headers["Content-Type"] = headerCRLFSanitizer.Replace(ct)
}

func multipartFieldValue(v any) string {
	switch tv := v.(type) {
	case map[string]any, []any:
		if encoded, err := json.Marshal(tv); err == nil {
			return string(encoded)
		}
	}
	return toString(v)
}

func formFieldValue(v any) string {
	switch tv := v.(type) {
	case swagger.UploadFile:
		if tv.Filename != "" {
			return tv.Filename
		}
		return "upload.bin"
	case *swagger.UploadFile:
		if tv != nil {
			if tv.Filename != "" {
				return tv.Filename
			}
			return "upload.bin"
		}
		return ""
	}
	return toString(v)
}

func writeMultipartFile(mw *multipart.Writer, field string, uf swagger.UploadFile) error {
	h := make(textproto.MIMEHeader)
	safeField := multipartQuoteEscaper.Replace(field)
	safeName := multipartQuoteEscaper.Replace(uf.Filename)
	if safeName == "" {
		safeName = "upload.bin"
	}
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, safeField, safeName))
	ct := strings.TrimSpace(uf.ContentType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	h.Set("Content-Type", multipartQuoteEscaper.Replace(ct))
	part, err := mw.CreatePart(h)
	if err != nil {
		return err
	}
	_, err = part.Write(uf.Data)
	return err
}
