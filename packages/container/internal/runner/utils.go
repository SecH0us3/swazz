// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// utils.go: General helper functions for the runner package.
// Includes path parameter handling, value truncation for previews,
// and payload merging logic.

package runner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"swazz-engine/internal/classifier"
	"swazz-engine/internal/generator"
	"swazz-engine/internal/swagger"
)

func (r *Runner) updateReplacer() {
	// One write lock for reading the variables and storing the replacer: under separate locks,
	// two workers extracting at once could store the older value's replacer last, and ranging
	// over the map while a worker writes it is a fatal error.
	r.configMu.Lock()
	defer r.configMu.Unlock()
	args := make([]string, 0, len(r.config.Variables)*2)
	for k, v := range r.config.Variables {
		args = append(args, "{{"+k+"}}", toString(v))
	}
	if len(args) > 0 {
		r.varReplacer = strings.NewReplacer(args...)
	} else {
		r.varReplacer = nil
	}
}

func (r *Runner) subVars(input string) string {
	r.configMu.RLock()
	defer r.configMu.RUnlock()
	return r.subVarsLocked(input)
}

func (r *Runner) subVarsLocked(input string) string {
	if r.varReplacer != nil {
		return r.varReplacer.Replace(input)
	}
	return input
}

func hasFields(ep *swagger.EndpointConfig) bool {
	return (ep.Schema.Properties != nil && len(ep.Schema.Properties) > 0) ||
		isFileUploadSchema(&ep.Schema) ||
		(ep.PathParams != nil && len(ep.PathParams) > 0) ||
		(ep.QueryParams != nil && len(ep.QueryParams) > 0) ||
		(ep.HeaderParams != nil && len(ep.HeaderParams) > 0)
}

func isNoBodyMethod(method string) bool {
	m := strings.ToUpper(method)
	return m == "GET" || m == "HEAD" || m == "OPTIONS"
}

func fillPathParams(path string, pathParams map[string]*swagger.SchemaProperty, gen *generator.Generator) string {
	if len(pathParams) == 0 && !strings.Contains(path, "{") {
		return path
	}

	result := path
	for name, schema := range pathParams {
		placeholder := "{" + name + "}"
		if strings.Contains(result, placeholder) {
			val := capPathParam(gen.Generate(name, schema))
			result = strings.ReplaceAll(result, placeholder, url.PathEscape(val))
		}
	}

	// Handle any remaining {param} not in pathParams, skipping {{param}}
	searchStart := 0
	for {
		start := strings.IndexByte(result[searchStart:], '{')
		if start < 0 {
			break
		}
		start += searchStart

		// Check for double brace
		if start+1 < len(result) && result[start+1] == '{' {
			searchStart = start + 2
			continue
		}

		end := strings.IndexByte(result[start:], '}')
		if end < 0 {
			break
		}

		fallbackSchema := &swagger.SchemaProperty{Type: "string"}
		val := capPathParam(gen.Generate("id", fallbackSchema))
		result = result[:start] + url.PathEscape(val) + result[start+end+1:]
		// do not advance searchStart, as string length changed
	}

	return result
}

func fillPathParamsFromMap(path string, params map[string]string) string {
	if len(params) == 0 && !strings.Contains(path, "{") {
		return path
	}

	result := path
	for name, val := range params {
		placeholder := "{" + name + "}"
		if strings.Contains(result, placeholder) {
			result = strings.ReplaceAll(result, placeholder, url.PathEscape(val))
		}
	}

	// Handle any remaining {param} not in params, skipping {{param}}
	var gen *generator.Generator
	searchStart := 0
	for {
		start := strings.IndexByte(result[searchStart:], '{')
		if start < 0 {
			break
		}
		start += searchStart

		// Check for double brace
		if start+1 < len(result) && result[start+1] == '{' {
			searchStart = start + 2
			continue
		}

		end := strings.IndexByte(result[start:], '}')
		if end < 0 {
			break
		}

		if gen == nil {
			gen = generator.New(nil, swagger.ProfileRandom, swagger.DefaultSettings())
		}
		fallbackSchema := &swagger.SchemaProperty{Type: "string"}
		val := capPathParam(gen.Generate("id", fallbackSchema))
		result = result[:start] + url.PathEscape(val) + result[start+end+1:]
	}

	return result
}

// capPathParam ensures a path parameter value is safe to embed in a URL segment.
// Practical limit: ~256 chars — beyond that the value doesn't add testing value
// and breaks URL parsers / logging infrastructure.
func capPathParam(v any) string {
	s := toString(v)
	const maxPathParamLen = 256
	if len(s) > maxPathParamLen {
		return s[:maxPathParamLen]
	}
	return s
}

func mergePayload(payload any, queryParams map[string]any) any {
	if !isNilValue(payload) {
		return payload
	}
	if len(queryParams) == 0 {
		return nil
	}
	return queryParams
}

// isNilValue reports whether v is nil or an interface wrapping a nil map/slice/pointer.
func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map, reflect.Slice, reflect.Pointer, reflect.Interface, reflect.Func, reflect.Chan:
		return rv.IsNil()
	}
	return false
}

// requestURIOf returns the path+query of rawURL, or "" if it does not parse.
func requestURIOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.RequestURI()
}

// ToSSE converts a full FuzzResult into the lightweight FuzzResultSSE for SSE broadcast.
// Raw payload and responseBody are replaced by short preview strings (≤200 chars).
// ResolvedPath is capped to 200 chars to avoid megabyte URLs in the UI.
// This is the ONLY place payload content is summarised — it never reaches the browser as raw data.
func ToSSE(r *swagger.FuzzResult) *swagger.FuzzResultSSE {
	resolvedPath := r.ResolvedPath
	if len(resolvedPath) > 200 {
		resolvedPath = resolvedPath[:200] + "…"
	}
	requestURI := r.RequestURI
	if len(requestURI) > 2048 {
		requestURI = requestURI[:2048] + "…"
	}
	hasHeaderInjection := false
	for _, f := range r.AnalyzerFindings {
		if f.RuleID == "swazz/crlf-injection" || f.RuleID == "swazz/header-injection" {
			hasHeaderInjection = true
			break
		}
	}

	var sseHeaders http.Header
	if hasHeaderInjection && r.ResponseHeaders != nil {
		sseHeaders = make(http.Header, len(r.ResponseHeaders))
		for k, vs := range r.ResponseHeaders {
			kTrunc := k
			if len(kTrunc) > 200 {
				kTrunc = kTrunc[:200] + "…"
			}
			truncated := make([]string, len(vs))
			for i, v := range vs {
				if len(v) > 1000 {
					truncated[i] = v[:1000] + "… [truncated]"
				} else {
					truncated[i] = v
				}
			}
			sseHeaders[kTrunc] = truncated
		}
	}

	var sseRequestHeaders map[string]string
	if r.RequestHeaders != nil {
		sseRequestHeaders = make(map[string]string, len(r.RequestHeaders))
		for k, v := range r.RequestHeaders {
			kTrunc := k
			if len(kTrunc) > 200 {
				kTrunc = kTrunc[:200] + "…"
			}
			if len(v) > 1000 {
				sseRequestHeaders[kTrunc] = v[:1000] + "… [truncated]"
			} else {
				sseRequestHeaders[kTrunc] = v
			}
		}
	}

	// Resolve OWASPCategory, OWASPAPICategory, and CWEIDs for a safe copy of
	// AnalyzerFindings, keeping whatever taxonomy the analyzer already supplied.
	var findingsCopy []swagger.AnalysisFinding
	if r.AnalyzerFindings != nil {
		findingsCopy = make([]swagger.AnalysisFinding, len(r.AnalyzerFindings))
		for i, f := range r.AnalyzerFindings {
			f.OWASPCategory, f.OWASPAPICategory, f.CWEIDs = classifier.ResolveTaxonomy(&f, r.Method, r.Endpoint)
			if len(f.Evidence) > 1000 {
				f.Evidence = f.Evidence[:1000] + "… [truncated]"
			}
			if len(f.Message) > 1000 {
				f.Message = f.Message[:1000] + "… [truncated]"
			}
			findingsCopy[i] = f
		}
	}

	replay, replayOmitted := replayPayload(r.Body, len(findingsCopy) > 0)

	// Determine overall categories for the FuzzResult without mutating r
	ruleID := classifier.RuleIDForResult(r)
	overallCategory := classifier.OWASPCategories(ruleID)
	overallAPICategory := classifier.OWASPAPICategories(ruleID, r.Method, r.Endpoint, r.Error)
	overallCWE := classifier.CWEIdentifiers(ruleID, r.Method, r.Endpoint, r.Error)
	if r.IsOOBCallback() {
		// No response: its status 0 is no network error, and the result is its OOB finding.
		for _, f := range findingsCopy {
			if f.RuleID == swagger.OOBInteractionRuleID {
				overallCategory, overallAPICategory, overallCWE = f.OWASPCategory, f.OWASPAPICategory, f.CWEIDs
				break
			}
		}
	}

	return &swagger.FuzzResultSSE{
		ID:                   r.ID,
		Endpoint:             r.Endpoint,
		ResolvedPath:         resolvedPath,
		RequestURI:           requestURI,
		Method:               r.Method,
		Profile:              r.Profile,
		Status:               r.Status,
		Duration:             r.Duration,
		PayloadSize:          r.PayloadSize,
		PayloadPreview:       previewAny(r.Payload, 200),
		ReplayPayload:        replay,
		ReplayPayloadOmitted: replayOmitted,
		ResponsePreview:      previewAny(r.ResponseBody, 1024),
		Error:                r.Error,
		Timestamp:            r.Timestamp,
		Retries:              r.Retries,
		ResponseSize:         r.ResponseSize,
		HasHeaderInjection:   hasHeaderInjection,
		ResponseHeaders:      sseHeaders,
		RequestHeaders:       sseRequestHeaders,
		AnalyzerFindings:     findingsCopy,
		Identity:             r.Identity,
		OWASPCategory:        overallCategory,
		OWASPAPICategory:     overallAPICategory,
		CWEIDs:               overallCWE,
	}
}

// replayPayload returns the request body as JSON for a result with a finding, so the dashboard
// can retest it. omitted is true when there was a body it cannot carry: binary, not JSON, or
// more than swagger.MaxReplayPayloadBytes.
func replayPayload(body any, hasFinding bool) (raw json.RawMessage, omitted bool) {
	if !hasFinding || isNilValue(body) {
		return nil, false
	}
	if _, isBytes := body.([]byte); isBytes {
		return nil, true
	}
	b, err := json.Marshal(body)
	if err != nil || len(b) > swagger.MaxReplayPayloadBytes {
		return nil, true
	}
	return b, false
}

// previewAny serialises any value into a short human-readable string.
// Instead of linear truncation, it recursively processes objects and arrays
// to keep all fields visible while capping long strings and large arrays.
func previewAny(v any, maxLen int) string {
	if v == nil {
		return ""
	}
	truncated := truncateValue(v, maxLen)
	b, _ := json.Marshal(truncated)
	return string(b)
}

func truncateValue(v any, maxLen int) any {
	if v == nil {
		return nil
	}
	if b, ok := v.([]byte); ok {
		if len(b) > maxLen {
			return fmt.Sprintf("<raw data: %d bytes (truncated)>", len(b))
		}
		v = string(b)
	}

	// Fast path for simple primitive types to avoid JSON round-trip
	switch val := v.(type) {
	case string:
		if len(val) > maxLen {
			return fmt.Sprintf("%s... [truncated %d chars]", val[:maxLen], len(val)-maxLen)
		}
		return val
	case int, int32, int64, uint, uint32, uint64, float32, float64, bool:
		return val
	}

	// Always normalize maps, slices, and structs to generic JSON map/slice structure
	// to avoid concrete nested types (like []string or map[string]string) bypassing recursive checks.
	mar, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("<error marshalling: %v>", err)
	}
	var generic any
	if err := json.Unmarshal(mar, &generic); err != nil {
		return fmt.Sprintf("<error unmarshalling: %v>", err)
	}
	return truncateValueGeneric(generic, maxLen)
}

func truncateValueGeneric(v any, maxLen int) any {
	switch val := v.(type) {
	case string:
		if len(val) > maxLen {
			return fmt.Sprintf("%s... [truncated %d chars]", val[:maxLen], len(val)-maxLen)
		}
		return val
	case map[string]any:
		res := make(map[string]any)
		count := 0
		for k, v := range val {
			if count > 50 {
				res["... (truncated keys)"] = fmt.Sprintf("and %d more keys", len(val)-50)
				break
			}
			res[k] = truncateValueGeneric(v, maxLen)
			count++
		}
		return res
	case []any:
		if len(val) <= 2 {
			res := make([]any, len(val))
			for i, v := range val {
				res[i] = truncateValueGeneric(v, maxLen)
			}
			return res
		}
		// Truncate long arrays to 2 elements + a count note
		res := make([]any, 0, 3)
		res = append(res, truncateValueGeneric(val[0], maxLen))
		res = append(res, truncateValueGeneric(val[1], maxLen))
		res = append(res, fmt.Sprintf("... and %d more elements", len(val)-2))
		return res
	default:
		return v
	}
}

func (r *Runner) updateStateReplacerLocked() {
	args := make([]string, 0, len(r.state)*2)
	for k, v := range r.state {
		args = append(args, "{{"+k+"}}", v)
	}
	if len(args) > 0 {
		r.stateReplacer = strings.NewReplacer(args...)
	} else {
		r.stateReplacer = nil
	}
}

func (r *Runner) subStateVars(input string) string {
	if !strings.Contains(input, "{{") {
		return input
	}

	r.stateMu.RLock()
	replacer := r.stateReplacer
	r.stateMu.RUnlock()

	if replacer != nil {
		return replacer.Replace(input)
	}
	return input
}

func (r *Runner) subStateVarsAny(v any) any {
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	if r.stateReplacer == nil {
		return v
	}
	return subVarsRecursive(v, r.stateReplacer)
}

func subVarsRecursive(v any, replacer *strings.Replacer) any {
	switch val := v.(type) {
	case string:
		if !strings.Contains(val, "{{") || replacer == nil {
			return val
		}
		return replacer.Replace(val)
	case map[string]any:
		res := make(map[string]any, len(val))
		for k, v := range val {
			res[k] = subVarsRecursive(v, replacer)
		}
		return res
	case []any:
		res := make([]any, len(val))
		for i, v := range val {
			res[i] = subVarsRecursive(v, replacer)
		}
		return res
	default:
		return v
	}
}

// toString converts basic types to strings without heavy reflection allocation.
func toString(v any) string {
	if v == nil {
		return ""
	}
	switch val := v.(type) {
	case string:
		return val
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	case bool:
		if val {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%v", v)
	}
}

// containsFoldASCII checks if haystack contains needle (ASCII case-insensitive) without heap allocations.
func containsFoldASCII(haystack []byte, needle string) bool {
	nLen := len(needle)
	hLen := len(haystack)
	if nLen == 0 {
		return true
	}
	if hLen < nLen {
		return false
	}

	firstLower := needle[0]
	firstUpper := firstLower
	if firstLower >= 'a' && firstLower <= 'z' {
		firstUpper = firstLower - 32
	} else if firstLower >= 'A' && firstLower <= 'Z' {
		firstLower = firstLower + 32
	}

	limit := hLen - nLen
	for i := 0; i <= limit; i++ {
		c := haystack[i]
		if c == firstLower || c == firstUpper {
			match := true
			for j := 1; j < nLen; j++ {
				hc := haystack[i+j]
				nc := needle[j]
				if hc != nc {
					if hc >= 'A' && hc <= 'Z' {
						hc += 32
					}
					if nc >= 'A' && nc <= 'Z' {
						nc += 32
					}
					if hc != nc {
						match = false
						break
					}
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

// newGenerator returns a generator for one endpoint of this run, registering the OOB tokens and
// SSTI expressions it sends in this run's stores.
func (r *Runner) newGenerator(profile swagger.FuzzingProfile, endpoint string) *generator.Generator {
	gen := generator.New(r.config.Dictionaries, profile, r.config.Settings)
	gen.RunID = r.config.RunID
	gen.Endpoint = endpoint
	gen.OOBStore = r.oobStore
	gen.OOBDNSDomain = r.oobDNSDomain
	gen.SSTIStore = r.sstiStore
	return gen
}
