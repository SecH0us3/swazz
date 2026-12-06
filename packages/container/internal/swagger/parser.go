// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package swagger

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// parserOptions holds parsed options for the swagger parser.
type parserOptions struct {
	maxNodes int
	maxDepth int
}

// ParserOption defines an option function for ParseSpec/ParseRawSpec.
type ParserOption func(*parserOptions)

// WithMaxNodes configures the maximum node resolution budget.
func WithMaxNodes(n int) ParserOption {
	return func(o *parserOptions) {
		o.maxNodes = n
	}
}

// WithMaxDepth configures the maximum recursion depth limit.
func WithMaxDepth(d int) ParserOption {
	return func(o *parserOptions) {
		o.maxDepth = d
	}
}

// ParseRawSpec checks if the data is YAML, converts it to JSON if needed, and delegates to ParseSpec.
func ParseRawSpec(data []byte, opts ...ParserOption) (*ParseResult, error) {
	if jsonData, err := ConvertYAMLToJSON(data); err == nil {
		data = jsonData
	}
	return ParseSpec(json.RawMessage(data), opts...)
}

// ParseSpec parses a Swagger/OpenAPI JSON spec into a ParseResult.
// Supports both OpenAPI 3.x and Swagger 2.0.
func ParseSpec(raw json.RawMessage, opts ...ParserOption) (*ParseResult, error) {
	o := &parserOptions{
		maxNodes: 50000,
		maxDepth: 64,
	}
	for _, opt := range opts {
		opt(o)
	}

	var spec map[string]json.RawMessage
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("invalid spec: not a JSON object: %w", err)
	}

	// Full spec needed for $ref resolution
	var fullSpec map[string]any
	if err := json.Unmarshal(raw, &fullSpec); err != nil {
		return nil, fmt.Errorf("invalid spec: %w", err)
	}

	basePath := determineBasePath(fullSpec)

	pathsRaw, ok := spec["paths"]
	if !ok {
		return nil, fmt.Errorf("invalid spec: no \"paths\" found")
	}

	var paths map[string]json.RawMessage
	if err := json.Unmarshal(pathsRaw, &paths); err != nil {
		return nil, fmt.Errorf("invalid spec: \"paths\" is not an object: %w", err)
	}

	sortedPaths := make([]string, 0, len(paths))
	for p := range paths {
		sortedPaths = append(sortedPaths, p)
	}
	sort.Strings(sortedPaths)

	methods := []string{"get", "post", "put", "patch", "delete"}
	var endpoints []EndpointConfig

	for _, path := range sortedPaths {
		pathItemRaw := paths[path]
		var pathItem map[string]json.RawMessage
		if err := json.Unmarshal(pathItemRaw, &pathItem); err != nil {
			continue
		}

		// Path-level parameters
		var pathLevelParams []any
		if pRaw, ok := pathItem["parameters"]; ok {
			if err := json.Unmarshal(pRaw, &pathLevelParams); err != nil {
				// Non-fatal: malformed path-level parameters are skipped
				_ = err
			}
		}

		for _, method := range methods {
			opRaw, ok := pathItem[method]
			if !ok {
				continue
			}

			var operation map[string]any
			if err := json.Unmarshal(opRaw, &operation); err != nil {
				continue
			}

			// Merge path-level + operation-level parameters
			allParams := mergeParams(pathLevelParams, operation)

			endpointHint := strings.ToUpper(method) + " " + path

			// Extract request body schema
			bodyResult := extractRequestSchema(operation, allParams, fullSpec, endpointHint, o.maxNodes, o.maxDepth)

			var schema SchemaProperty
			if bodyResult != nil {
				schema = bodyResult.schema
			}

			// If no body schema, create from query/path params
			if len(schema.Properties) == 0 {
				if paramSchema := extractParamsSchema(allParams); paramSchema != nil {
					schema = *paramSchema
				}
			}

			// Ensure schema has a type
			if schema.Type == "" && schema.Properties == nil {
				schema.Type = "object"
				schema.Properties = make(map[string]*SchemaProperty)
			}

			pathParams := extractPathParams(allParams)
			headerParams := extractHeaderParams(allParams, fullSpec, endpointHint, o.maxNodes, o.maxDepth)

			upperMethod := strings.ToUpper(method)
			var respSchema *SchemaProperty
			if upperMethod == "POST" || upperMethod == "PUT" {
				// Auto-chaining only inspects scalar fields on POST/PUT responses up to depth 3.
				// Bounding response schema resolution prevents large GET DTO graphs from bloating
				// serialized project configs and memory.
				respSchema = extractResponseSchema(operation, fullSpec, endpointHint, min(o.maxNodes, 256), min(o.maxDepth, 4))
			}

			ep := EndpointConfig{
				Path:           path,
				Method:         upperMethod,
				OperationID:    getStringField(operation, "operationId"),
				Deprecated:     isDeprecated(operation),
				Tags:           stringList(operation["tags"], maxTags),
				SecurityScopes: securityScopes(operation, fullSpec),
				Schema:         schema,
				ResponseSchema: respSchema,
				Links:          extractResponseLinks(operation, fullSpec),
			}
			if len(pathParams) > 0 {
				ep.PathParams = pathParams
			}
			if len(headerParams) > 0 {
				ep.HeaderParams = headerParams
			}
			if bodyResult != nil && bodyResult.contentType != "" {
				ep.ContentType = bodyResult.contentType
			}
			if bodyResult != nil && bodyResult.example != nil {
				ep.Example = bodyResult.example
			}

			endpoints = append(endpoints, ep)
		}
	}

	return &ParseResult{
		BasePath:  basePath,
		Endpoints: endpoints,
	}, nil
}

// determineBasePath extracts the base URL from the spec.
func determineBasePath(spec map[string]any) string {
	// OpenAPI 3.x
	if _, ok := spec["openapi"]; ok {
		if servers, ok := spec["servers"].([]any); ok && len(servers) > 0 {
			if srv, ok := servers[0].(map[string]any); ok {
				if url, ok := srv["url"].(string); ok {
					return normalizeBasePath(url)
				}
			}
		}
		return ""
	}

	// Swagger 2.0
	if _, ok := spec["swagger"]; ok {
		scheme := "https"
		if schemes, ok := spec["schemes"].([]any); ok && len(schemes) > 0 {
			if s, ok := schemes[0].(string); ok {
				scheme = s
			}
		}
		host, _ := spec["host"].(string)
		bp, _ := spec["basePath"].(string)
		if host != "" {
			return normalizeBasePath(fmt.Sprintf("%s://%s%s", scheme, host, bp))
		}
		return normalizeBasePath(bp)
	}

	return ""
}

// normalizeBasePath replaces {param} placeholders in server URLs with "default".
func normalizeBasePath(path string) string {
	var result strings.Builder
	i := 0
	for i < len(path) {
		if path[i] == '{' {
			j := strings.IndexByte(path[i:], '}')
			if j >= 0 {
				result.WriteString("default")
				i += j + 1
				continue
			}
		}
		result.WriteByte(path[i])
		i++
	}
	return result.String()
}

type bodyResult struct {
	schema      SchemaProperty
	contentType string
	example     any
}

// extractRequestSchema extracts the request body schema from an operation.
func extractRequestSchema(operation map[string]any, allParams []any, spec map[string]any, endpointHint string, maxNodes, maxDepth int) *bodyResult {
	// OpenAPI 3.x: requestBody → content → <mime> → schema
	if rb, ok := operation["requestBody"].(map[string]any); ok {
		if content, ok := rb["content"].(map[string]any); ok {
			preferred := []string{
				"application/json",
				"application/x-www-form-urlencoded",
				"multipart/form-data",
				"*/*",
			}

			var foundKey string
			for _, key := range preferred {
				if m, ok := content[key].(map[string]any); ok {
					if _, hasSchema := m["schema"]; hasSchema {
						foundKey = key
						break
					}
				}
			}

			// Fallback to any key with schema (deterministic order)
			if foundKey == "" {
				keys := make([]string, 0, len(content))
				for key := range content {
					keys = append(keys, key)
				}
				sort.Strings(keys)
				for _, key := range keys {
					if m, ok := content[key].(map[string]any); ok {
						if _, hasSchema := m["schema"]; hasSchema {
							foundKey = key
							break
						}
					}
				}
			}

			if foundKey != "" {
				if m, ok := content[foundKey].(map[string]any); ok {
					if s, ok := m["schema"]; ok {
						ct := foundKey
						if ct == "*/*" {
							ct = "application/json"
						}
						var example any
						if ex, ok := m["example"]; ok {
							example = ex
						} else if exs, ok := m["examples"]; ok {
							if examplesMap, ok := exs.(map[string]any); ok {
								if val, ok := examplesMap[ct]; ok {
									example = val
								} else {
									for _, exVal := range examplesMap {
										if exMap, ok := exVal.(map[string]any); ok {
											if val, ok := exMap["value"]; ok {
												example = val
												break
											}
										}
									}
								}
							} else {
								example = exs
							}
						} else {
							if sm, ok := s.(map[string]any); ok {
								if ex, ok := sm["example"]; ok {
									example = ex
								} else if df, ok := sm["default"]; ok {
									example = df
								}
							}
						}
						resolved := resolveSchemaWithHint(s, spec, nil, endpointHint, maxNodes, maxDepth)
						if encMap, ok := m["encoding"].(map[string]any); ok && resolved.Properties != nil {
							for propName, rawEnc := range encMap {
								encObj, ok := rawEnc.(map[string]any)
								if !ok {
									continue
								}
								ctList := parseMediaTypeList(getStringField(encObj, "contentType"))
								if len(ctList) == 0 {
									continue
								}
								if prop, exists := resolved.Properties[propName]; exists && prop != nil {
									prop.AcceptedMediaTypes = appendUniqueMediaTypes(prop.AcceptedMediaTypes, ctList...)
									if prop.Type == "array" && prop.Items != nil {
										prop.Items.AcceptedMediaTypes = appendUniqueMediaTypes(prop.Items.AcceptedMediaTypes, ctList...)
									}
								}
							}
						}
						if isBinaryUploadMIME(ct) {
							resolved.AcceptedMediaTypes = appendUniqueMediaTypes(resolved.AcceptedMediaTypes, ct)
							if resolved.Type == "string" && resolved.Format == "" {
								resolved.Format = "binary"
							}
						}
						if strings.Contains(strings.ToLower(ct), "multipart/form-data") {
							promoteBinaryMediaTypeProps(&resolved)
						}
						return &bodyResult{
							schema:      resolved,
							contentType: ct,
							example:     example,
						}
					}
				}
			}
		}
	}

	// Swagger 2.0: parameters with in: "body"
	for _, p := range allParams {
		if pm, ok := p.(map[string]any); ok {
			if pm["in"] == "body" {
				if s, ok := pm["schema"]; ok {
					var example any
					if ex, ok := pm["example"]; ok {
						example = ex
					} else if xex, ok := pm["x-examples"]; ok {
						example = xex
					} else {
						if sm, ok := s.(map[string]any); ok {
							if ex, ok := sm["example"]; ok {
								example = ex
							} else if df, ok := sm["default"]; ok {
								example = df
							}
						}
					}
					return &bodyResult{
						schema:      resolveSchemaWithHint(s, spec, nil, endpointHint, maxNodes, maxDepth),
						contentType: "application/json",
						example:     example,
					}
				}
			}
		}
	}

	// Swagger 2.0: parameters with in: "formData" (supports type: "file" -> multipart/form-data)
	if len(allParams) > 0 {
		props := make(map[string]*SchemaProperty)
		var required []string
		hasFile := false
		for _, p := range allParams {
			pm, ok := p.(map[string]any)
			if !ok || pm["in"] != "formData" {
				continue
			}
			name, _ := pm["name"].(string)
			if name == "" {
				continue
			}
			typ := getStringField(pm, "type")
			format := getStringField(pm, "format")
			if typ == "file" {
				typ = "string"
				format = "binary"
				hasFile = true
			} else if typ == "" {
				typ = "string"
			}
			props[name] = &SchemaProperty{
				Type:   typ,
				Format: format,
			}
			if req, ok := pm["required"].(bool); ok && req {
				required = append(required, name)
			}
		}
		if len(props) > 0 {
			ct := "application/x-www-form-urlencoded"
			if hasFile || hasConsumes(operation, "multipart/form-data") || hasConsumes(spec, "multipart/form-data") {
				ct = "multipart/form-data"
			}
			return &bodyResult{
				schema: SchemaProperty{
					Type:       "object",
					Properties: props,
					Required:   required,
				},
				contentType: ct,
			}
		}
	}

	return nil
}

func hasConsumes(obj map[string]any, target string) bool {
	consumes, ok := obj["consumes"].([]any)
	if !ok {
		return false
	}
	for _, c := range consumes {
		if s, ok := c.(string); ok && strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

// mergeParams merges path-level and operation-level parameters.
func mergeParams(pathLevel []any, operation map[string]any) []any {
	var opParams []any
	if p, ok := operation["parameters"].([]any); ok {
		opParams = p
	}
	merged := make([]any, 0)
	merged = append(merged, pathLevel...)
	merged = append(merged, opParams...)
	return merged
}

// extractParamsSchema extracts schemas from query parameters.
func extractParamsSchema(params []any) *SchemaProperty {
	props := make(map[string]*SchemaProperty)

	for _, p := range params {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		in, _ := pm["in"].(string)
		if in == "body" || in == "formData" || in == "header" || in == "path" {
			continue
		}
		name, _ := pm["name"].(string)
		if name == "" {
			continue
		}

		sp := &SchemaProperty{
			Type:   getStringField(pm, "type"),
			Format: getStringField(pm, "format"),
		}

		// Check nested schema
		if schema, ok := pm["schema"].(map[string]any); ok {
			if sp.Type == "" {
				sp.Type = getStringField(schema, "type")
			}
			if sp.Format == "" {
				sp.Format = getStringField(schema, "format")
			}
		}

		if sp.Type == "" {
			sp.Type = "string"
		}

		props[name] = sp
	}

	if len(props) == 0 {
		return nil
	}
	return &SchemaProperty{Type: "object", Properties: props}
}

// extractPathParams extracts path parameters as a SchemaProperty map.
func extractPathParams(params []any) map[string]*SchemaProperty {
	result := make(map[string]*SchemaProperty)

	for _, p := range params {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if pm["in"] != "path" {
			continue
		}
		name, _ := pm["name"].(string)
		if name == "" {
			continue
		}

		sp := &SchemaProperty{
			Type:   getStringField(pm, "type"),
			Format: getStringField(pm, "format"),
		}
		if schema, ok := pm["schema"].(map[string]any); ok {
			if sp.Type == "" {
				sp.Type = getStringField(schema, "type")
			}
			if sp.Format == "" {
				sp.Format = getStringField(schema, "format")
			}
		}
		if sp.Type == "" {
			sp.Type = "string"
		}
		result[name] = sp
	}

	return result
}

// extractHeaderParams extracts header parameters for injection fuzzing.
func extractHeaderParams(params []any, spec map[string]any, endpointHint string, maxNodes, maxDepth int) map[string]*SchemaProperty {
	result := make(map[string]*SchemaProperty)

	for _, p := range params {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		if pm["in"] != "header" {
			continue
		}
		name, _ := pm["name"].(string)
		if name == "" {
			continue
		}

		if schema, ok := pm["schema"]; ok {
			resolved := resolveSchemaWithHint(schema, spec, nil, endpointHint, maxNodes, maxDepth)
			result[name] = &resolved
		} else {
			result[name] = &SchemaProperty{
				Type:   getStringField(pm, "type"),
				Format: getStringField(pm, "format"),
			}
			if result[name].Type == "" {
				result[name].Type = "string"
			}
		}
	}

	return result
}

// isDeprecated reports whether an operation object carries OpenAPI's `deprecated: true` (Swagger
// 2.0 and OpenAPI 3.x alike). Only the JSON boolean counts: a string "true" is not the spec's
// field, and reading it as one would report operations the spec never marked.
func isDeprecated(operation map[string]any) bool {
	v, ok := operation["deprecated"].(bool)
	return ok && v
}

// maxTags and maxScopes bound what one operation can add to the project config.
const (
	maxTags   = 16
	maxScopes = 32
)

// stringList returns the strings of a JSON array (other elements are skipped), at most limit of
// them, each at most 128 bytes.
func stringList(v any, limit int) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range arr {
		if len(out) == limit {
			break
		}
		if str, ok := e.(string); ok && str != "" && len(str) <= 128 {
			out = append(out, str)
		}
	}
	return out
}

// securityScopes returns the OAuth scopes the operation's security requirements name. An
// operation's own security array replaces the spec's top-level one, even when it is empty
// (OpenAPI: `security: []` makes the operation public).
func securityScopes(operation, fullSpec map[string]any) []string {
	reqs, ok := operation["security"]
	if !ok {
		reqs = fullSpec["security"]
	}
	arr, ok := reqs.([]any)
	if !ok {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, req := range arr {
		m, ok := req.(map[string]any)
		if !ok {
			continue
		}
		for _, scopes := range m {
			for _, sc := range stringList(scopes, maxScopes) {
				if !seen[sc] && len(out) < maxScopes {
					seen[sc] = true
					out = append(out, sc)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func getStringField(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func parseMediaTypeList(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	var out []string
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func appendUniqueMediaTypes(existing []string, items ...string) []string {
	seen := make(map[string]bool)
	for _, e := range existing {
		seen[strings.ToLower(e)] = true
	}
	for _, item := range items {
		k := strings.ToLower(strings.TrimSpace(item))
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		existing = append(existing, strings.TrimSpace(item))
	}
	return existing
}

func isBinaryUploadMIME(mimeType string) bool {
	m := strings.ToLower(strings.TrimSpace(mimeType))
	if semi := strings.IndexByte(m, ';'); semi > 0 {
		m = strings.TrimSpace(m[:semi])
	}
	if m == "" || m == "*/*" || m == "application/json" || m == "application/xml" ||
		m == "application/x-www-form-urlencoded" || m == "multipart/form-data" ||
		strings.HasPrefix(m, "text/") || strings.HasSuffix(m, "+json") || strings.HasSuffix(m, "+xml") {
		return false
	}
	return true
}

func hasBinaryUploadMIME(list []string) bool {
	for _, item := range list {
		if isBinaryUploadMIME(item) {
			return true
		}
	}
	return false
}

func promoteBinaryMediaTypeProps(s *SchemaProperty) {
	if s == nil {
		return
	}
	if s.Type == "string" && s.Format == "" && hasBinaryUploadMIME(s.AcceptedMediaTypes) {
		s.Format = "binary"
	}
	if s.Items != nil {
		promoteBinaryMediaTypeProps(s.Items)
	}
	for _, prop := range s.Properties {
		promoteBinaryMediaTypeProps(prop)
	}
}

var preferredSuccessCodes = []string{"200", "201", "202", "2XX", "2xx"}

func extractResponseSchema(operation map[string]any, spec map[string]any, endpointHint string, maxNodes, maxDepth int) *SchemaProperty {
	responses, ok := operation["responses"].(map[string]any)
	if !ok {
		return nil
	}
	for _, code := range preferredSuccessCodes {
		rawResp, exists := responses[code]
		if !exists {
			continue
		}
		respObj := derefMap(rawResp, spec)
		if respObj == nil {
			continue
		}
		// OpenAPI 3.x: responses.<code>.content.<mime>.schema
		if content, ok := respObj["content"].(map[string]any); ok {
			for _, mime := range []string{"application/json", "*/*"} {
				if media, ok := content[mime].(map[string]any); ok {
					if s, ok := media["schema"]; ok {
						resolved := resolveSchemaWithHint(s, spec, nil, endpointHint+" resp", maxNodes, maxDepth)
						return &resolved
					}
				}
			}
			mimes := make([]string, 0, len(content))
			for mime := range content {
				mimes = append(mimes, mime)
			}
			sort.Strings(mimes)
			for _, mime := range mimes {
				if media, ok := content[mime].(map[string]any); ok {
					if s, ok := media["schema"]; ok {
						resolved := resolveSchemaWithHint(s, spec, nil, endpointHint+" resp", maxNodes, maxDepth)
						return &resolved
					}
				}
			}
		}
		// Swagger 2.0: responses.<code>.schema
		if s, ok := respObj["schema"]; ok {
			resolved := resolveSchemaWithHint(s, spec, nil, endpointHint+" resp", maxNodes, maxDepth)
			return &resolved
		}
	}
	return nil
}

func extractResponseLinks(operation map[string]any, spec map[string]any) []ResponseLink {
	responses, ok := operation["responses"].(map[string]any)
	if !ok {
		return nil
	}
	var out []ResponseLink
	for _, code := range preferredSuccessCodes {
		respObj := derefMap(responses[code], spec)
		if respObj == nil {
			continue
		}
		linksMap, ok := respObj["links"].(map[string]any)
		if !ok {
			continue
		}
		linkNames := make([]string, 0, len(linksMap))
		for k := range linksMap {
			linkNames = append(linkNames, k)
		}
		sort.Strings(linkNames)
		for _, linkName := range linkNames {
			lm := derefMap(linksMap[linkName], spec)
			if lm == nil {
				continue
			}
			rl := ResponseLink{
				Name:         linkName,
				OperationID:  getStringField(lm, "operationId"),
				OperationRef: getStringField(lm, "operationRef"),
			}
			if paramsRaw, ok := lm["parameters"].(map[string]any); ok && len(paramsRaw) > 0 {
				rl.Parameters = make(map[string]string, len(paramsRaw))
				for pk, pv := range paramsRaw {
					if ps, ok := pv.(string); ok {
						rl.Parameters[pk] = ps
					}
				}
			}
			if rl.OperationID != "" || rl.OperationRef != "" {
				out = append(out, rl)
			}
		}
	}
	return out
}

func derefMap(v any, spec map[string]any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if ref, ok := m["$ref"].(string); ok && strings.HasPrefix(ref, "#/") {
		curr := any(spec)
		for _, seg := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			seg = strings.ReplaceAll(strings.ReplaceAll(seg, "~1", "/"), "~0", "~")
			next, ok := curr.(map[string]any)
			if !ok {
				return nil
			}
			curr = next[seg]
		}
		if resolved, ok := curr.(map[string]any); ok {
			return resolved
		}
		return nil
	}
	return m
}
