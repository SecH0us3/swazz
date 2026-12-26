// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxOverviewResponseBytes bounds overview tool JSON responses (64 KiB).
	MaxOverviewResponseBytes = 64 * 1024
	// MaxToolResponseBytes is the hard ceiling for any MCP tool response (256 KiB).
	MaxToolResponseBytes = 256 * 1024
)

// ToolRegistry dispatches MCP tools/list and tools/call requests.
type ToolRegistry struct {
	manager *Manager
	store   *Store
}

// NewToolRegistry creates a ToolRegistry backed by manager and store.
func NewToolRegistry(manager *Manager, store *Store) *ToolRegistry {
	return &ToolRegistry{manager: manager, store: store}
}

// Definitions returns the JSON Schema definitions of all local MCP tools.
func (tr *ToolRegistry) Definitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "swazz_scan_start",
			Description: "Start a local API fuzzing scan against a target URL, OpenAPI/Swagger spec, or local config file. Returns a run_id immediately; poll with swazz_scan_status.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"target_url": map[string]any{
						"type":        "string",
						"description": "Base URL of the target API (e.g. https://api.example.com).",
					},
					"swagger_url": map[string]any{
						"type":        "string",
						"description": "OpenAPI/Swagger/GraphQL/HAR/Proto URL or local file path.",
					},
					"config_path": map[string]any{
						"type":        "string",
						"description": "Path to a local swazz.config.json file (stdio mcp_server entries are rejected).",
					},
					"endpoints": map[string]any{
						"type":        "array",
						"description": "Inline endpoint definitions when not using swagger_url.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"method":       map[string]any{"type": "string", "description": "HTTP method (GET, POST, PUT, DELETE, etc.)."},
								"path":         map[string]any{"type": "string", "description": "Endpoint path (e.g. /users/{id})."},
								"contentType":  map[string]any{"type": "string", "description": "Request Content-Type (e.g. application/json)."},
								"queryParams":  map[string]any{"type": "object", "description": "Query parameter schemas keyed by parameter name."},
								"headerParams": map[string]any{"type": "object", "description": "Header parameter schemas keyed by header name."},
								"pathParams":   map[string]any{"type": "object", "description": "Path parameter schemas keyed by parameter name."},
								"schema":       map[string]any{"type": "object", "description": "JSON Schema for request body."},
								"example":      map[string]any{"description": "Example request payload."},
							},
						},
					},
					"headers": map[string]any{
						"type":        "object",
						"description": "Request headers (values are automatically redacted before storage).",
						"additionalProperties": map[string]any{
							"type": "string",
						},
					},
					"profiles": map[string]any{
						"type":        "array",
						"description": "Fuzzing profiles to run (RANDOM, BOUNDARY, MALICIOUS).",
						"items":       map[string]any{"type": "string"},
					},
					"iterations": map[string]any{
						"type":        "integer",
						"description": "Iterations per profile [1..100] (default 10).",
						"minimum":     1,
						"maximum":     100,
					},
					"max_duration_sec": map[string]any{
						"type":        "integer",
						"description": "Maximum scan duration in seconds [5..600] (default 120).",
						"minimum":     5,
						"maximum":     600,
					},
					"concurrency": map[string]any{
						"type":        "integer",
						"description": "Parallel worker count [1..ceiling] (default 5).",
						"minimum":     1,
					},
					"store_exchanges": map[string]any{
						"type":        "string",
						"description": "Which HTTP exchanges to persist: 'anomalies' (default), 'findings_only', or 'all'.",
						"enum":        []string{"anomalies", "findings_only", "all"},
					},
					"max_exchanges_per_run": map[string]any{
						"type":        "integer",
						"description": "Maximum exchanges to store for this run (default 10000).",
						"minimum":     0,
						"maximum":     50000,
					},
				},
			},
		},
		{
			Name:        "swazz_scan_status",
			Description: "Get live or final execution status, request counts, and progress for a scan run.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"run_id"},
				"properties": map[string]any{
					"run_id": map[string]any{"type": "string", "description": "Scan run ID."},
				},
			},
		},
		{
			Name:        "swazz_scan_stop",
			Description: "Gracefully stop an active fuzzing scan and persist partial results.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"run_id"},
				"properties": map[string]any{
					"run_id": map[string]any{"type": "string", "description": "Scan run ID to stop."},
				},
			},
		},
		{
			Name:        "swazz_runs_list",
			Description: "List stored scan runs newest-first without HTTP bodies.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"status": map[string]any{
						"type": "string",
						"enum": []string{"running", "completed", "stopped", "timed_out", "failed"},
					},
					"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
					"offset": map[string]any{"type": "integer", "minimum": 0},
				},
			},
		},
		{
			Name:        "swazz_run_summary",
			Description: "Get a compact aggregate summary of a run (severity counts, top rules, top endpoints, status distribution) without HTTP bodies.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"run_id"},
				"properties": map[string]any{
					"run_id": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "swazz_findings_list",
			Description: "List paginated findings for a run with short evidence previews (<=200 chars) and no full HTTP bodies.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"run_id"},
				"properties": map[string]any{
					"run_id":   map[string]any{"type": "string"},
					"severity": map[string]any{"type": "string", "enum": []string{"error", "warning", "note"}},
					"rule_id":  map[string]any{"type": "string"},
					"endpoint": map[string]any{"type": "string"},
					"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
					"offset":   map[string]any{"type": "integer", "minimum": 0},
				},
			},
		},
		{
			Name:        "swazz_finding_get",
			Description: "Inspect a single finding in detail, including capped and sanitized payload/response body marked as untrusted target data.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"finding_id"},
				"properties": map[string]any{
					"finding_id":     map[string]any{"type": "string"},
					"max_body_bytes": map[string]any{"type": "integer", "minimum": 1, "maximum": 16384},
				},
			},
		},
		{
			Name:        "swazz_exchanges_query",
			Description: "Query stored HTTP/protocol exchanges for a run with filters and short previews (<=200 chars), without full bodies.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"run_id"},
				"properties": map[string]any{
					"run_id":         map[string]any{"type": "string"},
					"status":         map[string]any{"type": "integer"},
					"min_status":     map[string]any{"type": "integer"},
					"max_status":     map[string]any{"type": "integer"},
					"method":         map[string]any{"type": "string"},
					"endpoint":       map[string]any{"type": "string"},
					"anomalies_only": map[string]any{"type": "boolean"},
					"limit":          map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
					"offset":         map[string]any{"type": "integer", "minimum": 0},
				},
			},
		},
		{
			Name:        "swazz_exchange_get",
			Description: "Inspect a single stored exchange with redacted headers, capped/sanitized bodies, and untrusted target data framing.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"exchange_id"},
				"properties": map[string]any{
					"exchange_id":    map[string]any{"type": "string"},
					"max_body_bytes": map[string]any{"type": "integer", "minimum": 1, "maximum": 16384},
				},
			},
		},
		{
			Name:        "swazz_runs_diff",
			Description: "Compare two scan runs (base_run_id vs target_run_id) to identify new, fixed, and unchanged finding groups without HTTP bodies.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"base_run_id", "target_run_id"},
				"properties": map[string]any{
					"base_run_id":   map[string]any{"type": "string"},
					"target_run_id": map[string]any{"type": "string"},
				},
			},
		},
	}
}

// Call executes the named tool with JSON arguments and returns a ToolCallResult.
func (tr *ToolRegistry) Call(ctx context.Context, name string, rawArgs json.RawMessage) ToolCallResult {
	if len(rawArgs) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}

	switch name {
	case "swazz_scan_start":
		// Reject unknown fields (such as allow_private_ips) at the JSON boundary.
		dec := json.NewDecoder(strings.NewReader(string(rawArgs)))
		dec.DisallowUnknownFields()
		var req ScanStartRequest
		if err := dec.Decode(&req); err != nil {
			return errResult(fmt.Sprintf("invalid arguments: %v", err))
		}
		res, err := tr.manager.StartScan(ctx, req)
		if err != nil {
			return errResult(err.Error())
		}
		return okResult(res)

	case "swazz_scan_status":
		var args struct {
			RunID string `json:"run_id"`
		}
		if err := decodeStrict(rawArgs, &args); err != nil || args.RunID == "" {
			return errResult("run_id is required")
		}
		res, err := tr.manager.GetStatus(ctx, args.RunID)
		if err != nil {
			return errResult(mapStoreErr(err))
		}
		return okResult(res)

	case "swazz_scan_stop":
		var args struct {
			RunID string `json:"run_id"`
		}
		if err := decodeStrict(rawArgs, &args); err != nil || args.RunID == "" {
			return errResult("run_id is required")
		}
		res, err := tr.manager.StopScan(ctx, args.RunID)
		if err != nil {
			return errResult(mapStoreErr(err))
		}
		return okResult(res)

	case "swazz_runs_list":
		var args struct {
			Status string `json:"status"`
			Limit  int    `json:"limit"`
			Offset int    `json:"offset"`
		}
		if err := decodeStrict(rawArgs, &args); err != nil {
			return errResult(fmt.Sprintf("invalid arguments: %v", err))
		}
		runs, total, err := tr.store.ListRuns(ctx, args.Status, args.Limit, args.Offset)
		if err != nil {
			return errResult(err.Error())
		}
		return okResult(capSliceResponse("runs", runs, total, args.Offset, false))

	case "swazz_run_summary":
		var args struct {
			RunID string `json:"run_id"`
		}
		if err := decodeStrict(rawArgs, &args); err != nil || args.RunID == "" {
			return errResult("run_id is required")
		}
		summary, err := tr.store.GetRunSummary(ctx, args.RunID)
		if err != nil {
			return errResult(mapStoreErr(err))
		}
		return okResult(summary)

	case "swazz_findings_list":
		var args struct {
			RunID    string `json:"run_id"`
			Severity string `json:"severity"`
			RuleID   string `json:"rule_id"`
			Endpoint string `json:"endpoint"`
			Limit    int    `json:"limit"`
			Offset   int    `json:"offset"`
		}
		if err := decodeStrict(rawArgs, &args); err != nil || args.RunID == "" {
			return errResult("run_id is required")
		}
		findings, total, err := tr.store.ListFindings(ctx, args.RunID, args.Severity, args.RuleID, args.Endpoint, args.Limit, args.Offset)
		if err != nil {
			return errResult(mapStoreErr(err))
		}
		return okResult(capSliceResponse("findings", findings, total, args.Offset, true))

	case "swazz_finding_get":
		var args struct {
			FindingID    string `json:"finding_id"`
			MaxBodyBytes int    `json:"max_body_bytes"`
		}
		if err := decodeStrict(rawArgs, &args); err != nil || args.FindingID == "" {
			return errResult("finding_id is required")
		}
		detail, err := tr.store.GetFinding(ctx, args.FindingID, args.MaxBodyBytes)
		if err != nil {
			return errResult(mapStoreErr(err))
		}
		return okResult(detail)

	case "swazz_exchanges_query":
		var args struct {
			RunID         string `json:"run_id"`
			Status        int    `json:"status"`
			MinStatus     int    `json:"min_status"`
			MaxStatus     int    `json:"max_status"`
			Method        string `json:"method"`
			Endpoint      string `json:"endpoint"`
			AnomaliesOnly bool   `json:"anomalies_only"`
			Limit         int    `json:"limit"`
			Offset        int    `json:"offset"`
		}
		if err := decodeStrict(rawArgs, &args); err != nil || args.RunID == "" {
			return errResult("run_id is required")
		}
		exchanges, total, err := tr.store.QueryExchanges(ctx, args.RunID, args.Status, args.MinStatus, args.MaxStatus, args.Method, args.Endpoint, args.AnomaliesOnly, args.Limit, args.Offset)
		if err != nil {
			return errResult(mapStoreErr(err))
		}
		return okResult(capSliceResponse("exchanges", exchanges, total, args.Offset, true))

	case "swazz_exchange_get":
		var args struct {
			ExchangeID   string `json:"exchange_id"`
			MaxBodyBytes int    `json:"max_body_bytes"`
		}
		if err := decodeStrict(rawArgs, &args); err != nil || args.ExchangeID == "" {
			return errResult("exchange_id is required")
		}
		detail, err := tr.store.GetExchange(ctx, args.ExchangeID, args.MaxBodyBytes)
		if err != nil {
			return errResult(mapStoreErr(err))
		}
		return okResult(detail)

	case "swazz_runs_diff":
		var args struct {
			BaseRunID   string `json:"base_run_id"`
			TargetRunID string `json:"target_run_id"`
		}
		if err := decodeStrict(rawArgs, &args); err != nil || args.BaseRunID == "" || args.TargetRunID == "" {
			return errResult("base_run_id and target_run_id are required")
		}
		diff, err := tr.store.DiffRuns(ctx, args.BaseRunID, args.TargetRunID)
		if err != nil {
			return errResult(mapStoreErr(err))
		}
		capDiffResponse(diff)
		return okResult(diff)

	default:
		return errResult(fmt.Sprintf("unknown tool: %s", name))
	}
}

func decodeStrict(raw json.RawMessage, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func mapStoreErr(err error) string {
	if errors.Is(err, ErrNotFound) {
		return "not found"
	}
	return err.Error()
}

func capSliceResponse[T any](key string, items []T, total, offset int, untrusted bool) map[string]any {
	if items == nil {
		items = []T{}
	}
	truncated := false
	build := func(cur []T, trunc bool) map[string]any {
		hasMore := trunc || (offset+len(cur) < total)
		m := map[string]any{
			key:        cur,
			"total":    total,
			"has_more": hasMore,
		}
		if trunc {
			m["truncated"] = true
		}
		if untrusted {
			m["untrusted_target_data"] = true
			m["security_notice"] = UntrustedDataNotice
		}
		return m
	}

	cur := items
	for len(cur) > 0 {
		m := build(cur, truncated)
		b, err := json.Marshal(m)
		if err == nil && len(b) <= MaxOverviewResponseBytes {
			return m
		}
		truncated = true
		nextLen := len(cur) / 2
		if nextLen == len(cur) {
			nextLen = len(cur) - 1
		}
		cur = cur[:nextLen]
	}
	return build(cur, truncated)
}

func capDiffResponse(diff *RunDiff) {
	if diff == nil {
		return
	}
	for {
		b, err := json.Marshal(diff)
		if err == nil && len(b) <= MaxOverviewResponseBytes {
			return
		}
		if len(diff.NewFindings) == 0 && len(diff.FixedFindings) == 0 {
			return
		}
		diff.Truncated = true
		diff.HasMore = true
		if len(diff.NewFindings) >= len(diff.FixedFindings) && len(diff.NewFindings) > 0 {
			diff.NewFindings = diff.NewFindings[:len(diff.NewFindings)/2]
		} else if len(diff.FixedFindings) > 0 {
			diff.FixedFindings = diff.FixedFindings[:len(diff.FixedFindings)/2]
		}
	}
}

func okResult(v any) ToolCallResult {
	b, err := json.Marshal(v)
	if err != nil {
		return errResult(fmt.Sprintf("failed to marshal response: %v", err))
	}
	if len(b) > MaxToolResponseBytes {
		return errResult(fmt.Sprintf("response exceeds maximum tool output size (%d bytes > %d bytes)", len(b), MaxToolResponseBytes))
	}
	return ToolCallResult{
		Content: []ToolContent{{Type: "text", Text: string(b)}},
	}
}

func errResult(msg string) ToolCallResult {
	return ToolCallResult{
		Content: []ToolContent{{Type: "text", Text: msg}},
		IsError: true,
	}
}
