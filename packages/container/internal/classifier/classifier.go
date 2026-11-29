// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package classifier

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"swazz-engine/internal/swagger"
)

// Severity levels for findings.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityNote    Severity = "note"
	SeverityIgnore  Severity = "ignore"
)

// SourceOOBCallback is the Source of a finding made by an Out-of-Band callback: it has no
// response, and its Error holds the callback's evidence (token, protocol, source, ...).
const SourceOOBCallback = "oob_callback"

// IsOOBCallback reports whether f was made by an OOB callback rather than by a response.
func (f *Finding) IsOOBCallback() bool { return f != nil && f.Source == SourceOOBCallback }

// Finding is a classified fuzz result that is reportable.
type Finding struct {
	ID               string                 `json:"id"`
	RuleID           string                 `json:"ruleId"`
	Level            Severity               `json:"level"`
	Endpoint         string                 `json:"endpoint"`
	ResolvedPath     string                 `json:"resolvedPath"`
	Method           string                 `json:"method"`
	Profile          swagger.FuzzingProfile `json:"profile"`
	Status           int                    `json:"status"`
	Duration         int64                  `json:"duration"`
	Payload          any                    `json:"payload"`
	ResponseBody     any                    `json:"responseBody,omitempty"`
	Error            string                 `json:"error,omitempty"`
	Timestamp        int64                  `json:"timestamp"`
	Source           string                 `json:"source"`
	OWASPCategory    []string               `json:"owaspCategory,omitempty"`
	OWASPAPICategory []string               `json:"owaspApiCategory,omitempty"`
	CWEIDs           []string               `json:"cweIds,omitempty"`
}

// RulesConfig configures how results are classified.
type RulesConfig struct {
	Ignore      []int               `json:"ignore,omitempty"`
	Severity    map[string]Severity `json:"severity,omitempty"`
	Defaults    map[string]Severity `json:"defaults,omitempty"`
	IgnoreRules []IgnoreRule        `json:"ignore_rules,omitempty"`
}

var defaultIgnore = map[int]bool{
	401: true, 403: true, 404: true, 405: true, 422: true, 429: true,
}

var defaultDefaults = map[string]Severity{
	"1xx":           SeverityIgnore,
	"2xx":           SeverityIgnore,
	"3xx":           SeverityIgnore,
	"4xx":           SeverityError,
	"5xx":           SeverityError,
	"timeout":       SeverityError,
	"network_error": SeverityError,
}

// Classifier converts raw FuzzResults into Findings based on rules.
type Classifier struct {
	ignoreSet   map[int]bool
	severity    map[string]Severity
	defaults    map[string]Severity
	ignoreRules []IgnoreRule
}

// New creates a Classifier from optional rules config.
func New(rules *RulesConfig) *Classifier {
	c := &Classifier{
		ignoreSet:   make(map[int]bool),
		severity:    make(map[string]Severity),
		defaults:    defaultDefaults,
		ignoreRules: nil,
	}

	if rules == nil {
		for k, v := range defaultIgnore {
			c.ignoreSet[k] = v
		}
		return c
	}

	// Always seed with the built-in default ignore codes, then overlay any
	// user-supplied codes on top (merge, not replace).  This means specifying
	// "ignore": [400] extends the defaults rather than wiping out
	// 403/404/405/422/429.
	for k, v := range defaultIgnore {
		c.ignoreSet[k] = v
	}
	for _, code := range rules.Ignore {
		c.ignoreSet[code] = true
	}

	if rules.Severity != nil {
		c.severity = rules.Severity
	}
	// Merge user-supplied Defaults on top of the built-in defaultDefaults so
	// that a partial override (e.g. just "2xx") does not wipe out the rest.
	if rules.Defaults != nil {
		merged := make(map[string]Severity, len(defaultDefaults)+len(rules.Defaults))
		for k, v := range defaultDefaults {
			merged[k] = v
		}
		for k, v := range rules.Defaults {
			merged[k] = v
		}
		c.defaults = merged
	}
	c.ignoreRules = rules.IgnoreRules
	for i := range c.ignoreRules {
		if c.ignoreRules[i].Payload != "" && c.ignoreRules[i].PayloadRx == nil {
			c.ignoreRules[i].PayloadRx, _ = regexp.Compile(c.ignoreRules[i].Payload)
		}
	}

	return c
}

// Classify converts a FuzzResult into a Finding, or returns nil if ignored.
func (c *Classifier) Classify(result *swagger.FuzzResult) *Finding {
	level := c.resolveLevel(result)
	if level == SeverityIgnore {
		return nil
	}

	ruleID := RuleIDForResult(result)
	return &Finding{
		ID:               result.ID,
		RuleID:           ruleID,
		Level:            level,
		Endpoint:         result.Endpoint,
		ResolvedPath:     result.ResolvedPath,
		Method:           result.Method,
		Profile:          result.Profile,
		Status:           result.Status,
		Duration:         result.Duration,
		Payload:          result.Payload,
		ResponseBody:     result.ResponseBody,
		Error:            result.Error,
		Timestamp:        result.Timestamp,
		Source:           "status_code",
		OWASPCategory:    OWASPCategories(ruleID),
		OWASPAPICategory: OWASPAPICategories(ruleID, result.Method, result.Endpoint, result.Error),
		CWEIDs:           CWEIdentifiers(ruleID, result.Method, result.Endpoint, result.Error),
	}
}

// ClassifyAll classifies a slice of results, filtering out ignored ones.
func (c *Classifier) ClassifyAll(results []*swagger.FuzzResult) []*Finding {
	col := c.NewCollector()
	for _, r := range results {
		col.Add(r)
	}
	return col.Findings()
}

func (c *Classifier) resolveLevel(result *swagger.FuzzResult) Severity {
	status := result.Status

	// 1. Explicit ignore list
	if c.ignoreSet[status] {
		return SeverityIgnore
	}

	// 2. Explicit severity for this status code
	statusKey := strconv.Itoa(status)
	if sev, ok := c.severity[statusKey]; ok {
		return sev
	}

	// 3. Defaults by range
	var rangeKey string
	if status == 0 {
		if strings.Contains(result.Error, "timed out") {
			rangeKey = "timeout"
		} else {
			rangeKey = "network_error"
		}
	} else {
		rangeKey = fmt.Sprintf("%dxx", status/100)
	}

	if sev, ok := c.defaults[rangeKey]; ok {
		return sev
	}

	// 4. Fallback
	return SeverityError
}

// RuleIDForResult returns the default rule ID for a fuzz result based on its HTTP status code or error.
func RuleIDForResult(result *swagger.FuzzResult) string {
	if result.Status == 0 {
		if strings.Contains(result.Error, "timed out") {
			return "swazz/timeout"
		}
		return "swazz/network-error"
	}
	return fmt.Sprintf("swazz/status-%d", result.Status)
}
