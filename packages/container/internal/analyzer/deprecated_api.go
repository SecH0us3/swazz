// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package analyzer

import (
	"fmt"
	"net/http"

	"swazz-engine/internal/swagger"
)

// DeprecatedAPIRuleID is the rule a deprecated operation that is still served reports under.
const DeprecatedAPIRuleID = "swazz/deprecated-api-leak"

// DeprecatedAPIAnalyzer reports an operation the OpenAPI spec marks `deprecated: true` that the
// server still answers with a 2xx: a retired API version that stays reachable keeps whatever
// weaknesses it had, without the attention the current one gets (OWASP API9:2023).
//
// It is passive: it only looks at the responses to operations the spec lists, and never probes
// paths outside the spec (finding undocumented "shadow" endpoints is a different check). It
// reports each operation once per run, on the first 2xx, whatever the payload. Deprecated
// parameters are not checked: a 2xx does not show the server read a parameter it was sent.
type DeprecatedAPIAnalyzer struct {
	seen *onceSet
}

func (a *DeprecatedAPIAnalyzer) Analyze(input *AnalysisInput) []swagger.AnalysisFinding {
	if !input.Deprecated || input.StatusCode < 200 || input.StatusCode >= 300 {
		return nil
	}
	if a.seen != nil && !a.seen.first(input.Method+" "+input.Endpoint) {
		return nil
	}
	return []swagger.AnalysisFinding{{
		RuleID: DeprecatedAPIRuleID,
		Level:  "note",
		Message: fmt.Sprintf("%s %s is marked deprecated in the OpenAPI spec but the server still serves it (HTTP %d).",
			input.Method, input.Endpoint, input.StatusCode),
		Evidence: fmt.Sprintf("Method: %s | Path: %s | Status: %d %s | Spec: operation has deprecated: true",
			input.Method, input.Endpoint, input.StatusCode, http.StatusText(input.StatusCode)),
		OWASPAPICategory: []string{"API9:2023 Improper Assets Management"},
		OWASPCategory:    []string{"A02:2025 Security Misconfiguration"},
		CWEIDs:           []string{"CWE-1059"},
	}}
}
