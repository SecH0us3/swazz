// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package classifier

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"

	"swazz-engine/internal/swagger"
)

func TestOWASPCategories(t *testing.T) {
	tests := []struct {
		ruleID   string
		expected []string
	}{
		{"swazz/bola-idor", []string{"A01:2025 Broken Access Control"}},
		{"swazz/tenant-isolation-bypass", []string{"A01:2025 Broken Access Control"}},
		{"swazz/unauthorized-access", []string{"A07:2025 Authentication Failures", "A01:2025 Broken Access Control"}},
		{"swazz/sensitive-data-leak", []string{"A01:2025 Broken Access Control"}},
		{"swazz/no-rate-limit", []string{"A06:2025 Insecure Design"}},
		{"swazz/rate-limit-active", []string{"A06:2025 Insecure Design"}},
		{"swazz/response-size-anomaly", []string{"A06:2025 Insecure Design"}},
		{"swazz/oob-interaction", []string{"A01:2025 Broken Access Control"}},
		{"swazz/cors-misconfig", []string{"A02:2025 Security Misconfiguration"}},
		{"swazz/csp-missing", []string{"A02:2025 Security Misconfiguration"}},
		{"swazz/csp-unsafe-directive", []string{"A02:2025 Security Misconfiguration"}},
		{"swazz/crlf-injection", []string{"A05:2025 Injection"}},
		{"swazz/header-injection", []string{"A05:2025 Injection"}},
		{"swazz/reflected-xss", []string{"A05:2025 Injection"}},
		{"swazz/rce-leak", []string{"A05:2025 Injection"}},
		{"swazz/time-based-sqli", []string{"A05:2025 Injection"}},
		{"swazz/time-based-cmdi", []string{"A05:2025 Injection"}},
		{"swazz/stack-trace-leak", []string{"A10:2025 Mishandling of Exceptional Conditions"}},
		{"swazz/null-pointer-exception", []string{"A10:2025 Mishandling of Exceptional Conditions"}},
		{"swazz/sql-error-leak", []string{"A10:2025 Mishandling of Exceptional Conditions"}},
		{"swazz/timeout", []string{"A10:2025 Mishandling of Exceptional Conditions"}},
		{"swazz/network-error", []string{"A10:2025 Mishandling of Exceptional Conditions"}},
		{"swazz/status-500", []string{"A10:2025 Mishandling of Exceptional Conditions"}},
		{"swazz/status-503", []string{"A10:2025 Mishandling of Exceptional Conditions"}},
		{"swazz/status-200", nil},
		{"unknown-rule", nil},
	}

	for _, tt := range tests {
		t.Run(tt.ruleID, func(t *testing.T) {
			got := OWASPCategories(tt.ruleID)
			if !reflect.DeepEqual(got, tt.expected) {
				t.Errorf("OWASPCategories(%s) = %v; want %v", tt.ruleID, got, tt.expected)
			}
		})
	}
}

func TestResolveTaxonomyPrefersAnalyzerValues(t *testing.T) {
	// swazz/prototype-pollution has no entry in the rule-ID lookup tables, so
	// recomputing its taxonomy used to blank out the mapping the analyzer set.
	af := swagger.AnalysisFinding{
		RuleID:           "swazz/prototype-pollution",
		OWASPCategory:    []string{"A08:2025 Software or Data Integrity Failures"},
		OWASPAPICategory: []string{"API3:2023 Broken Object Property Level Authorization"},
		CWEIDs:           []string{"CWE-1321"},
	}

	web, api, cwe := ResolveTaxonomy(&af, "POST", "/api/users")

	assert.Equal(t, []string{"A08:2025 Software or Data Integrity Failures"}, web)
	assert.Equal(t, []string{"API3:2023 Broken Object Property Level Authorization"}, api)
	assert.Equal(t, []string{"CWE-1321"}, cwe)
}

// TestResolveTaxonomyMergesRuleTableCategories: the rule tables classify these
// injection findings as API10:2023 while the analyzers tag them API8:2023.
// Preferring either side alone empties a card, so both must survive.
func TestResolveTaxonomyMergesRuleTableCategories(t *testing.T) {
	for _, ruleID := range []string{
		"swazz/sql-error-leak", "swazz/reflected-xss", "swazz/cmdi-leak",
		"swazz/ssti-leak", "swazz/xxe-leak",
	} {
		af := swagger.AnalysisFinding{
			RuleID:           ruleID,
			OWASPAPICategory: []string{"API8:2023 Security Misconfiguration"},
		}

		_, api, _ := ResolveTaxonomy(&af, "GET", "/x")

		assert.Contains(t, api, "API8:2023 Security Misconfiguration", ruleID)
		assert.Contains(t, api, "API10:2023 Unsafe Consumption of APIs", ruleID)
	}
}

func TestMergeTaxonomyDeduplicatesAndKeepsOrder(t *testing.T) {
	assert.Equal(t, []string{"a", "b", "c"}, mergeTaxonomy([]string{"a", "b"}, []string{"b", "c"}))
	assert.Equal(t, []string{"x"}, mergeTaxonomy(nil, []string{"x"}))
	assert.Equal(t, []string{"y"}, mergeTaxonomy([]string{"y"}, nil))
	assert.Empty(t, mergeTaxonomy(nil, nil))
}

func TestResolveTaxonomyFallsBackToRuleTables(t *testing.T) {
	af := swagger.AnalysisFinding{RuleID: "swazz/reflected-xss"}

	web, api, cwe := ResolveTaxonomy(&af, "GET", "/search")

	assert.Equal(t, OWASPCategories("swazz/reflected-xss"), web)
	assert.Equal(t, OWASPAPICategories("swazz/reflected-xss", "GET", "/search", ""), api)
	assert.Equal(t, CWEIdentifiers("swazz/reflected-xss", "GET", "/search", ""), cwe)
	assert.NotEmpty(t, web)
}

func TestEvaluateOWASPAPI_FileUploadRules(t *testing.T) {
	uploadMatches := EvaluateOWASPAPI(&ClassificationContext{
		RuleID:   "swazz/unvalidated-file-upload",
		Method:   "POST",
		Endpoint: "/upload",
	})
	require := assert.New(t)
	require.Len(uploadMatches, 1)
	require.Equal("API8:2023 Security Misconfiguration", uploadMatches[0].Category)
	require.Equal("CWE-434", uploadMatches[0].CWE)

	parserMatches := EvaluateOWASPAPI(&ClassificationContext{
		RuleID:   "swazz/file-parser-error",
		Method:   "POST",
		Endpoint: "/upload",
	})
	require.Len(parserMatches, 1)
	require.Equal("API8:2023 Security Misconfiguration", parserMatches[0].Category)
	require.Equal("CWE-755", parserMatches[0].CWE)

	require.Equal([]string{"A06:2025 Insecure Design"}, OWASPCategories("swazz/unvalidated-file-upload"))
	require.Equal([]string{"A10:2025 Mishandling of Exceptional Conditions"}, OWASPCategories("swazz/file-parser-error"))
}

// TestClassifyAllKeepsAnalyzerTaxonomy covers the real call site: swazz/prototype-pollution
// has no entry in the rule-ID lookup tables, so recomputing its taxonomy blanked out the
// mapping the analyzer had set (see internal/analyzer/prototype_pollution.go).
func TestClassifyAllKeepsAnalyzerTaxonomy(t *testing.T) {
	res := &swagger.FuzzResult{
		ID: "r1", Endpoint: "/api/users", Method: "POST", Status: 200,
		AnalyzerFindings: []swagger.AnalysisFinding{{
			RuleID:           "swazz/prototype-pollution",
			Level:            "error",
			Message:          "Prototype pollution",
			OWASPAPICategory: []string{"API3:2023 Broken Object Property Level Authorization"},
			OWASPCategory:    []string{"A08:2025 Software or Data Integrity Failures"},
			CWEIDs:           []string{"CWE-1321"},
		}},
	}

	findings := New(nil).ClassifyAll([]*swagger.FuzzResult{res})

	assert.Len(t, findings, 1)
	assert.Equal(t, []string{"A08:2025 Software or Data Integrity Failures"}, findings[0].OWASPCategory)
	assert.Equal(t, []string{"API3:2023 Broken Object Property Level Authorization"}, findings[0].OWASPAPICategory)
	assert.Equal(t, []string{"CWE-1321"}, findings[0].CWEIDs)
}

func TestGrpcAndMcpRulesAreClassified(t *testing.T) {
	// grpc.go and mcp.go set no inline taxonomy at all, so these rely entirely
	// on the rule-ID tables. Before this change every one returned empty and the
	// findings landed in the dashboard's "Unmapped / Other" bucket.
	for _, id := range []string{
		"swazz/grpc-server-crash", "swazz/grpc-internal-error",
		"swazz/grpc-unknown-error", "swazz/grpc-data-loss",
		"swazz/mcp-server-crash", "swazz/mcp-tool-exception",
		"swazz/mcp-secret-leak", "swazz/mcp-resource-leak",
		"swazz/mcp-prompt-injection-reflection", "swazz/mcp-tool-error-reflection",
	} {
		af := swagger.AnalysisFinding{RuleID: id}
		web, api, cwe := ResolveTaxonomy(&af, "POST", "/x")
		if len(web) == 0 || len(api) == 0 || len(cwe) == 0 {
			t.Errorf("%s is unclassified: web=%v api=%v cwe=%v", id, web, api, cwe)
		}
	}
}

func TestBFLATaxonomy(t *testing.T) {
	explicit := EvaluateOWASPAPI(&ClassificationContext{
		RuleID: "swazz/bfla", Method: "DELETE", Endpoint: "/users/{id}",
		Evidence: "Identity: User B (role user), Endpoint: DELETE /users/1, Status: 204, Reason: deny rule DELETE /users/** (Similarity: 0.10)",
	})
	inferred := EvaluateOWASPAPI(&ClassificationContext{
		RuleID: "swazz/bfla", Method: "GET", Endpoint: "/admin/users",
		Evidence: "Identity: User B (role user), Endpoint: GET /admin/users, Status: 200, Reason: privileged path /admin/users (Similarity: 0.97)",
	})
	for name, ms := range map[string][]ClassificationMatch{"explicit": explicit, "inferred": inferred} {
		var api5 *ClassificationMatch
		for i := range ms {
			if ms[i].Category == "API5:2023 Broken Function Level Authorization" {
				api5 = &ms[i]
			}
		}
		if assert.NotNil(t, api5, name) {
			assert.Equal(t, "CWE-285", api5.CWE, name)
		}
	}
	assert.Equal(t, "CERTAIN", findCategory(explicit, "API5:2023 Broken Function Level Authorization").Confidence)
	assert.Equal(t, "HIGH", findCategory(inferred, "API5:2023 Broken Function Level Authorization").Confidence)
	assert.Equal(t, []string{"A01:2025 Broken Access Control"}, OWASPCategories("swazz/bfla"))
}

func findCategory(ms []ClassificationMatch, cat string) ClassificationMatch {
	for _, m := range ms {
		if m.Category == cat {
			return m
		}
	}
	return ClassificationMatch{}
}
