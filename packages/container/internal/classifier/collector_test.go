// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package classifier

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"swazz-engine/internal/swagger"
)

func collectorResults() []*swagger.FuzzResult {
	var rs []*swagger.FuzzResult
	for i := range 12 {
		rs = append(rs, &swagger.FuzzResult{
			ID: fmt.Sprintf("r%d", i), Method: "POST", Endpoint: "/a", Status: 500,
			ResponseBody: "boom",
			AnalyzerFindings: []swagger.AnalysisFinding{
				{RuleID: "swazz/sql-error-leak", Level: "error", Evidence: "syntax error"},
			},
		})
		rs = append(rs, &swagger.FuzzResult{ID: fmt.Sprintf("ok%d", i), Method: "GET", Endpoint: "/b", Status: 200})
	}
	rs = append(rs, &swagger.FuzzResult{ID: "big", Method: "PUT", Endpoint: "/c", Status: 502,
		ResponseBody: strings.Repeat("x", maxFindingBodyBytes+10)})
	return rs
}

// ClassifyAll keeps the same findings as adding the results one by one.
func TestClassifyAll_UsesCollector(t *testing.T) {
	col := New(nil).NewCollector()
	for _, r := range collectorResults() {
		col.Add(r)
	}
	if got, want := len(New(nil).ClassifyAll(collectorResults())), len(col.Findings()); got != want {
		t.Fatalf("ClassifyAll gave %d findings, the collector %d", got, want)
	}
}

// Ignored findings do not use up a defect's slots.
func TestCollector_IgnoredDoNotCount(t *testing.T) {
	cls := New(&RulesConfig{IgnoreRules: []IgnoreRule{{RuleID: "swazz/status-500", Endpoint: "/a", Payload: "skip"}}})
	col := cls.NewCollector()
	for i := range 8 {
		col.Add(&swagger.FuzzResult{ID: fmt.Sprintf("s%d", i), Method: "POST", Endpoint: "/a", Status: 500, Payload: "skip"})
	}
	for i := range 3 {
		col.Add(&swagger.FuzzResult{ID: fmt.Sprintf("k%d", i), Method: "POST", Endpoint: "/a", Status: 500, Payload: "keep"})
	}
	if n := len(col.Findings()); n != 3 {
		t.Fatalf("%d findings, want 3", n)
	}
}

// One rule on one endpoint keeps at most maxFindingsPerDefect findings, the first ones added,
// and a huge body is cut.
func TestCollector_BoundsFindingsPerDefect(t *testing.T) {
	col := New(nil).NewCollector()
	for _, r := range collectorResults() {
		col.Add(r)
	}
	counts := map[string]int{}
	for _, f := range col.Findings() {
		counts[f.RuleID+" "+f.Endpoint]++
		if f.RuleID == "swazz/status-502" {
			body, _ := f.ResponseBody.(string)
			if !strings.HasSuffix(body, "[TRUNCATED BY SWAZZ]") || len(body) > maxFindingBodyBytes+64 {
				t.Errorf("body of %d bytes was not truncated", len(body))
			}
		}
	}
	for _, k := range []string{"swazz/status-500 /a", "swazz/sql-error-leak /a"} {
		if counts[k] != maxFindingsPerDefect {
			t.Errorf("%s: %d findings, want %d", k, counts[k], maxFindingsPerDefect)
		}
	}
	var kept []string
	for _, f := range col.Findings() {
		if f.RuleID == "swazz/status-500" {
			kept = append(kept, f.ID)
		}
	}
	if want := []string{"r0", "r1", "r2", "r3", "r4"}; !reflect.DeepEqual(kept, want) {
		t.Errorf("kept %v, want the first ones %v", kept, want)
	}
}

// A weak token from a response header or Set-Cookie is a response_headers finding; one from the
// body stays response_body.
func TestCollector_WeakTokenSource(t *testing.T) {
	t.Parallel()
	col := New(nil).NewCollector()
	col.Add(&swagger.FuzzResult{ID: "w", Method: "POST", Endpoint: "/login", Status: 200,
		AnalyzerFindings: []swagger.AnalysisFinding{
			{RuleID: "swazz/weak-token", Level: "warning", Evidence: `Location: Set-Cookie "sid" | Token: ****`},
			{RuleID: "swazz/weak-token", Level: "warning", Evidence: `Location: response header "X-Auth-Token" | Token: ****`},
			{RuleID: "swazz/weak-token", Level: "warning", Evidence: `Location: response body field "token" | Token: ****`},
		}})
	var got []string
	for _, f := range col.Findings() {
		if f.RuleID == "swazz/weak-token" {
			got = append(got, f.Source)
		}
	}
	if want := []string{"response_headers", "response_headers", "response_body"}; !reflect.DeepEqual(got, want) {
		t.Errorf("sources = %v, want %v", got, want)
	}
}

// An OOB callback result reaches the reports as its OOB finding, and only that: it has no
// response, so its status 0 is not also a network error. A real network error still is one.
func TestCollector_OOBCallbackResult(t *testing.T) {
	col := New(nil).NewCollector()
	col.Add(&swagger.FuzzResult{ID: "oob-t", Method: "GET", Endpoint: "/blind", Status: 0,
		AnalyzerFindings: []swagger.AnalysisFinding{{RuleID: "swazz/oob-interaction", Level: "error", CWEIDs: []string{"CWE-918"}}}})
	col.Add(&swagger.FuzzResult{ID: "net", Method: "GET", Endpoint: "/down", Status: 0, Error: "dial tcp: connection refused"})
	var rules []string
	for _, f := range col.Findings() {
		rules = append(rules, f.RuleID)
	}
	if !reflect.DeepEqual(rules, []string{"swazz/oob-interaction", "swazz/network-error"}) {
		t.Fatalf("findings %v", rules)
	}
}

// An OOB callback's finding keeps its payload's taxonomy (a command payload is CWE-78, not
// SSRF), its evidence (the parameter among it), and says where it came from.
func TestCollector_OOBCallbackFinding(t *testing.T) {
	col := New(nil).NewCollector()
	col.Add(&swagger.FuzzResult{ID: "oob-t", Method: "POST", Endpoint: "/exec", AnalyzerFindings: []swagger.AnalysisFinding{{
		RuleID: swagger.OOBInteractionRuleID, Level: "error", Evidence: "token=t | protocol=http | param=field host",
		OWASPCategory: []string{"A05:2025 Injection"}, CWEIDs: []string{"CWE-78"},
	}}})
	fs := col.Findings()
	if len(fs) != 1 {
		t.Fatalf("findings %v", fs)
	}
	f := fs[0]
	if f.Source != SourceOOBCallback || !f.IsOOBCallback() {
		t.Errorf("source %q", f.Source)
	}
	if !reflect.DeepEqual(f.CWEIDs, []string{"CWE-78"}) || !reflect.DeepEqual(f.OWASPCategory, []string{"A05:2025 Injection"}) || len(f.OWASPAPICategory) != 0 {
		t.Errorf("taxonomy bled from the rule: %v %v %v", f.CWEIDs, f.OWASPCategory, f.OWASPAPICategory)
	}
	if !strings.Contains(f.Error, "param=field host") {
		t.Errorf("evidence %q", f.Error)
	}
	// A finding of the rule without a CWE of its own still gets the rule's.
	_, _, cwe := ResolveTaxonomy(&swagger.AnalysisFinding{RuleID: swagger.OOBInteractionRuleID}, "GET", "/x")
	if !reflect.DeepEqual(cwe, []string{"CWE-918"}) {
		t.Errorf("rule CWE %v", cwe)
	}
}
