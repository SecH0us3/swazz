// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package analyzer

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeprecatedAPIAnalyzer(t *testing.T) {
	t.Parallel()
	a := &DeprecatedAPIAnalyzer{seen: &onceSet{}}
	run := func(in AnalysisInput) int { return len(a.Analyze(&in)) }

	// Not deprecated, or not served: nothing.
	assert.Zero(t, run(AnalysisInput{Method: "GET", Endpoint: "/v2/users", StatusCode: 200}))
	for _, status := range []int{0, 199, 301, 400, 401, 404, 410, 500} {
		assert.Zero(t, run(AnalysisInput{Method: "GET", Endpoint: "/v1/users", StatusCode: status, Deprecated: true}), status)
	}

	in := AnalysisInput{Method: "GET", Endpoint: "/v1/users", StatusCode: 204, Deprecated: true}
	fs := a.Analyze(&in)
	require.Len(t, fs, 1)
	f := fs[0]
	assert.Equal(t, DeprecatedAPIRuleID, f.RuleID)
	assert.Equal(t, "note", f.Level)
	assert.Equal(t, []string{"API9:2023 Improper Assets Management"}, f.OWASPAPICategory)
	assert.Contains(t, f.Evidence, "Method: GET")
	assert.Contains(t, f.Evidence, "Path: /v1/users")
	assert.Contains(t, f.Evidence, "Status: 204 No Content")
	assert.Contains(t, f.Evidence, "deprecated: true")

	// Once per operation, whatever the payload or later status.
	assert.Zero(t, run(AnalysisInput{Method: "GET", Endpoint: "/v1/users", StatusCode: 200, Deprecated: true, SentPayload: map[string]any{"q": "' OR 1=1"}}))
	// Another method on the same path is another operation.
	assert.Equal(t, 1, run(AnalysisInput{Method: "DELETE", Endpoint: "/v1/users", StatusCode: 200, Deprecated: true}))
}
