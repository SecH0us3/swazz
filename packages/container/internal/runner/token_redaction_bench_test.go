// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"encoding/json"
	"fmt"
	"testing"

	"swazz-engine/internal/swagger"
)

// benchResultBody is a ~40 KB JSON response with no weak token in it: the common case, which the
// masking must pass through without allocating per string.
func benchResultBody(b *testing.B) any {
	b.Helper()
	items := make([]map[string]any, 0, 400)
	for i := 0; i < 400; i++ {
		items = append(items, map[string]any{
			"id":    i,
			"name":  fmt.Sprintf("user-%d", i),
			"email": fmt.Sprintf("user%d@example.com", i),
			"role":  "Database Engineer",
			"note":  "lorem ipsum dolor sit amet",
		})
	}
	raw, err := json.Marshal(map[string]any{"items": items})
	if err != nil {
		b.Fatal(err)
	}
	var body any
	if err := json.Unmarshal(raw, &body); err != nil {
		b.Fatal(err)
	}
	return body
}

func BenchmarkRedactionPlanApply(b *testing.B) {
	body := benchResultBody(b)
	for _, n := range []int{1, 2, 16, maxRunWeakTokens} {
		tokens := make([]string, n)
		for i := range tokens {
			tokens[i] = fmt.Sprintf("zq7x%04dk", i)
		}
		plan := newRedactionPlan(tokens)
		b.Run(fmt.Sprintf("tokens=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				res := &swagger.FuzzResult{
					ResponseBody: body, ResolvedPath: "/users/42", RequestURI: "/users/42?page=2",
					RequestHeaders: map[string]string{"User-Agent": "Swazz/1.0", "Accept": "application/json"},
				}
				plan.apply(res)
			}
		})
	}
}
