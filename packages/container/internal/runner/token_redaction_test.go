// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/swagger"
)

func TestRedactWeakTokens_MasksEverythingTheResultCarries(t *testing.T) {
	t.Parallel()
	jwt := testJWT(t, map[string]any{"sub": "u1"})
	var body any
	// 1 is "1": the raw bytes do not spell the token, the decoded value does.
	require.NoError(t, json.Unmarshal([]byte(`{"session":{"id":1042,"token":"a1b2c3"},"list":[{"jwt":"`+jwt+`"},"keep"],"note":"sid=1042 set"}`), &body))
	origBody, _ := json.Marshal(body)

	respHeaders := http.Header{
		"Set-Cookie":    {"sid=1042; Path=/", "theme=dark"},
		"Authorization": {"Bearer " + jwt},
	}
	reqHeaders := map[string]string{"X-Echo": jwt, "Accept": "*/*"}
	res := &swagger.FuzzResult{
		ResponseBody:    body,
		ResponseHeaders: respHeaders,
		RequestHeaders:  reqHeaders,
		AnalyzerFindings: []swagger.AnalysisFinding{
			{RuleID: "swazz/sensitive-data-leak", Evidence: "token=a1b2c3", Message: "leak " + jwt},
		},
	}
	redactWeakTokens(res, []string{"1042", "a1b2c3", jwt})

	out, err := json.Marshal(res)
	require.NoError(t, err)
	for _, tok := range []string{"1042", "a1b2c3", jwt} {
		assert.NotContains(t, string(out), tok)
	}
	assert.Contains(t, string(out), "keep")
	assert.Contains(t, string(out), "theme=dark")
	m := res.ResponseBody.(map[string]any)
	assert.Equal(t, "[REDACTED weak token, 4 chars]", m["session"].(map[string]any)["id"], "a numeric token is replaced whole")
	assert.Equal(t, "sid=[REDACTED weak token, 4 chars] set", m["note"])

	// Nothing the executor still holds was written to.
	after, _ := json.Marshal(body)
	assert.Equal(t, string(origBody), string(after), "the parsed body is copied, not changed")
	assert.Equal(t, "sid=1042; Path=/", respHeaders["Set-Cookie"][0])
	assert.Equal(t, jwt, reqHeaders["X-Echo"])
}

func TestRedactWeakTokens_StringBodyAndNoTokens(t *testing.T) {
	t.Parallel()
	jwt := testJWT(t, map[string]any{"sub": "u1"})
	res := &swagger.FuzzResult{ResponseBody: jwt + "\n"}
	redactWeakTokens(res, []string{jwt})
	assert.NotContains(t, res.ResponseBody, jwt)
	assert.True(t, strings.HasPrefix(res.ResponseBody.(string), "[REDACTED weak JWT ey..."))

	// No tokens: the result is left exactly as it was.
	h := http.Header{"A": {"b"}}
	body := map[string]any{"x": "y"}
	res = &swagger.FuzzResult{ResponseBody: body, ResponseHeaders: h}
	redactWeakTokens(res, nil)
	assert.Equal(t, body, res.ResponseBody)
	redactWeakTokens(nil, []string{"x"})
}

func TestRedactWeakTokens_FailsClosed(t *testing.T) {
	t.Parallel()
	// A body nested past the walk's bound is withheld rather than shown half-masked.
	var deep any = "a1b2c3"
	for i := 0; i < maxRedactionDepth+5; i++ {
		deep = []any{deep}
	}
	res := &swagger.FuzzResult{ResponseBody: deep}
	redactWeakTokens(res, []string{"a1b2c3"})
	assert.Equal(t, withheldBody, res.ResponseBody)

	// A body type the walk does not know is checked as serialized, and withheld if it holds one.
	res = &swagger.FuzzResult{ResponseBody: map[string]string{"t": "a1b2c3"}}
	redactWeakTokens(res, []string{"a1b2c3"})
	assert.Equal(t, withheldBody, res.ResponseBody)

	// A body with HTML-special characters around the token is still found (no HTML escaping).
	res = &swagger.FuzzResult{ResponseBody: map[string]string{"t": "<a1&b2>"}}
	redactWeakTokens(res, []string{"<a1&b2>"})
	assert.Equal(t, withheldBody, res.ResponseBody)
}
