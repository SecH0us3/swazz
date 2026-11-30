// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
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

	// A body type the walk does not look into is checked as serialized, and withheld if it
	// holds a token.
	type opaque struct{ T string }
	res = &swagger.FuzzResult{ResponseBody: opaque{"x a1b2c3"}}
	redactWeakTokens(res, []string{"a1b2c3"})
	assert.Equal(t, withheldBody, res.ResponseBody)
	res = &swagger.FuzzResult{ResponseBody: opaque{"nothing"}}
	redactWeakTokens(res, []string{"a1b2c3"})
	assert.Equal(t, opaque{"nothing"}, res.ResponseBody)

	// A JSON document inside a field that escapes the token another way withholds the body.
	res = &swagger.FuzzResult{ResponseBody: map[string]any{"inner": `{"t":"a\u0031b2c3"}`}}
	redactWeakTokens(res, []string{"a1b2c3"})
	assert.Equal(t, withheldBody, res.ResponseBody)
}

// Numeric session ids past 2^53: the analyzer reads the exact digits (UseNumber), the executor's
// json.Unmarshal rounds them to float64. They are matched by value.
func TestRedactWeakTokens_LargeNumericIDs(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"12345678901234567", "123456789012345678", "1234567890123456789", "9007199254740993"} {
		raw := `{"sessionId":` + id + `,"other":` + id + `}`
		var body any
		require.NoError(t, json.Unmarshal([]byte(raw), &body))
		res := &swagger.FuzzResult{
			ResponseBody: body,
			Payload:      map[string]any{"echo": json.Number(id), "n": mustInt64(t, id)},
		}
		redactWeakTokens(res, []string{id})
		out, err := json.Marshal(res)
		require.NoError(t, err)
		assert.NotContains(t, string(out), id[:15], "no digits of %s survive", id)
		assert.Equal(t, "[REDACTED weak token, "+strconv.Itoa(len(id))+" chars]", res.ResponseBody.(map[string]any)["sessionId"], id)

		// The same id in a string body (NDJSON, trailing data) is replaced as text.
		res = &swagger.FuzzResult{ResponseBody: raw + "\n" + raw}
		redactWeakTokens(res, []string{id})
		assert.NotContains(t, res.ResponseBody, id)
	}
}

func mustInt64(t *testing.T, s string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(s, 10, 64)
	require.NoError(t, err)
	return n
}

// A string body (NDJSON or JSON with trailing data, which json.Unmarshal rejects; every MCP
// body) keeps the JSON-escaped text: the token is masked in its escaped forms, and the body is
// withheld when a value still decodes to it.
func TestRedactWeakTokens_StringBodyEscapes(t *testing.T) {
	t.Parallel()
	tok := "ab/cd1234"
	cases := map[string]struct {
		body     string
		withheld bool
	}{
		"slash escaped":         {`{"token":"ab\/cd1234"}` + "\n" + `{"x":1}`, false},
		"plain":                 {`{"token":"ab/cd1234"}` + "\n" + `{"x":1}`, false},
		"unicode escaped":       {`{"token":"a\u0062\/cd1234"}` + "\n" + `{"x":1}`, true},
		"html escaped":          {`{"token":"ab\u002fcd1234"}`, true},
		"mcp jsonrpc result":    {`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"session ab\/cd1234"}]}}`, false},
		"mcp text with escapes": {`{"jsonrpc":"2.0","result":{"text":"\u0061b\/cd1234"}}`, true},
	}
	for name, c := range cases {
		res := &swagger.FuzzResult{ResponseBody: c.body}
		redactWeakTokens(res, []string{tok})
		got := res.ResponseBody.(string)
		if c.withheld {
			assert.Equal(t, withheldBody, got, name)
			continue
		}
		assert.NotContains(t, got, "cd1234", name)
		assert.Contains(t, got, "[REDACTED weak token, 9 chars]", name)
	}

	// JSON-escaped forms of a token with HTML characters.
	html := "a<b>&c123"
	res := &swagger.FuzzResult{ResponseBody: `{"t":"a\u003cb\u003e\u0026c123"}` + "\n"}
	redactWeakTokens(res, []string{html})
	assert.NotContains(t, res.ResponseBody, `c123`)
}

// A string body that is not JSON, or stops being JSON (an XSSI prefix, an SSE stream, text
// between values), is unescaped leniently: a token escaped in it another way still withholds it.
func TestRedactWeakTokens_EscapedTokenAfterNonJSON(t *testing.T) {
	t.Parallel()
	tok := "ab+cd1234" // json.Marshal keeps "+": its \u002b form is not among the replaced forms
	for name, body := range map[string]string{
		"xssi prefix":           ")]}'\n{\"t\":\"ab\\u002bcd1234\"}",
		"server-sent events":    "data: {\"t\":\"ab\\u002bcd1234\"}\n\n",
		"text between values":   "{\"a\":1}\nnot json\n{\"t\":\"ab\\u002bcd1234\"}",
		"surrogates and escape": "x {\"t\":\"\\u0061b\\u002bcd1234 \\ud83d\\ude00\"",
	} {
		res := &swagger.FuzzResult{ResponseBody: body}
		redactWeakTokens(res, []string{tok})
		assert.Equal(t, withheldBody, res.ResponseBody, name)
	}

	// Escapes alone do not withhold a body that holds no token.
	clean := ")]}'\n{\"t\":\"caf\\u00e9 \\/ \\\"q\\\" \\x\"}"
	res := &swagger.FuzzResult{ResponseBody: clean}
	redactWeakTokens(res, []string{tok})
	assert.Equal(t, clean, res.ResponseBody)
}

func TestLenientUnescape(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		`a\u002bb`:              "a+b",
		`\/\"\\\n\t`:            "/\"\\\n\t",
		`\ud83d\ude00!`:         "\U0001F600!",
		`\u12`:                  `\u12`,
		`\uZZZZ`:                `\uZZZZ`,
		`\x`:                    `\x`,
		`trailing \`:            `trailing \`,
		`lone \ud83d surrogate`: "lone \uFFFD surrogate",
	} {
		assert.Equal(t, want, lenientUnescape(in), in)
	}
}

// Headers and URLs carry a token URL-escaped: a redirect's query or fragment.
func TestRedactWeakTokens_URLForms(t *testing.T) {
	t.Parallel()
	tok := "ab/cd+12 3"
	res := &swagger.FuzzResult{
		ResolvedPath: "/cb/" + url.PathEscape(tok),
		RequestURI:   "/cb?token=" + url.QueryEscape(tok),
		ResponseHeaders: http.Header{
			"Location": {"/done?token=" + url.QueryEscape(tok) + "#access_token=" + url.PathEscape(tok)},
		},
	}
	redactWeakTokens(res, []string{tok})
	out, err := json.Marshal(res)
	require.NoError(t, err)
	for _, form := range []string{tok, url.QueryEscape(tok), url.PathEscape(tok)} {
		assert.NotContains(t, string(out), form)
	}
	assert.Contains(t, res.ResponseHeaders.Get("Location"), "?token=[REDACTED weak token, 10 chars]#access_token=[REDACTED")
}

func TestWeakTokenSet_BoundedResetConcurrent(t *testing.T) {
	t.Parallel()
	var s weakTokenSet
	assert.Nil(t, s.current())
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < maxRunWeakTokens; i++ {
				s.add([]string{fmt.Sprintf("tok%04d", i)})
				res := &swagger.FuzzResult{ResponseBody: "tok0000"}
				s.current().apply(res)
				assert.NotContains(t, res.ResponseBody, "tok0000")
			}
		}(g)
	}
	wg.Wait()
	s.add([]string{"one-too-many"})
	assert.Len(t, s.current().tokens, maxRunWeakTokens, "the set is bounded")
	res := &swagger.FuzzResult{ResponseBody: "one-too-many"}
	s.current().apply(res)
	assert.Equal(t, "one-too-many", res.ResponseBody)

	s.reset()
	assert.Nil(t, s.current())
	s.current().apply(&swagger.FuzzResult{}) // a nil plan is a no-op
}

func TestDumpResponseMasked(t *testing.T) {
	t.Parallel()
	jwt := testJWT(t, map[string]any{"sub": "u1"})
	resp := &http.Response{
		StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{
			"Set-Cookie":    {"sid=zq7x9k1234; Path=/; HttpOnly"},
			"Authorization": {"Bearer " + jwt},
			"X-Auth-Token":  {"abcdef123456"},
			"Content-Type":  {"application/json"},
		},
		Body: http.NoBody,
	}
	dump := dumpResponseMasked(resp)
	assert.NotContains(t, dump, jwt)
	assert.NotContains(t, dump, "zq7x9k1234")
	assert.NotContains(t, dump, "abcdef123456")
	assert.Contains(t, dump, "Path=/; HttpOnly")
	assert.Contains(t, dump, "application/json")
	assert.Equal(t, "sid=zq7x9k1234; Path=/; HttpOnly", resp.Header.Get("Set-Cookie"), "the response is not changed")
}

// The replay phases get the request as it was sent; everything streamed keeps the masks.
func TestRedactWeakTokens_KeepsUnmaskedForReplay(t *testing.T) {
	t.Parallel()
	payload := map[string]any{"sid": "zq7x9k1"}
	headers := map[string]string{"Cookie": "sid=zq7x9k1"}
	res := &swagger.FuzzResult{
		ResolvedPath: "/s/zq7x9k1", RequestURI: "/s/zq7x9k1?a=1",
		Payload: payload, RequestHeaders: headers, ResponseBody: "ok",
	}
	redactWeakTokens(res, []string{"zq7x9k1"})
	require.NotNil(t, res.Unmasked)
	out, err := json.Marshal(res)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "zq7x9k1", "Unmasked is never serialized")

	sent := asSent([]*swagger.FuzzResult{res})[0]
	assert.Equal(t, "/s/zq7x9k1", sent.ResolvedPath)
	assert.Equal(t, payload, sent.Payload)
	assert.Equal(t, headers, sent.RequestHeaders)
	assert.Nil(t, sent.Unmasked)
	assert.NotContains(t, res.ResolvedPath, "zq7x9k1", "the retained result stays masked")

	// A second masking keeps the first original.
	redactWeakTokens(res, []string{"zq7x9k1", "other12"})
	assert.Equal(t, "/s/zq7x9k1", res.Unmasked.ResolvedPath)

	// Nothing masked: nothing kept.
	clean := &swagger.FuzzResult{ResolvedPath: "/a", Payload: map[string]any{"x": 1.0}}
	redactWeakTokens(clean, []string{"zq7x9k1"})
	assert.Nil(t, clean.Unmasked)
}
