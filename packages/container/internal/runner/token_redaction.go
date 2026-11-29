// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"strconv"
	"strings"

	"swazz-engine/internal/analyzer"
	"swazz-engine/internal/swagger"
)

// withheldBody replaces a response body that still holds a weak token after masking.
const withheldBody = "[response body withheld by swazz: it carries a weak session token]"

// maxRedactionDepth bounds the walk of a parsed response body; deeper values are withheld.
const maxRedactionDepth = 64

// redactWeakTokens masks the weak tokens the analyzers found in res (see
// analyzer.AnalysisInput.TokenRedactions) in everything res carries into the stream, the run's
// history and the reports: its response body, response and request headers, and findings. It
// runs before the result leaves the executor, so no consumer ever sees the raw value.
//
// Invariant: no value in tokens survives in res. Masking is a plain substring replacement over
// decoded values (a JSON body is the parsed tree, so escapes in the raw bytes do not hide a
// token), and a JSON number equal to a token is replaced whole. It over-masks (a short token is
// replaced wherever it occurs) rather than under-masks, and if the body still holds a token
// afterwards it is withheld entirely: it fails closed.
//
// The body tree and header maps are copied where they change, never written in place: the
// executor still reads them (upload verification, auto-chaining) after this.
//
// Non-goals: tokens the analyzer judged strong are not masked, and neither is a weak token in a
// later request's headers or body (the scan sending back the session it was given) or in a later
// response that echoes it: those results carry no weak-token finding.
func redactWeakTokens(res *swagger.FuzzResult, tokens []string) {
	if res == nil || len(tokens) == 0 {
		return
	}
	masks := make([]string, len(tokens))
	for i, t := range tokens {
		masks[i] = analyzer.RedactionMask(t)
	}
	rd := tokenRedactor{tokens: tokens, masks: masks}

	if res.ResponseBody != nil {
		body, _ := rd.value(res.ResponseBody, 0)
		if rd.withhold || rd.bodyHoldsToken(body) {
			body = withheldBody
		}
		res.ResponseBody = body
	}
	res.ResponseHeaders = rd.header(res.ResponseHeaders)
	res.RequestHeaders = rd.stringMap(res.RequestHeaders)
	res.Error = rd.str(res.Error)
	if len(res.AnalyzerFindings) > 0 {
		findings := make([]swagger.AnalysisFinding, len(res.AnalyzerFindings))
		for i, f := range res.AnalyzerFindings {
			f.Message = rd.str(f.Message)
			f.Evidence = rd.str(f.Evidence)
			f.FollowUpURL = rd.str(f.FollowUpURL)
			findings[i] = f
		}
		res.AnalyzerFindings = findings
	}
}

type tokenRedactor struct {
	tokens, masks []string
	// withhold is set when the body tree is too deep to walk to the end.
	withhold bool
}

func (rd *tokenRedactor) str(s string) string {
	for i, t := range rd.tokens {
		if strings.Contains(s, t) {
			s = strings.ReplaceAll(s, t, rd.masks[i])
		}
	}
	return s
}

// number returns the mask of a token a JSON number spells, if one does.
func (rd *tokenRedactor) number(s string) (string, bool) {
	for i, t := range rd.tokens {
		if s == t {
			return rd.masks[i], true
		}
	}
	return "", false
}

// value masks the tokens in a decoded JSON value (or a plain string body). It returns v itself
// when nothing changed, and a copy of each changed map or slice otherwise.
func (rd *tokenRedactor) value(v any, depth int) (any, bool) {
	if depth > maxRedactionDepth {
		rd.withhold = true
		return v, false
	}
	switch t := v.(type) {
	case string:
		s := rd.str(t)
		return s, s != t
	case []byte:
		s := rd.str(string(t))
		return s, s != string(t)
	case float64:
		if m, ok := rd.number(strconv.FormatFloat(t, 'f', -1, 64)); ok {
			return m, true
		}
	case json.Number:
		if m, ok := rd.number(t.String()); ok {
			return m, true
		}
	case map[string]any:
		var out map[string]any
		for k, item := range t {
			nv, changed := rd.value(item, depth+1)
			nk := rd.str(k)
			if !changed && nk == k {
				continue
			}
			if out == nil {
				out = maps.Clone(t)
			}
			if nk != k {
				delete(out, k)
			}
			out[nk] = nv
		}
		if out != nil {
			return out, true
		}
	case []any:
		var out []any
		for i, item := range t {
			nv, changed := rd.value(item, depth+1)
			if !changed {
				continue
			}
			if out == nil {
				out = append([]any(nil), t...)
			}
			out[i] = nv
		}
		if out != nil {
			return out, true
		}
	}
	return v, false
}

// bodyHoldsToken re-checks the masked body as it is serialized into a report.
func (rd *tokenRedactor) bodyHoldsToken(body any) bool {
	var s string
	switch t := body.(type) {
	case string:
		s = t
	default:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if enc.Encode(body) != nil {
			return true // cannot check it: withhold it
		}
		s = buf.String()
	}
	for _, t := range rd.tokens {
		if strings.Contains(s, t) {
			return true
		}
	}
	return false
}

func (rd *tokenRedactor) header(h http.Header) http.Header {
	var out http.Header
	for k, vs := range h {
		for i, v := range vs {
			nv := rd.str(v)
			if nv == v {
				continue
			}
			if out == nil {
				out = h.Clone()
			}
			out[k][i] = nv
		}
	}
	if out == nil {
		return h
	}
	return out
}

func (rd *tokenRedactor) stringMap(m map[string]string) map[string]string {
	var out map[string]string
	for k, v := range m {
		nv := rd.str(v)
		if nv == v {
			continue
		}
		if out == nil {
			out = maps.Clone(m)
		}
		out[k] = nv
	}
	if out == nil {
		return m
	}
	return out
}
