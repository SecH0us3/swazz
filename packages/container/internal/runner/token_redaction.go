// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf16"
	"unicode/utf8"

	"swazz-engine/internal/analyzer"
	"swazz-engine/internal/swagger"
)

// withheldBody replaces a response body that still holds a weak token after masking.
const withheldBody = "[response body withheld by swazz: it carries a weak session token]"

// withheldPayload replaces a request payload that still holds a weak token after masking.
const withheldPayload = "[payload withheld by swazz: it carries a weak session token]"

// maxRedactionDepth bounds the walk of a parsed body or payload; deeper values are withheld.
const maxRedactionDepth = 64

// maxRunWeakTokens bounds the weak token values a run remembers (weakTokenSet). A run reaches it
// only on a target that issues a new weak token on every response; past it, a new token is still
// masked in the result that carried it, just not in later results.
const maxRunWeakTokens = 256

// The masking of weak session tokens in results.
//
// Invariant: no weak token value swazz/weak-token found in a run — in a response or in the
// session the scan holds — appears in any result of that run: not in the result that carried it,
// and not in a later one (a /me echo, a harvested value sent back in a header, URL or payload, a
// finding of another rule quoting it, a BOLA or differential finding naming a harvested id).
// Every result leaves the runner through Broadcast, which masks it with the run's set: the one
// choke point, whatever built the result or added findings to it after sendRequest (which masks
// too, so the replay phases get Unmasked and the fuzz loop's retained results are masked).
//
// A token is searched in every form a result can hold it in: as is, JSON-escaped (with and
// without HTML escaping, with "/" as "\/"), and URL-escaped (query and path). A JSON body is
// masked in its parsed form, where escapes are already undone, and a JSON number is compared as a
// number, so an id past 2^53 that decoding rounded still matches. The check fails closed: a body
// or payload that still holds a token after masking — a string body whose JSON values decode to
// one through an escape not listed above, or whose text spells one once its escapes are undone
// leniently where it is not JSON, a value of a type the walk does not know, a tree deeper
// than maxRedactionDepth — is withheld whole. Masking errs towards over-masking: a short token is
// replaced wherever it occurs, and a number equal to a numeric token's float value is replaced.
//
// Non-goals: tokens judged strong are not masked; the debug log (Settings.Debug) is masked only
// in its response dumps' token headers; and a run that has seen maxRunWeakTokens weak tokens
// masks newer ones only in the result that carried them.

// redactionPlan is a precomputed masking of a set of tokens.
type redactionPlan struct {
	tokens   []string
	replacer *strings.Replacer
	// numbers maps the float64 value of each numeric token to its mask.
	numbers map[float64]string
	// numberText maps a numeric token's text to its mask.
	numberText map[string]string
	// minLen is the shortest needle; heads the hashed first gramLen bytes of every needle (a
	// 64 Ki-bit set): mayHold's pre-filter, so a string that holds no needle is not copied by the
	// replacer, which allocates on every call once it has more than one needle.
	minLen, gramLen int
	heads           *[1 << 10]uint64
}

func newRedactionPlan(tokens []string) *redactionPlan {
	if len(tokens) == 0 {
		return nil
	}
	type needle struct{ text, mask string }
	var needles []needle
	seen := make(map[string]bool)
	p := &redactionPlan{tokens: tokens, numbers: map[float64]string{}, numberText: map[string]string{}}
	for _, t := range tokens {
		if t == "" {
			continue
		}
		mask := analyzer.RedactionMask(t)
		for _, form := range tokenForms(t) {
			if form != "" && !seen[form] {
				seen[form] = true
				needles = append(needles, needle{form, mask})
			}
		}
		if isNumericToken(t) {
			if f, err := strconv.ParseFloat(t, 64); err == nil {
				p.numbers[f] = mask
			}
			p.numberText[t] = mask
		}
	}
	// Longest first: a token that contains another is replaced whole.
	sort.SliceStable(needles, func(i, j int) bool { return len(needles[i].text) > len(needles[j].text) })
	pairs := make([]string, 0, 2*len(needles))
	for _, n := range needles {
		pairs = append(pairs, n.text, n.mask)
	}
	p.replacer = strings.NewReplacer(pairs...)
	if len(needles) > 0 {
		p.minLen = len(needles[len(needles)-1].text)
		p.gramLen = min(p.minLen, maxGramLen)
		p.heads = new([1 << 10]uint64)
		for _, n := range needles {
			h := gramHash(n.text, 0, p.gramLen)
			p.heads[h>>6] |= 1 << (h & 63)
		}
	}
	return p
}

// maxGramLen is the length of the needle prefixes mayHold looks for.
const maxGramLen = 3

// gramHash hashes s[i:i+k] (k <= 4) to a bit of the 64 Ki-bit heads set.
func gramHash(s string, i, k int) uint32 {
	var v uint32
	for j := 0; j < k; j++ {
		v = v<<8 | uint32(s[i+j])
	}
	return (v * 2654435761) >> 16
}

// mayHold reports whether s can hold a needle: false is certain, true sends s to the replacer.
func (p *redactionPlan) mayHold(s string) bool {
	if p.heads == nil || len(s) < p.minLen {
		return false
	}
	for i, last := 0, len(s)-p.minLen; i <= last; i++ {
		h := gramHash(s, i, p.gramLen)
		if p.heads[h>>6]&(1<<(h&63)) != 0 {
			return true
		}
	}
	return false
}

// tokenForms are the spellings of t a result can carry: as is, JSON-escaped, URL-escaped.
func tokenForms(t string) []string {
	forms := []string{t, url.QueryEscape(t), url.PathEscape(t)}
	for _, html := range []bool{false, true} {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(html)
		if enc.Encode(t) == nil {
			quoted := strings.TrimSuffix(buf.String(), "\n")
			inner := quoted[1 : len(quoted)-1]
			forms = append(forms, inner, strings.ReplaceAll(inner, "/", `\/`))
		}
	}
	return forms
}

func isNumericToken(t string) bool {
	if t == "" {
		return false
	}
	for i := 0; i < len(t); i++ {
		if t[i] < '0' || t[i] > '9' {
			return false
		}
	}
	return true
}

// redactWeakTokens masks tokens in res (see the invariant above).
func redactWeakTokens(res *swagger.FuzzResult, tokens []string) {
	newRedactionPlan(tokens).apply(res)
}

// apply masks the plan's tokens in everything res carries into the stream, the run's history
// and the reports. The body tree, payload and header maps are copied where they change, never
// written in place: the executor may still read them.
func (p *redactionPlan) apply(res *swagger.FuzzResult) {
	if p == nil || res == nil {
		return
	}
	orig := swagger.UnmaskedExchange{
		Payload: res.Payload, ResolvedPath: res.ResolvedPath, RequestURI: res.RequestURI,
		RequestHeaders: res.RequestHeaders, ResponseBody: res.ResponseBody,
	}
	defer func() {
		// Keep what was sent and received for the replay phases (asSent), once: a second
		// masking must not record the first one's output as the original.
		if res.Unmasked == nil && exchangeChanged(&orig, res) {
			res.Unmasked = &orig
		}
	}()
	// Each field is written only when masking changed it: a result masked again (sendRequest,
	// then Broadcast) is not written to at all.
	if res.ResponseBody != nil {
		if v := p.maskWhole(res.ResponseBody, withheldBody); !sameRef(v, res.ResponseBody) {
			res.ResponseBody = v
		}
	}
	if res.Payload != nil {
		if v := p.maskWhole(res.Payload, withheldPayload); !sameRef(v, res.Payload) {
			res.Payload = v
		}
	}
	setIfChanged(&res.ResolvedPath, p.str(res.ResolvedPath))
	setIfChanged(&res.RequestURI, p.str(res.RequestURI))
	setIfChanged(&res.Error, p.str(res.Error))
	if h := p.header(res.ResponseHeaders); !sameHeaderRef(h, res.ResponseHeaders) {
		res.ResponseHeaders = h
	}
	if m := p.stringMap(res.RequestHeaders); !sameMapRef(m, res.RequestHeaders) {
		res.RequestHeaders = m
	}
	if len(res.AnalyzerFindings) > 0 {
		var findings []swagger.AnalysisFinding
		for i, f := range res.AnalyzerFindings {
			m, e, u := p.str(f.Message), p.str(f.Evidence), p.str(f.FollowUpURL)
			if m == f.Message && e == f.Evidence && u == f.FollowUpURL {
				continue
			}
			if findings == nil {
				findings = append([]swagger.AnalysisFinding(nil), res.AnalyzerFindings...)
			}
			findings[i].Message, findings[i].Evidence, findings[i].FollowUpURL = m, e, u
		}
		if findings != nil {
			res.AnalyzerFindings = findings
		}
	}
}

func setIfChanged(dst *string, v string) {
	if *dst != v {
		*dst = v
	}
}

// sameHeaderRef and sameMapRef report whether header/stringMap returned the map they were given.
func sameHeaderRef(a, b http.Header) bool {
	return len(a) == len(b) && (a == nil || reflect.ValueOf(a).UnsafePointer() == reflect.ValueOf(b).UnsafePointer())
}

func sameMapRef(a, b map[string]string) bool {
	return len(a) == len(b) && (a == nil || reflect.ValueOf(a).UnsafePointer() == reflect.ValueOf(b).UnsafePointer())
}

// exchangeChanged reports whether masking replaced any field orig holds.
func exchangeChanged(orig *swagger.UnmaskedExchange, res *swagger.FuzzResult) bool {
	return orig.ResolvedPath != res.ResolvedPath || orig.RequestURI != res.RequestURI ||
		!sameRef(orig.Payload, res.Payload) || !sameRef(orig.ResponseBody, res.ResponseBody) ||
		!sameMap(orig.RequestHeaders, res.RequestHeaders)
}

// sameRef reports whether masking left v untouched. The walk returns the very map or slice it
// was given when nothing changed, which reflect.DeepEqual recognises by pointer without a walk.
func sameRef(a, b any) bool { return reflect.DeepEqual(a, b) }

func sameMap(a, b map[string]string) bool { return maps.Equal(a, b) }

// maskWhole masks a body or payload, or returns withheld when a token survives the masking.
func (p *redactionPlan) maskWhole(v any, withheld string) any {
	w := redactionWalk{plan: p}
	out, _ := w.value(v, 0)
	if w.withhold {
		return withheld
	}
	if s, ok := out.(string); ok {
		if p.stringHoldsToken(s) {
			return withheld
		}
		return s
	}
	if w.unknown && p.serializedHoldsToken(out) {
		return withheld
	}
	return out
}

func (p *redactionPlan) str(s string) string {
	if !p.mayHold(s) {
		return s
	}
	return p.replacer.Replace(s)
}

// stringHoldsToken is the fail-closed check of a masked string body: a token still in its text,
// or in a JSON value it holds (one value, or a stream such as NDJSON) once escapes are decoded.
func (p *redactionPlan) stringHoldsToken(s string) bool {
	return p.containsToken(s) || p.escapedHoldsToken(s)
}

// escapedHoldsToken decodes the JSON values s holds and reports whether one spells a token.
// Without a backslash the decoded strings are substrings of s, so s is decoded only with one.
func (p *redactionPlan) escapedHoldsToken(s string) bool {
	if strings.IndexByte(s, '\\') < 0 {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	for {
		var v any
		if err := dec.Decode(&v); err != nil {
			if err == io.EOF {
				return false
			}
			// Not JSON (any more): a prefix such as )]}' or "data: ", or text between values.
			// Undo JSON escapes in the whole text, leniently, and look again.
			return p.containsToken(lenientUnescape(s))
		}
		if p.decodedHoldsToken(v, 0) {
			return true
		}
	}
}

// lenientUnescape undoes the JSON string escapes in s wherever they occur (\uXXXX, surrogate
// pairs included, and \/ \" \\ \b \f \n \r \t), outside any JSON structure. An escape it
// cannot read is kept as it is.
func lenientUnescape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		switch e := s[i+1]; e {
		case '/', '"', '\\':
			b.WriteByte(e)
			i++
		case 'b':
			b.WriteByte('\b')
			i++
		case 'f':
			b.WriteByte('\f')
			i++
		case 'n':
			b.WriteByte('\n')
			i++
		case 'r':
			b.WriteByte('\r')
			i++
		case 't':
			b.WriteByte('\t')
			i++
		case 'u':
			r, ok := hex4(s, i+2)
			if !ok {
				b.WriteByte(c)
				continue
			}
			i += 5
			if utf16.IsSurrogate(r) && i+6 < len(s) && s[i+1] == '\\' && s[i+2] == 'u' {
				if r2, ok := hex4(s, i+3); ok {
					if dr := utf16.DecodeRune(r, r2); dr != utf8.RuneError {
						r = dr
						i += 6
					}
				}
			}
			b.WriteRune(r)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// hex4 reads the four hex digits at s[i:i+4] as a rune.
func hex4(s string, i int) (rune, bool) {
	if i+4 > len(s) {
		return 0, false
	}
	var r rune
	for _, c := range []byte(s[i : i+4]) {
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(d)
	}
	return r, true
}

func (p *redactionPlan) containsToken(s string) bool {
	for _, t := range p.tokens {
		if t != "" && strings.Contains(s, t) {
			return true
		}
	}
	return false
}

func (p *redactionPlan) decodedHoldsToken(v any, depth int) bool {
	if depth > maxRedactionDepth {
		return true
	}
	switch t := v.(type) {
	case string:
		return p.containsToken(t)
	case json.Number:
		_, ok := p.number(t)
		return ok
	case map[string]any:
		for k, item := range t {
			if p.containsToken(k) || p.decodedHoldsToken(item, depth+1) {
				return true
			}
		}
	case []any:
		for _, item := range t {
			if p.decodedHoldsToken(item, depth+1) {
				return true
			}
		}
	}
	return false
}

// serializedHoldsToken checks a value the walk could not see into, as a report serializes it.
func (p *redactionPlan) serializedHoldsToken(v any) bool {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return true // cannot check it: withhold it
	}
	return p.stringHoldsToken(buf.String())
}

// number returns the mask of the numeric token a JSON number equals, by text or by value.
func (p *redactionPlan) number(n json.Number) (string, bool) {
	if m, ok := p.numberText[n.String()]; ok {
		return m, true
	}
	if len(p.numbers) == 0 {
		return "", false
	}
	if f, err := n.Float64(); err == nil {
		m, ok := p.numbers[f]
		return m, ok
	}
	return "", false
}

type redactionWalk struct {
	plan *redactionPlan
	// withhold is set when the tree is too deep to walk to the end; unknown when it holds a
	// value of a type the walk does not look into.
	withhold, unknown bool
}

// value masks the tokens in a decoded JSON value, a payload or a plain string. It returns v
// itself when nothing changed, and a copy of each changed map or slice otherwise.
func (w *redactionWalk) value(v any, depth int) (any, bool) {
	if depth > maxRedactionDepth {
		w.withhold = true
		return v, false
	}
	p := w.plan
	switch t := v.(type) {
	case nil, bool:
	case string:
		s := p.str(t)
		if depth > 0 && p.escapedHoldsToken(s) {
			w.withhold = true // a JSON document inside a field, escaping a token another way
		}
		if s == t {
			return v, false // v itself: re-boxing s would allocate for every string of the tree
		}
		return s, true
	case []byte:
		if s := p.str(string(t)); s != string(t) {
			return s, true
		}
	case float64:
		// json.Unmarshal decodes every number to float64: a 19-digit id is rounded, so it is
		// matched by value.
		if m, ok := p.numbers[t]; ok {
			return m, true
		}
	case json.Number:
		if m, ok := p.number(t); ok {
			return m, true
		}
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32:
		if m, ok := p.numberText[formatInt(t)]; ok {
			return m, true
		}
		if m, ok := p.numbers[toFloat(t)]; ok {
			return m, true
		}
	case map[string]any:
		var out map[string]any
		for k, item := range t {
			nv, changed := w.value(item, depth+1)
			nk := p.str(k)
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
			nv, changed := w.value(item, depth+1)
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
	case map[string]string:
		var out map[string]string
		for k, s := range t {
			ns, nk := p.str(s), p.str(k)
			if ns == s && nk == k {
				continue
			}
			if out == nil {
				out = maps.Clone(t)
			}
			if nk != k {
				delete(out, k)
			}
			out[nk] = ns
		}
		if out != nil {
			return out, true
		}
	default:
		w.unknown = true
	}
	return v, false
}

func toFloat(v any) float64 {
	switch n := v.(type) {
	case int:
		return float64(n)
	case int8:
		return float64(n)
	case int16:
		return float64(n)
	case int32:
		return float64(n)
	case int64:
		return float64(n)
	case uint:
		return float64(n)
	case uint8:
		return float64(n)
	case uint16:
		return float64(n)
	case uint32:
		return float64(n)
	case uint64:
		return float64(n)
	case float32:
		return float64(n)
	}
	return 0
}

func formatInt(v any) string {
	switch n := v.(type) {
	case int:
		return strconv.Itoa(n)
	case int64:
		return strconv.FormatInt(n, 10)
	case uint64:
		return strconv.FormatUint(n, 10)
	}
	return ""
}

func (p *redactionPlan) header(h http.Header) http.Header {
	var out http.Header
	for k, vs := range h {
		for i, v := range vs {
			nv := p.str(v)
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

func (p *redactionPlan) stringMap(m map[string]string) map[string]string {
	var out map[string]string
	for k, v := range m {
		nv := p.str(v)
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

// weakTokenSet is the run's weak token values, for masking every later result. It is safe for
// concurrent use; reads take no lock.
type weakTokenSet struct {
	mu   sync.Mutex
	vals []string
	have map[string]bool
	plan atomic.Pointer[redactionPlan]
}

// add records tokens; it rebuilds the plan only when one is new.
func (s *weakTokenSet) add(tokens []string) {
	if len(tokens) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, t := range tokens {
		if t == "" || s.have[t] || len(s.vals) >= maxRunWeakTokens {
			continue
		}
		if s.have == nil {
			s.have = make(map[string]bool)
		}
		s.have[t] = true
		s.vals = append(s.vals, t)
		changed = true
	}
	if changed {
		s.plan.Store(newRedactionPlan(append([]string(nil), s.vals...)))
	}
}

// current is the plan for the tokens seen so far, nil before the first.
func (s *weakTokenSet) current() *redactionPlan { return s.plan.Load() }

func (s *weakTokenSet) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vals, s.have = nil, nil
	s.plan.Store(nil)
}

// recordWeakTokens adds the weak tokens one result's analysis found to the run's set and masks
// them in that result (which also covers a token the full set could no longer take).
func (r *Runner) recordWeakTokens(res *swagger.FuzzResult, tokens []string) {
	if len(tokens) == 0 {
		return
	}
	r.weakTokens.add(tokens)
	redactWeakTokens(res, tokens)
}

// maskRunTokens masks every weak token the run has seen so far in res.
func (r *Runner) maskRunTokens(res *swagger.FuzzResult) {
	r.weakTokens.current().apply(res)
}
