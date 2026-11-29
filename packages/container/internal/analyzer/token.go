// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package analyzer

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"swazz-engine/internal/redact"
	"swazz-engine/internal/swagger"
)

// WeakTokenRuleID is the rule the weak-token checks report under.
const WeakTokenRuleID = "swazz/weak-token" // #nosec G101 -- a rule identifier, not a credential

// Token strength thresholds. They are deliberately conservative: a report is only worth reading
// when the token is weak by any reasonable reading, so borderline values are let through.
const (
	// minOpaqueTokenBits is the least entropy an opaque session token may be estimated to carry.
	// OWASP's Session Management Cheat Sheet asks for at least 64 bits; the estimate below is an
	// upper bound on the true entropy, so a token under it is weak for certain.
	minOpaqueTokenBits = 64
	// minOpaqueShannonBits is the least Shannon entropy per character an opaque token of
	// minShannonCheckLen or more characters may have. Random strings over a 10+ symbol alphabet
	// sit well above 2.5; repetitive values ("aaaaaaaabbbbbbbb", "0000000000000042") sit below.
	minOpaqueShannonBits = 2.0
	minShannonCheckLen   = 8
	// minOpaqueTokenLen is the shortest value treated as a token at all: shorter values under a
	// session-like name are flags ("1", "yes"), not identifiers.
	minOpaqueTokenLen = 4
	// maxTokenLen bounds the values inspected; nothing legitimate is longer.
	maxTokenLen = 16 << 10
	// minRevealLen is the shortest token whose first and last characters evidence may show: for a
	// shorter (weak) token those characters are a real share of it.
	minRevealLen = 16
)

// TokenSource says where a token was seen, which decides the checks that apply to it.
type TokenSource struct {
	// Location names the place for the evidence, e.g. `response body field "access_token"`.
	Location string
	// Refresh marks a refresh token, which is long-lived by design: the lifetime check skips it.
	Refresh bool
	// Opaque enables the entropy checks for a non-JWT value. Only values the server issued as a
	// session token (a session-like cookie or body field) are held to them: a static API key in
	// the scan configuration is the user's choice, not the API's.
	Opaque bool
	// Configured marks a token written into the scan configuration rather than issued in this
	// scan: it is reported as a note, and worded as the configuration's token, not the API's.
	Configured bool
}

// tokenIssue is one weakness of one token.
type tokenIssue struct {
	kind     string // stable key for de-duplication
	level    string
	message  string
	evidence string
	cwe      string
}

// InspectToken runs the weak-token checks on one token value and returns a finding per weakness.
// The evidence never holds the token itself, only a masked form of it.
func InspectToken(value string, src TokenSource, settings swagger.Settings) []swagger.AnalysisFinding {
	issues := inspectToken(value, src, settings, time.Now())
	if len(issues) == 0 {
		return nil
	}
	out := make([]swagger.AnalysisFinding, 0, len(issues))
	for _, is := range issues {
		out = append(out, is.finding())
	}
	return out
}

func (is tokenIssue) finding() swagger.AnalysisFinding {
	return swagger.AnalysisFinding{
		RuleID:           WeakTokenRuleID,
		Level:            is.level,
		Message:          is.message,
		Evidence:         is.evidence,
		OWASPAPICategory: []string{"API2:2023 Broken Authentication"},
		OWASPCategory:    []string{"A07:2025 Authentication Failures"},
		CWEIDs:           []string{is.cwe},
	}
}

func inspectToken(value string, src TokenSource, settings swagger.Settings, now time.Time) []tokenIssue {
	value = normalizeTokenValue(value)
	if value == "" || len(value) > maxTokenLen {
		return nil
	}
	if header, claims, ok := parseJWT(value); ok {
		return inspectJWT(value, header, claims, src, settings, now)
	}
	if src.Opaque {
		if is, ok := inspectOpaque(value, src); ok {
			return []tokenIssue{is}
		}
	}
	return nil
}

// looksLikeJWT is the cheap test for parseJWT: three non-empty base64url segments, the first two
// starting with "eyJ" (a base64url JSON object).
func looksLikeJWT(s string) bool {
	if len(s) < 20 || len(s) > maxTokenLen || !strings.HasPrefix(s, "eyJ") {
		return false
	}
	first := strings.IndexByte(s, '.')
	if first < 0 || !strings.HasPrefix(s[first+1:], "eyJ") {
		return false
	}
	rest := s[first+1:]
	second := strings.IndexByte(rest, '.')
	if second < 0 || strings.IndexByte(rest[second+1:], '.') >= 0 {
		return false // a JWE has five segments: its payload is encrypted and cannot be read
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '=') {
			return false
		}
	}
	return true
}

// parseJWT decodes the header and claims of a signed JWT (JWS compact form). The signature is
// not checked: only the claims the server put into the token are read.
func parseJWT(s string) (header, claims map[string]any, ok bool) {
	if !looksLikeJWT(s) {
		return nil, nil, false
	}
	parts := strings.Split(s, ".")
	if err := decodeSegment(parts[0], &header); err != nil {
		return nil, nil, false
	}
	if alg, isStr := header["alg"].(string); !isStr || alg == "" {
		return nil, nil, false
	}
	if err := decodeSegment(parts[1], &claims); err != nil || claims == nil {
		return nil, nil, false
	}
	return header, claims, true
}

func decodeSegment(seg string, into *map[string]any) error {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(seg, "="))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// numericClaim returns a NumericDate claim (RFC 7519 §2). A claim of another type does not count:
// verifiers do not honour it either.
func numericClaim(claims map[string]any, name string) (float64, bool) {
	v, ok := claims[name].(float64)
	if !ok || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

// isRefreshJWT reports a refresh token by its claims (typ, token_use, token_type, type) or its
// header typ ("refresh+jwt", the "rt+jwt" some issuers use).
func isRefreshJWT(header, claims map[string]any) bool {
	for _, k := range []string{"typ", "token_use", "token_type", "type"} {
		if v, ok := claims[k].(string); ok && strings.Contains(strings.ToLower(v), "refresh") {
			return true
		}
	}
	if v, ok := header["typ"].(string); ok {
		v = strings.ToLower(v)
		return strings.Contains(v, "refresh") || v == "rt+jwt"
	}
	return false
}

// maxAlgEvidenceLen bounds the alg header copied into evidence: it is the target's text.
const maxAlgEvidenceLen = 32

// evidenceAlg is the JWT alg as evidence shows it: printable ASCII only, at most
// maxAlgEvidenceLen characters, so a crafted header cannot break a report line or bloat it.
func evidenceAlg(alg string) string {
	b := make([]byte, 0, min(len(alg), maxAlgEvidenceLen))
	for i := 0; i < len(alg) && len(b) < maxAlgEvidenceLen; i++ {
		if c := alg[i]; c > ' ' && c < 0x7f && c != '|' && c != '`' {
			b = append(b, c)
		}
	}
	if len(alg) > len(b) {
		return string(b) + "…"
	}
	return string(b)
}

func inspectJWT(token string, header, claims map[string]any, src TokenSource, settings swagger.Settings, now time.Time) []tokenIssue {
	alg, _ := header["alg"].(string)
	exp, hasExp := numericClaim(claims, "exp")
	iat, hasIat := numericClaim(claims, "iat")
	refresh := src.Refresh || isRefreshJWT(header, claims)
	kind := "access token"
	if refresh {
		kind = "refresh token"
	}
	// Who the token is from: one issued in this scan is the API's doing; one in the scan
	// configuration may be old or hand-made, so it is only a note.
	subject, noExpLevel := "The API issued a JWT "+kind, "warning"
	if src.Configured {
		subject, noExpLevel = "A JWT "+kind+" in the scan configuration ("+src.Location+")", "note"
	}

	base := fmt.Sprintf("Location: %s | Token: %s (JWT %s, %d chars) | alg: %s",
		src.Location, maskToken(token), kind, len(token), evidenceAlg(alg))

	if !hasExp {
		iatText := "absent"
		if hasIat {
			iatText = formatNumericDate(iat)
		}
		return []tokenIssue{{
			kind:     "jwt-no-exp",
			level:    noExpLevel,
			message:  subject + " without an exp (expiration) claim: it stays valid until its signing key changes, so a leaked token cannot age out.",
			evidence: base + " | exp: absent | iat: " + iatText,
			cwe:      "CWE-613",
		}}
	}

	limit, lifetimeOn := settings.WeakTokenMaxLifetime()
	if refresh || !lifetimeOn {
		return nil
	}
	// The lifetime is exp - iat. Without iat, exp - now is what is left of it: a lower bound,
	// which is enough to report a lifetime over the limit and never reports one under it.
	var lifetime time.Duration
	measured := "exp - iat"
	switch {
	case hasIat && iat <= exp:
		lifetime = secondsToDuration(exp - iat)
	case !hasIat:
		lifetime = secondsToDuration(exp - float64(now.Unix()))
		measured = "exp - now (iat absent)"
	default:
		return nil // iat after exp: malformed, nothing to measure
	}
	if lifetime <= limit {
		return nil
	}
	ev := fmt.Sprintf("%s | exp: %s | lifetime: %s (%s) | limit: %s (settings.weak_token_max_lifetime_hours)",
		base, formatNumericDate(exp), formatLifetime(lifetime), measured, formatLifetime(limit))
	if hasIat {
		ev += " | iat: " + formatNumericDate(iat)
	}
	return []tokenIssue{{
		kind:     "jwt-long-lifetime",
		level:    "note",
		message:  fmt.Sprintf("%s valid for %s, longer than the %s limit: a leaked token stays usable for that long.", subject, formatLifetime(lifetime), formatLifetime(limit)),
		evidence: ev,
		cwe:      "CWE-613",
	}}
}

// secondsToDuration converts seconds to a Duration, saturating instead of overflowing.
func secondsToDuration(s float64) time.Duration {
	if s <= 0 {
		return 0
	}
	if s >= float64(math.MaxInt64/int64(time.Second)) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(s * float64(time.Second))
}

func formatNumericDate(v float64) string {
	if v < 0 || v > 253402300799 { // past year 9999
		return fmt.Sprintf("%.0f", v)
	}
	return time.Unix(int64(v), 0).UTC().Format(time.RFC3339)
}

func formatLifetime(d time.Duration) string {
	switch {
	case d >= 100*365*24*time.Hour:
		return "over 100 years"
	case d >= 48*time.Hour:
		return fmt.Sprintf("%.1f days", d.Hours()/24)
	case d >= time.Hour:
		return fmt.Sprintf("%.1f hours", d.Hours())
	default:
		return d.Round(time.Second).String()
	}
}

// opaquePlaceholders are values a session-like cookie or field takes that are not a token.
var opaquePlaceholders = map[string]bool{
	"true": true, "false": true, "null": true, "undefined": true, "none": true,
	"deleted": true, "expired": true, "invalid": true, "logout": true, "yes": true, "no": true,
}

// inspectOpaque estimates the entropy of a non-JWT session token from its own characters. One
// sample cannot show predictability across tokens, so only a token that is weak on its face is
// reported: too few possible values for its length and alphabet, or a repetitive value.
func inspectOpaque(token string, src TokenSource) (tokenIssue, bool) {
	if len(token) < minOpaqueTokenLen || opaquePlaceholders[strings.ToLower(token)] {
		return tokenIssue{}, false
	}
	for i := 0; i < len(token); i++ {
		if token[i] <= ' ' || token[i] >= 0x7f {
			return tokenIssue{}, false // not a token: whitespace, control or non-ASCII text
		}
	}
	alphabet := estimateAlphabet(token)
	bits := float64(len(token)) * math.Log2(float64(max(alphabet, 1)))
	shannon := shannonPerChar(token)

	var why string
	switch {
	case bits < minOpaqueTokenBits:
		why = fmt.Sprintf("at most ~%.0f bits of entropy (%d chars over a ~%d-symbol alphabet), below the %d-bit minimum", bits, len(token), alphabet, minOpaqueTokenBits)
	case len(token) >= minShannonCheckLen && shannon < minOpaqueShannonBits:
		why = fmt.Sprintf("a repetitive value: %.2f bits of Shannon entropy per character, below %.1f", shannon, minOpaqueShannonBits)
	default:
		return tokenIssue{}, false
	}
	return tokenIssue{
		kind:     "opaque-low-entropy",
		level:    "warning",
		message:  "The API issued a session token that is guessable: " + why + ".",
		// No character of a guessable token is shown: its length and alphabet are what matter.
		evidence: fmt.Sprintf("Location: %s | Token: **** (opaque, %d chars, ~%d-symbol alphabet) | estimated entropy: ~%.0f bits | Shannon: %.2f bits/char", src.Location, len(token), alphabet, bits, shannon),
		cwe:      "CWE-331",
	}, true
}

// estimateAlphabet guesses the alphabet a token was drawn from by the character classes it uses:
// hex (16) when every letter is a-f, otherwise digits (10) + lower (26) + upper (26) as present,
// plus each distinct symbol. It over-estimates rather than under-estimates.
func estimateAlphabet(s string) int {
	var digits, lower, upper, nonHexLetter bool
	var symbols [256]bool
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits = true
		case c >= 'a' && c <= 'z':
			lower = true
			if c > 'f' {
				nonHexLetter = true
			}
		case c >= 'A' && c <= 'Z':
			upper = true
			if c > 'F' {
				nonHexLetter = true
			}
		default:
			if !symbols[c] {
				symbols[c] = true
				n++
			}
		}
	}
	if (lower || upper) && !nonHexLetter && !(lower && upper) {
		return 16 + n
	}
	if digits {
		n += 10
	}
	if lower {
		n += 26
	}
	if upper {
		n += 26
	}
	return n
}

func shannonPerChar(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// maskToken is the form a JWT takes in evidence: redact.Secret, the masking the runner's logs
// use, for a token long enough that its first and last characters give little away, and fully
// masked otherwise.
func maskToken(token string) string {
	if len(token) < minRevealLen {
		return "****"
	}
	return redact.Secret(token)
}

// RedactionMask is what a weak token is replaced with in a result's body, headers and findings
// (see AnalysisInput.TokenRedactions): a JWT keeps the masked ends evidence shows, so the
// replacement can be matched to its finding; an opaque token keeps only its length.
func RedactionMask(token string) string {
	if looksLikeJWT(token) {
		return "[REDACTED weak JWT " + maskToken(token) + "]"
	}
	return fmt.Sprintf("[REDACTED weak token, %d chars]", len(token))
}
