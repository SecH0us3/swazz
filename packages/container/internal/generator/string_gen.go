// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package generator

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/url"
	"strings"
	"unicode/utf8"

	"swazz-engine/internal/generator/payloads"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/sstistore"
	"swazz-engine/internal/swagger"
)

var maliciousStringCategories = []struct {
	category string
	slice    []any
}{
	{payloads.CatMaliciousEncoding, payloads.MaliciousEncoding},
	{payloads.CatMaliciousSQLi, payloads.MaliciousSQLi},
	{payloads.CatMaliciousXSS, payloads.MaliciousXSS},
	{payloads.CatMaliciousPathTraversal, payloads.MaliciousPathTraversal},
	{payloads.CatOOBInteraction, payloads.MaliciousOOB},
	{payloads.CatMaliciousCmdi, payloads.MaliciousCmdi},
	{payloads.CatMaliciousSSTI, payloads.MaliciousSSTI},
	{payloads.CatMaliciousXXE, payloads.MaliciousXXE},
	{payloads.CatMaliciousPrototypePollution, payloads.MaliciousPrototypePollution},
	{payloads.CatMaliciousNoSQLi, payloads.MaliciousNoSQLi},
	{payloads.CatMaliciousSSRF, payloads.MaliciousSSRF},
	{payloads.CatMaliciousMassAssignment, payloads.MaliciousMassAssignment},
	{payloads.CatMaliciousGraphQL, payloads.MaliciousGraphQL},
}

// cutUTF8 returns s cut to at most n bytes, on a rune boundary so the result stays valid UTF-8: a
// boundary value cut mid-rune would be sent as U+FFFD, not as the value it stands for.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func (g *Generator) generateString(format, propName string) any {
	return g.generateStringInternal(format, propName, false)
}

func (g *Generator) generateStringArrayItem(format, propName string) any {
	return g.generateStringInternal(format, propName, true)
}

func (g *Generator) generateStringInternal(format, propName string, inArray bool) any {
	if g.profile == swagger.ProfileRandom {
		return g.fallbackRandom(propName)
	}

	if format == "uuid" {
		return g.generateUUID()
	}

	switch g.profile {
	case swagger.ProfileBoundary:
		if g.isCategoryEnabled(payloads.CatBoundaryStrings) {
			// Leave room for the JSON around the field, or a string cut to the cap never fits.
			maxAllowed := max(g.settings.PayloadSizeCap()-payloads.MinEnvelopeBytes, 1)
			if inArray {
				maxAllowed = 1024 // 1KB per item in arrays to prevent OOM
			}
			val := seqPick(&g.mu, g.boundaryStrings, &g.bStrIdx)
			switch v := val.(type) {
			case payloads.LongString:
				return v.Build(maxAllowed)
			case string:
				return cutUTF8(v, maxAllowed)
			}
			return val
		}
	case swagger.ProfileMalicious:
		if g.hasActiveMaliciousStrings {
			val := seqPick(&g.mu, g.cachedMaliciousStrings, &g.mStrIdx)
			if strVal, ok := val.(string); ok {
				if strings.Contains(strVal, oobPlaceholder) {
					param := propName
					if param == "" {
						param = "value"
					}
					g.mu.Lock()
					strVal = g.expandOOBLocked(strVal, "field "+param)
					g.mu.Unlock()
				}
				// The expression is registered under the string actually sent, so it is registered
				// only after any semantic wrapping.
				strVal, ssti, isSSTI := g.randomizeSSTI(strVal)
				if g.settings.SemanticMutationEnabled() && format != "" {
					strVal = g.GenerateSemanticValue(format, strVal)
				}
				if isSSTI {
					g.registerSentSSTI(strVal, ssti)
				}
				return strVal
			}
			return val
		}
	}

	res := g.fallbackRandom(propName)
	if strRes, ok := res.(string); ok && g.settings.SemanticMutationEnabled() && format != "" {
		return g.GenerateSemanticValue(format, strRes)
	}
	return res
}

func (g *Generator) getActiveMaliciousStrings() ([]any, bool) {
	var all []any
	hasAny := false
	for _, item := range maliciousStringCategories {
		if g.isCategoryEnabled(item.category) {
			all = append(all, item.slice...)
			hasAny = true
		}
	}
	if len(all) == 0 {
		return []any{payloads.Word()}, false
	}
	return all, hasAny
}

func (g *Generator) generateFileUpload(propName string, inArray bool, acceptedMIME []string) swagger.UploadFile {
	cats := payloads.InferFileCategories(acceptedMIME, propName, g.Endpoint)
	if len(cats) == 0 {
		g.mu.Lock()
		cats = append([]payloads.FileCategory(nil), g.preferredUploadCategories...)
		g.mu.Unlock()
	}

	validCanary := func() swagger.UploadFile {
		if len(cats) > 0 {
			return payloads.ValidCanaryForHints(acceptedMIME, cats)
		}
		return payloads.ValidTextFile()
	}

	switch g.profile {
	case swagger.ProfileMalicious:
		if g.isCategoryEnabled(payloads.CatMaliciousFileUpload) {
			maxAllowed := max(g.settings.PayloadSizeCap()-payloads.MinEnvelopeBytes, 1024)
			if inArray && maxAllowed > 1024 {
				maxAllowed = 1024
			}
			probes := payloads.FilterUploadProbes(
				payloads.PrioritizedMaliciousUploads(cats, maxAllowed),
				g.settings.EnableEICARProbe,
			)
			if g.isCategoryEnabled(payloads.CatOOBInteraction) {
				oobProbe := payloads.OOBSVGFile(oobPlaceholder)
				if len(cats) > 0 && cats[0] == payloads.FileCatImage {
					probes = append([]swagger.UploadFile{oobProbe}, probes...)
				} else {
					probes = append(probes, oobProbe)
				}
			}
			picked := seqPick(&g.mu, probes, &g.mFileIdx)
			if picked.ProbeKind == "svg_oob_probe" {
				param := propName
				if param == "" {
					param = "file"
				}
				g.mu.Lock()
				// The template is the SVG's URL alone, so the expansion is the callback URL.
				oobLink := g.expandOOBLocked(oobPlaceholder, "upload "+param+" (swazz-oob.svg)")
				g.mu.Unlock()
				return payloads.OOBSVGFile(oobLink)
			}
			return picked
		}
	case swagger.ProfileBoundary:
		if g.isCategoryEnabled(payloads.CatBoundaryFileUpload) {
			maxAllowed := max(g.settings.PayloadSizeCap()-payloads.MinEnvelopeBytes, 1024)
			if inArray && maxAllowed > 1024 {
				maxAllowed = 1024 // 1KB per item in arrays to prevent OOM
			}
			return seqPick(&g.mu, payloads.BoundaryFileUploads(maxAllowed), &g.bFileIdx)
		}
	}
	return validCanary()
}

func (g *Generator) generateDate() any {
	switch g.profile {
	case swagger.ProfileBoundary:
		if g.isCategoryEnabled(payloads.CatBoundaryDates) {
			return seqPick(&g.mu, payloads.BoundaryDates, &g.bDateIdx)
		}
	case swagger.ProfileMalicious:
		if g.isCategoryEnabled(payloads.CatMaliciousDates) {
			return seqPick(&g.mu, payloads.MaliciousDates, &g.mDateIdx)
		}
	}
	return payloads.RandomDate().Format("2006-01-02T15:04:05.000Z")
}

func (g *Generator) generateUUID() any {
	switch g.profile {
	case swagger.ProfileMalicious:
		// Use boundary UUIDs occasionally for "malicious" uuid testing
		if rand.Float64() < 0.1 { // #nosec G404 -- non-security randomness for fuzzer
			return seqPick(&g.mu, payloads.BoundaryUUIDs, &g.mUUIDIdx)
		}
	case swagger.ProfileBoundary:
		if g.isCategoryEnabled(payloads.CatBoundaryUUIDs) {
			// Occasionally test boundary UUIDs
			if rand.Float64() < 0.2 { // #nosec G404 -- non-security randomness for fuzzer
				return seqPick(&g.mu, payloads.BoundaryUUIDs, &g.bUUIDIdx)
			}
		}
	}
	return payloads.UUID()
}

func (g *Generator) fallbackRandom(propName string) any {
	if propName != "" {
		lower := strings.ToLower(propName)
		if strings.Contains(lower, "email") {
			return payloads.Email()
		}
		if strings.Contains(lower, "id") || strings.Contains(lower, "uuid") {
			return payloads.UUID()
		}
		if strings.Contains(lower, "slug") || strings.Contains(lower, "name") {
			return payloads.Word()
		}
		if strings.Contains(lower, "num") || strings.Contains(lower, "count") || strings.Contains(lower, "page") {
			return payloads.IntRange(1, 100)
		}
	}
	return payloads.RandomString(payloads.IntRange(3, 10))
}

// OOBBaseURL is the callback base an OOB payload uses for a configured OOB server URL: a missing
// scheme becomes http, and the coordinator's /api/oob route is appended when absent. Compare OOB
// servers through it, as payloads see them.
func OOBBaseURL(server string) string {
	if server == "" {
		return "http://localhost:8080/api/oob"
	}
	if !strings.HasPrefix(server, "http://") && !strings.HasPrefix(server, "https://") {
		server = "http://" + server
	}
	if !strings.Contains(server, "/api/oob") {
		server = strings.TrimRight(server, "/") + "/api/oob"
	}
	return strings.TrimRight(server, "/")
}

func (g *Generator) oobURL(uuidStr string) string {
	baseURL := strings.TrimRight(OOBBaseURL(g.oobServerURL), "/")
	if g.OOBDNSDomain != "" {
		baseURL = withTokenHost(baseURL, uuidStr, g.OOBDNSDomain)
	}
	if g.RunID != "" {
		return fmt.Sprintf("%s/%s/%s", baseURL, g.RunID, uuidStr)
	}
	return fmt.Sprintf("%s/%s", baseURL, uuidStr)
}

// withTokenHost returns baseURL with its host replaced by <token label>.<domain>, keeping its
// scheme, port and path, so the callback is seen on both listeners: the lookup of the host by
// the DNS one, a request that follows by the HTTP one.
func withTokenHost(baseURL, token, domain string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return baseURL
	}
	host := oob.TokenLabel(token) + "." + strings.TrimSuffix(strings.ToLower(domain), ".")
	if port := u.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	}
	u.Host = host
	return u.String()
}

const (
	sstiAddMin    = 1_000_000
	sstiAddMax    = 4_999_999
	sstiMulMin    = 1_001
	sstiMulMax    = 9_999
	sstiConcatMin = 1_000
	sstiConcatMax = 9_999
)

func randDistinctPair(minVal, maxVal int) (int, int) {
	if maxVal <= minVal {
		return minVal, maxVal
	}
	span := maxVal - minVal + 1
	a := minVal + rand.IntN(span) // #nosec G404 -- fuzzer payload generation, crypto/rand not needed
	b := minVal + rand.IntN(span) // #nosec G404 -- fuzzer payload generation, crypto/rand not needed
	for a == b {
		b = minVal + rand.IntN(span) // #nosec G404 -- fuzzer payload generation, crypto/rand not needed
	}
	return a, b
}

// randomizeSSTI replaces a 7*7 or 7+'7' probe in s with a random high-entropy expression and
// returns the new string with the result that expression evaluates to; ok is false when s has no
// probe or the run has no store. The caller registers the string it finally sends.
func (g *Generator) randomizeSSTI(s string) (newS string, ctx sstistore.SSTIContext, ok bool) {
	// Without a run's store nothing could match a random expression; the fixed 7*7 / 7+'7' probe is
	// what the analyzer's static fallback recognises.
	if g.SSTIStore == nil {
		return s, ctx, false
	}
	var probe string
	switch {
	case strings.Contains(s, "7*7"):
		probe = "7*7"
	case strings.Contains(s, "7+'7'"):
		probe = "7+'7'"
	default:
		return s, ctx, false
	}

	switch {
	case probe == "7+'7'":
		a, b := randDistinctPair(sstiConcatMin, sstiConcatMax)
		ctx = sstistore.SSTIContext{RawExpr: fmt.Sprintf("%d+'%d'", a, b), Expected: fmt.Sprintf("%d%d", a, b)}
	case rand.Float64() < 0.5: // #nosec G404 -- fuzzer payload generation, crypto/rand not needed
		a, b := randDistinctPair(sstiMulMin, sstiMulMax)
		ctx = sstistore.SSTIContext{RawExpr: fmt.Sprintf("%d*%d", a, b), Expected: fmt.Sprintf("%d", a*b)}
	default:
		a, b := randDistinctPair(sstiAddMin, sstiAddMax)
		ctx = sstistore.SSTIContext{RawExpr: fmt.Sprintf("%d+%d", a, b), Expected: fmt.Sprintf("%d", a+b)}
	}
	return strings.ReplaceAll(s, probe, ctx.RawExpr), ctx, true
}

// registerSentSSTI records the expression a sent string carries, under that string, which is what
// the SSTI analyzer looks up. It records it only when the expression is in the string verbatim: a
// wrapper that drops it (a phone number keeps only the digits) or URL-encodes it would otherwise
// let any response that happens to contain the expected number read as an evaluated template,
// since the analyzer's reflection check knows only the raw expression. Non-goal: an encoded
// expression the target decodes and evaluates is not detected.
func (g *Generator) registerSentSSTI(sent string, ctx sstistore.SSTIContext) {
	if strings.Contains(sent, ctx.RawExpr) {
		g.SSTIStore.Register(sent, ctx)
	}
}

// GenerateSemanticValue returns a semantic format-wrapped payload for a given vector.
func (g *Generator) GenerateSemanticValue(format string, vector string) string {
	var variants []string
	switch strings.ToLower(format) {
	case "email":
		variants = WrapEmail(vector)
	case "date", "date-time":
		variants = WrapDateTime(vector)
	case "uri", "url":
		variants = WrapURL(vector)
	case "uuid":
		variants = WrapUUID(vector)
	case "phone", "tel":
		variants = WrapPhone(vector)
	default:
		return vector
	}

	if len(variants) == 0 {
		return vector
	}
	return variants[rand.IntN(len(variants))] // #nosec G404 -- fuzzer payload rotation
}
