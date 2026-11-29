// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package generator

import (
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"swazz-engine/internal/generator/payloads"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/sstistore"
	"swazz-engine/internal/swagger"
)

// Generator produces fuzz payloads based on JSON Schema and a fuzzing profile.
type Generator struct {
	dictionaries map[string][]any
	profile      swagger.FuzzingProfile
	// activeCategories stores set of enabled category IDs for the current profile.
	// If nil, all categories are enabled.
	activeCategories map[string]bool

	// Sequential counters: BOUNDARY
	bStrIdx, bIntIdx, bNumIdx, bDateIdx, bArrIdx, bBoolIdx, bUUIDIdx, bFileIdx int

	// Sequential counters: MALICIOUS
	mStrIdx, mNumIdx, mDateIdx, mBoolIdx, mTypeIdx, mUUIDIdx, mFileIdx, oobIdx int

	// Sequential counter: security header rotation
	mu             sync.Mutex
	mSecHeaderIdxs map[string]int

	// cachedMaliciousStrings avoids allocations under high concurrency
	cachedMaliciousStrings []any
	// hasActiveMaliciousStrings tracks if any malicious string categories are enabled
	hasActiveMaliciousStrings bool
	// preferredUploadCategories prioritizes upload probes matching endpoint expectations.
	preferredUploadCategories []payloads.FileCategory
	// bodyIterations is BodyIterations, computed once by New (bodyIterationsSet).
	bodyIterations    int
	bodyIterationsSet bool

	// The boundary strings this generator's payload size cap can carry (BoundaryStringsFitting).
	boundaryStrings []any

	// oobServerURL is where OOB payloads call back; "" sends none (oobOff).
	oobServerURL string
	oobOff       bool
	// OOBDNSDomain, when set, makes each OOB callback URL's host <token>.<OOBDNSDomain>, so a
	// lookup of it reaches the run's DNS listener (oob.ListenDNS) even if nothing connects.
	OOBDNSDomain string
	Endpoint     string
	RunID        string
	// The run's stores for the OOB tokens and SSTI expressions this generator sends. Nil leaves
	// them unregistered: the payload is still sent, but no callback or evaluation is matched to it.
	OOBStore  *oob.Store
	SSTIStore *sstistore.Store
	settings  swagger.Settings

	// sentOOB holds the OOB tokens registered since the last TakeOOBTokens, under mu.
	sentOOB []string
}

// New creates a new Generator.
func New(dictionaries map[string][]any, profile swagger.FuzzingProfile, settings swagger.Settings) *Generator {
	norm := make(map[string][]any, len(dictionaries))
	for k, v := range dictionaries {
		norm[strings.ToLower(k)] = v
	}

	var active map[string]bool
	if settings.PayloadCategories != nil {
		if ids, ok := settings.PayloadCategories[profile]; ok && len(ids) > 0 {
			active = make(map[string]bool, len(ids))
			for _, id := range ids {
				active[id] = true
			}
		}
	}

	g := &Generator{
		dictionaries:     norm,
		profile:          profile,
		activeCategories: active,
		settings:         settings,
		oobServerURL:     settings.OOBServerURL,
		oobOff:           !OOBEnabled(settings),
		mSecHeaderIdxs:   make(map[string]int),
	}
	if profile == swagger.ProfileBoundary {
		g.boundaryStrings = payloads.BoundaryStringsFitting(settings.PayloadSizeCap())
	}
	g.cachedMaliciousStrings, g.hasActiveMaliciousStrings = g.getActiveMaliciousStrings()
	g.bodyIterations, g.bodyIterationsSet = g.countBodyIterations(), true
	return g
}

// OOBEnabled reports whether a generator for settings sends OOB payloads: only when they have
// somewhere to call back to. Without an OOB server they would point at a host nothing listens on
// (and, as a loopback default once did, at the target's own internal services), and their silence
// would look like a target that is not vulnerable.
func OOBEnabled(settings swagger.Settings) bool {
	return strings.TrimSpace(settings.OOBServerURL) != ""
}

func (g *Generator) isCategoryEnabled(id string) bool {
	if id == payloads.CatOOBInteraction && g.oobOff {
		return false
	}
	if g.activeCategories == nil {
		return true
	}
	return g.activeCategories[id]
}

func seqPick[T any](mu sync.Locker, arr []T, counter *int) T {
	mu.Lock()
	defer mu.Unlock()
	if len(arr) == 0 {
		var zero T
		return zero
	}
	val := arr[*counter%len(arr)]
	*counter++
	return val
}

func maxInt(nums ...int) int {
	m := 0
	for _, n := range nums {
		if n > m {
			m = n
		}
	}
	return m
}

// plannerGenerator is a generator that only counts iterations, as New would set it up.
func plannerGenerator(profile swagger.FuzzingProfile, settings swagger.Settings) *Generator {
	var active map[string]bool
	if ids, ok := settings.PayloadCategories[profile]; ok && len(ids) > 0 {
		active = make(map[string]bool, len(ids))
		for _, id := range ids {
			active[id] = true
		}
	}
	return &Generator{profile: profile, activeCategories: active, settings: settings, oobOff: !OOBEnabled(settings)}
}

// MinSecurityHeaderIterations is the number of security-header iterations a MALICIOUS scan of
// an endpoint needs (Generator.SecurityHeaderIterations), 0 for other profiles. An endpoint with
// no fields needs only these: its body iterations would all send the same empty request.
func MinSecurityHeaderIterations(profile swagger.FuzzingProfile, settings swagger.Settings) int {
	return plannerGenerator(profile, settings).SecurityHeaderIterations()
}

// MinIterationsNeeded returns the minimum iterations required to cover all active payloads in a profile.
func MinIterationsNeeded(profile swagger.FuzzingProfile, settings swagger.Settings) int {
	var active map[string]bool
	if settings.PayloadCategories != nil {
		if ids, ok := settings.PayloadCategories[profile]; ok && len(ids) > 0 {
			active = make(map[string]bool, len(ids))
			for _, id := range ids {
				active[id] = true
			}
		}
	}

	is := func(id string) bool {
		if active == nil {
			return true
		}
		return active[id]
	}

	switch profile {
	case swagger.ProfileBoundary:
		max := 0
		if is(payloads.CatBoundaryStrings) {
			max = len(payloads.BoundaryStringsFitting(settings.PayloadSizeCap()))
		}
		if is(payloads.CatBoundaryIntegers) && len(payloads.BoundaryIntegers) > max {
			max = len(payloads.BoundaryIntegers)
		}
		if is(payloads.CatBoundaryNumbers) && len(payloads.BoundaryNumbers) > max {
			max = len(payloads.BoundaryNumbers)
		}
		if is(payloads.CatBoundaryDates) && len(payloads.BoundaryDates) > max {
			max = len(payloads.BoundaryDates)
		}
		if is(payloads.CatBoundaryBooleans) && len(payloads.BoundaryBooleans) > max {
			max = len(payloads.BoundaryBooleans)
		}
		if is(payloads.CatBoundaryArrays) && len(payloads.BoundaryArraySizes) > max {
			max = len(payloads.BoundaryArraySizes)
		}
		if is(payloads.CatBoundaryUUIDs) && len(payloads.BoundaryUUIDs) > max {
			max = len(payloads.BoundaryUUIDs)
		}
		if is(payloads.CatBoundaryFileUpload) {
			if n := len(payloads.BoundaryFileUploads(1024)); n > max {
				max = n
			}
		}
		return max

	case swagger.ProfileMalicious:
		// Counted as the generator counts its iterations, from the same lists: a planner that
		// counted fewer stopped before the security-header iterations (i >= BodyIterations) and
		// before the string categories it did not count.
		g := plannerGenerator(profile, settings)
		return g.countBodyIterations() + g.SecurityHeaderIterations()
	default:
		return 0
	}
}

// Generate produces a value for a single property.
// Priority: enum → dictionary → format-aware → profile-based.
func (g *Generator) Generate(propertyName string, schema *swagger.SchemaProperty) any {
	if schema == nil {
		return nil
	}

	// 1. Enum — respect explicit values, allow bypass in security profiles
	if len(schema.Enum) > 0 {
		shouldBypass := (g.profile == swagger.ProfileMalicious) && rand.Float64() < 0.3 // #nosec G404 -- non-security randomness for fuzzer
		if !shouldBypass {
			return payloads.Pick(schema.Enum)
		}
	}

	// 2. User dictionary
	normalizedName := strings.ToLower(propertyName)
	if vals, ok := g.dictionaries[normalizedName]; ok && len(vals) > 0 {
		return payloads.Pick(vals)
	}

	// 3. Profile-based generation
	return g.generateByProfile(schema.Type, schema.Format, propertyName, schema.AcceptedMediaTypes)
}

// SetPreferredUploadCategories sets endpoint-level inferred/probed upload categories
// used when a file property does not declare explicit MIME types.
func (g *Generator) SetPreferredUploadCategories(cats []payloads.FileCategory) {
	g.mu.Lock()
	g.preferredUploadCategories = append([]payloads.FileCategory(nil), cats...)
	g.mu.Unlock()
}

// BuildObject recursively builds a full object from JSON Schema.
func (g *Generator) BuildObject(schema *swagger.SchemaProperty) map[string]any {
	return g.buildObjectWithDepth(schema, 0)
}

func (g *Generator) buildObjectWithDepth(schema *swagger.SchemaProperty, depth int) map[string]any {
	if schema == nil || schema.Type != "object" || schema.Properties == nil || depth > 6 {
		return map[string]any{}
	}

	if g.profile == swagger.ProfileRandom && rand.Float64() < 0.1 { // #nosec G404
		return map[string]any{}
	}

	payload := make(map[string]any, len(schema.Properties))

	for key, propSchema := range schema.Properties {
		if propSchema == nil {
			continue
		}
		isRequired := false
		for _, r := range schema.Required {
			if r == key {
				isRequired = true
				break
			}
		}

		// 30% chance to omit optional fields in MALICIOUS profile
		if !isRequired &&
			(g.profile == swagger.ProfileMalicious) &&
			rand.Float64() < 0.3 { // #nosec G404 -- non-security randomness for fuzzer
			continue
		}

		isSoleFileUpload := len(schema.Properties) == 1 && (propSchema.Format == "binary" || propSchema.Format == "byte" || propSchema.Type == "file")
		// 5% chance to omit REQUIRED fields in MALICIOUS profile (except sole file upload fields)
		if isRequired && !isSoleFileUpload && g.profile == swagger.ProfileMalicious && rand.Float64() < 0.05 { // #nosec G404 -- non-security randomness for fuzzer
			continue
		}

		if propSchema.Type == "object" && propSchema.Properties != nil {
			if depth < 6 {
				payload[key] = g.buildObjectWithDepth(propSchema, depth+1)
			} else {
				payload[key] = map[string]any{}
			}
		} else if propSchema.Type == "array" && propSchema.Items != nil {
			count := g.getArraySize(propSchema.Items)
			arr := make([]any, count)
			for i := range arr {
				if propSchema.Items.Type == "object" {
					if depth < 6 {
						arr[i] = g.buildObjectWithDepth(propSchema.Items, depth+1)
					} else {
						arr[i] = map[string]any{}
					}
				} else {
					arr[i] = g.GenerateArrayItem(key, propSchema.Items)
				}
			}
			payload[key] = arr
		} else {
			payload[key] = g.Generate(key, propSchema)
		}
	}

	return payload
}

// GenerateArrayItem produces a value for an array item, with safety caps to prevent OOM when multiplying large boundary strings across array lengths.
func (g *Generator) GenerateArrayItem(propertyName string, schema *swagger.SchemaProperty) any {
	if schema == nil {
		return nil
	}
	if (schema.Type == "string" && strings.ToLower(schema.Format) == "binary") || schema.Type == "file" {
		return g.generateFileUpload(propertyName, true, schema.AcceptedMediaTypes)
	}
	if schema.Type == "string" {
		formatLower := strings.ToLower(schema.Format)
		if formatLower == "date-time" {
			return g.generateDate()
		}
		if formatLower == "uuid" {
			return g.generateUUID()
		}
		return g.generateStringArrayItem(formatLower, propertyName)
	}
	return g.Generate(propertyName, schema)
}

// GenerateSecurityHeaders returns a newly allocated map of header name → fuzz value
// for security-critical HTTP headers not defined in the API spec.
// Only active during MALICIOUS profile. Returns nil for other profiles.
// The returned map is owned by the caller and may be aliased or mutated directly.
func (g *Generator) GenerateSecurityHeaders() map[string]string {
	if g.profile != swagger.ProfileMalicious {
		return nil
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.mSecHeaderIdxs == nil {
		g.mSecHeaderIdxs = make(map[string]int, 16)
	}

	headers := make(map[string]string, 16)
	// Two categories can fuzz one header (X-Forwarded-For: IP spoofing and OOB). The earlier one
	// sends its values first, and the later one takes the header once the earlier has sent them
	// all (SecurityHeaderIterations counts both), so neither overwrites the other's. fresh says
	// whether the header's value in this call is one its category had not sent yet.
	fresh := make(map[string]bool, 16)
	for _, def := range payloads.SecurityHeaderPayloads {
		if !g.isCategoryEnabled(def.Category) {
			continue
		}
		for headerName, values := range def.Headers {
			if len(values) == 0 || fresh[headerName] {
				continue
			}
			key := def.Category + "\x00" + headerName
			idx := g.mSecHeaderIdxs[key]
			val := values[idx%len(values)]

			if strings.Contains(val, oobPlaceholder) {
				val = g.expandOOBLocked(val, "header "+headerName)
			}

			headers[headerName] = val
			fresh[headerName] = idx < len(values)
			g.mSecHeaderIdxs[key] = idx + 1
		}
	}

	if len(headers) == 0 {
		return nil
	}
	return headers
}

// oobPlaceholder is where a payload template takes its OOB callback URL.
const oobPlaceholder = "{{OOB_URL}}"

// expandOOBLocked returns template with its OOB placeholder replaced by a new token's callback
// URL, registering the token for the request it goes in, sent as param. The caller holds g.mu.
func (g *Generator) expandOOBLocked(template, param string) string {
	token := oob.NewToken()
	endpoint := g.Endpoint
	if endpoint == "" {
		endpoint = "Generated by Fuzzer"
	}
	g.registerOOBLocked(token, &oob.OOBContext{
		SessionID: g.RunID,
		Endpoint:  endpoint,
		Param:     param,
		Payload:   template,
		SentAt:    time.Now(),
	})
	return strings.ReplaceAll(template, oobPlaceholder, g.oobURL(token))
}

// registerOOBLocked registers an OOB token in the run's store and records it for TakeOOBTokens.
// The caller holds g.mu.
func (g *Generator) registerOOBLocked(u string, ctx *oob.OOBContext) {
	if g.OOBStore == nil {
		// Nothing could match a callback, or take the request details for it.
		return
	}
	g.OOBStore.RegisterUUID(u, ctx)
	g.sentOOB = append(g.sentOOB, u)
}

// TakeOOBTokens returns the OOB tokens this generator has registered since the last call and
// forgets them. A generator builds one request at a time: taken after a request's values are
// generated, they are the tokens that request carries, so the runner can log the request for each
// one without searching the wire request for them. The tokens of a request built and then
// discarded (a payload over the size cap, a duplicate) are taken with it, so they are not
// attributed to the next request.
func (g *Generator) TakeOOBTokens() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := g.sentOOB
	g.sentOOB = nil
	return out
}

// BodyIterations returns the number of iterations needed for body fuzzing.
func (g *Generator) BodyIterations() int {
	if g.bodyIterationsSet {
		return g.bodyIterations
	}
	return g.countBodyIterations()
}

// countBodyIterations computes BodyIterations; New stores it, since a generator's profile and
// categories do not change after it.
func (g *Generator) countBodyIterations() int {
	if g.profile != swagger.ProfileMalicious {
		return 0
	}
	is := g.isCategoryEnabled
	bodyCount := 0
	for _, c := range []struct {
		category string
		n        int
	}{
		{payloads.CatMaliciousEncoding, len(payloads.MaliciousEncoding)},
		{payloads.CatMaliciousSQLi, len(payloads.MaliciousSQLi)},
		{payloads.CatMaliciousXSS, len(payloads.MaliciousXSS)},
		{payloads.CatMaliciousPathTraversal, len(payloads.MaliciousPathTraversal)},
		{payloads.CatMaliciousCmdi, len(payloads.MaliciousCmdi)},
		{payloads.CatMaliciousSSTI, len(payloads.MaliciousSSTI)},
		{payloads.CatMaliciousXXE, len(payloads.MaliciousXXE)},
		{payloads.CatMaliciousPrototypePollution, len(payloads.MaliciousPrototypePollution)},
		{payloads.CatMaliciousNoSQLi, len(payloads.MaliciousNoSQLi)},
		{payloads.CatMaliciousSSRF, len(payloads.MaliciousSSRF)},
		{payloads.CatMaliciousMassAssignment, len(payloads.MaliciousMassAssignment)},
		{payloads.CatMaliciousGraphQL, len(payloads.MaliciousGraphQL)},
		{payloads.CatOOBInteraction, len(payloads.MaliciousOOB)},
	} {
		if is(c.category) {
			bodyCount += c.n
		}
	}
	if is(payloads.CatMaliciousNumbers) && len(payloads.MaliciousNumbers) > bodyCount {
		bodyCount = len(payloads.MaliciousNumbers)
	}
	if is(payloads.CatMaliciousDates) && len(payloads.MaliciousDates) > bodyCount {
		bodyCount = len(payloads.MaliciousDates)
	}
	if is(payloads.CatMaliciousBooleans) && len(payloads.MaliciousBooleans) > bodyCount {
		bodyCount = len(payloads.MaliciousBooleans)
	}
	if is(payloads.CatMaliciousTypeConfusion) && len(payloads.MaliciousTypeConfusion) > bodyCount {
		bodyCount = len(payloads.MaliciousTypeConfusion)
	}
	if is(payloads.CatMaliciousFileUpload) {
		if n := payloads.MaliciousUploadCount(g.settings.EnableEICARProbe); n > bodyCount {
			bodyCount = n
		}
	}
	return bodyCount
}

// SecurityHeaderIterations returns the number of iterations needed for security header fuzzing.
func (g *Generator) SecurityHeaderIterations() int {
	if g.profile != swagger.ProfileMalicious {
		return 0
	}
	// A header two categories fuzz needs the values of both, one after the other
	// (GenerateSecurityHeaders).
	perHeader := make(map[string]int, 16)
	secHeaderCount := 0
	is := g.isCategoryEnabled
	for _, def := range payloads.SecurityHeaderPayloads {
		if !is(def.Category) {
			continue
		}
		for name, values := range def.Headers {
			perHeader[name] += len(values)
			secHeaderCount = max(secHeaderCount, perHeader[name])
		}
	}
	return secHeaderCount
}
