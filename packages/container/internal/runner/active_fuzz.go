// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"swazz-engine/internal/autochain"
	"swazz-engine/internal/generator"
	"swazz-engine/internal/swagger"
)

type targetField struct {
	Location string   // "body", "query", "header", "path"
	Path     []string // e.g. ["user", "name"]
	Schema   *swagger.SchemaProperty
}

// collectTargetFields lists all scalar and array properties that are fuzzable.
func collectTargetFields(ep *swagger.EndpointConfig) []targetField {
	var fields []targetField

	// Body properties
	if !isNoBodyMethod(ep.Method) {
		var collectBody func(path []string, schema *swagger.SchemaProperty)
		collectBody = func(path []string, schema *swagger.SchemaProperty) {
			if schema == nil {
				return
			}
			if schema.Type == "object" && len(schema.Properties) > 0 {
				for k, prop := range schema.Properties {
					collectBody(append(path, k), prop)
				}
			} else {
				fields = append(fields, targetField{
					Location: "body",
					Path:     path,
					Schema:   schema,
				})
			}
		}
		if ep.Schema.Type == "object" && len(ep.Schema.Properties) > 0 {
			for k, prop := range ep.Schema.Properties {
				collectBody([]string{k}, prop)
			}
		} else if ep.Schema.Type != "" {
			fields = append(fields, targetField{
				Location: "body",
				Path:     []string{},
				Schema:   &ep.Schema,
			})
		}
	}

	// Query params
	for k, prop := range ep.QueryParams {
		fields = append(fields, targetField{
			Location: "query",
			Path:     []string{k},
			Schema:   prop,
		})
	}

	// Header params
	for k, prop := range ep.HeaderParams {
		fields = append(fields, targetField{
			Location: "header",
			Path:     []string{k},
			Schema:   prop,
		})
	}

	// Path params
	for k, prop := range ep.PathParams {
		fields = append(fields, targetField{
			Location: "path",
			Path:     []string{k},
			Schema:   prop,
		})
	}

	return fields
}

// clonePayload deep-clones generatedPayload.
func clonePayload(p generatedPayload) generatedPayload {
	out := generatedPayload{}
	if p.body != nil {
		out.body = cloneMap(p.body)
	}
	if p.queryParams != nil {
		out.queryParams = cloneMap(p.queryParams)
	}
	if p.headers != nil {
		out.headers = make(map[string]string, len(p.headers))
		for k, v := range p.headers {
			out.headers[k] = v
		}
	}
	if p.pathParams != nil {
		out.pathParams = make(map[string]string, len(p.pathParams))
		for k, v := range p.pathParams {
			out.pathParams[k] = v
		}
	}
	out.pinned = slices.Clone(p.pinned)
	return out
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if subMap, ok := v.(map[string]any); ok {
			out[k] = cloneMap(subMap)
		} else if subSlice, ok := v.([]any); ok {
			out[k] = cloneSlice(subSlice)
		} else {
			out[k] = v
		}
	}
	return out
}

func cloneSlice(s []any) []any {
	out := make([]any, len(s))
	for i, v := range s {
		if subMap, ok := v.(map[string]any); ok {
			out[i] = cloneMap(subMap)
		} else if subSlice, ok := v.([]any); ok {
			out[i] = cloneSlice(subSlice)
		} else {
			out[i] = v
		}
	}
	return out
}

// setNestedValue places value at path inside map m.
func setNestedValue(m map[string]any, path []string, value any) {
	if len(path) == 0 {
		return
	}
	curr := m
	for i := 0; i < len(path)-1; i++ {
		k := path[i]
		next, exists := curr[k]
		if !exists {
			nextMap := make(map[string]any)
			curr[k] = nextMap
			curr = nextMap
		} else if nextMap, ok := next.(map[string]any); ok {
			curr = nextMap
		} else {
			nextMap := make(map[string]any)
			curr[k] = nextMap
			curr = nextMap
		}
	}
	curr[path[len(path)-1]] = value
}

// buildMutatedPayload clones baseline payload and mutates the specified targetField.
func buildMutatedPayload(
	baseline generatedPayload,
	field targetField,
	gen *generator.Generator,
) generatedPayload {
	mutated := clonePayload(baseline)

	if len(field.Path) == 0 && field.Location != "body" {
		return mutated
	}

	var fieldName string
	if len(field.Path) > 0 {
		fieldName = field.Path[len(field.Path)-1]
	}
	fuzzedVal := gen.Generate(fieldName, field.Schema)

	switch field.Location {
	case "body":
		if len(field.Path) == 0 {
			// Body is a primitive/array, replace completely if we can
			if mapVal, ok := fuzzedVal.(map[string]any); ok {
				mutated.body = mapVal
			} else {
				// Fallback: put primitive value in a wrapper or handle as body if supported.
				mutated.body = map[string]any{"value": fuzzedVal}
			}
		} else {
			if mutated.body == nil {
				mutated.body = make(map[string]any)
			}
			setNestedValue(mutated.body, field.Path, fuzzedVal)
		}
	case "query":
		if mutated.queryParams == nil {
			mutated.queryParams = make(map[string]any)
		}
		setNestedValue(mutated.queryParams, field.Path, fuzzedVal)
	case "header":
		if mutated.headers == nil {
			mutated.headers = make(map[string]string)
		}
		mutated.headers[field.Path[0]] = fmt.Sprintf("%v", fuzzedVal)
	case "path":
		if mutated.pathParams == nil {
			mutated.pathParams = make(map[string]string)
		}
		mutated.pathParams[field.Path[0]] = capPathParam(fuzzedVal)
	}

	if len(mutated.pinned) > 0 {
		mutated.pinned = slices.DeleteFunc(mutated.pinned, func(pb autochain.PinnedBinding) bool {
			return string(pb.Location) == field.Location &&
				(slices.Equal(pb.ParamPath, field.Path) || (field.Location == "body" && len(field.Path) == 0))
		})
	}
	mutated.oobTokens = gen.TakeOOBTokens()
	return mutated
}

// runActiveParameterFuzzing coordinates fuzzer execution for an endpoint using the active parameter strategy.
func (r *Runner) runActiveParameterFuzzing(
	ctx context.Context,
	profileIdx int,
	profile swagger.FuzzingProfile,
	epIdx int,
	endpoint swagger.EndpointConfig,
	gen *generator.Generator,
	safeGen *generator.Generator,
	fields []targetField,
	iterToSkip int,
) {
	endpoints := r.activeEndpoints()
	baseIter := calcEffectiveIterations(profile, r.config.Settings, &endpoint)
	enableDedup := profile == swagger.ProfileRandom
	maxPayload := r.config.Settings.PayloadSizeCap()
	delay := time.Duration(r.config.Settings.DelayBetweenRequestMs) * time.Millisecond

	baseline := buildSafePayload(endpoint, safeGen)
	totalPlanned := len(fields) * baseIter
	isDelete := strings.EqualFold(endpoint.Method, "DELETE")

	var wg sync.WaitGroup
	seenHashes := make(map[uint32]bool)
	globalIterIdx := 0

	for _, field := range fields {
		for i := range baseIter {
			if globalIterIdx < iterToSkip {
				globalIterIdx++
				continue
			}
			if r.stopped() {
				break
			}

			isSecHeaderIter := isSecurityHeaderIteration(gen, profile, &endpoint, i)

			built := buildMutatedPayload(baseline, field, selectGen(gen, safeGen, isSecHeaderIter))
			skipLoc, skipPath := field.Location, field.Path
			if isSecHeaderIter {
				skipLoc, skipPath = "", nil
			}
			if !isDelete {
				sac := r.prepareEndpointPoolFiltered(ctx, epIdx, skipLoc, skipPath)
				r.overlayBindingsFiltered(epIdx, &built, sac, skipLoc, skipPath)
			}
			r.enforceRequiredParams(endpoint, &built, safeGen, 0)

			// A skipped payload still takes its iteration index, so a resume's iterToSkip
			// (a count of walked iterations) lines up with what was sent.
			if !enableDedup {
				if !payloadFits(built, maxPayload) {
					r.progress.totalPlanned.Add(-1)
					globalIterIdx++
					continue
				}
			} else {
				payloadHash, fits := sizedPayloadHash(built, maxPayload)
				if !fits || seenHashes[payloadHash] {
					r.progress.totalPlanned.Add(-1)
					globalIterIdx++
					continue
				}
				seenHashes[payloadHash] = true
			}

			if isDelete {
				sac := r.prepareEndpointPoolFiltered(ctx, epIdx, skipLoc, skipPath)
				r.overlayBindingsFiltered(epIdx, &built, sac, skipLoc, skipPath)
				if !payloadFits(built, maxPayload) {
					r.progress.totalPlanned.Add(-1)
					globalIterIdx++
					continue
				}
			}

			if isSecHeaderIter {
				mergeSecurityHeaders(&built, gen)
			}

			r.waitIfPaused(ctx)
			if r.stopped() || ctx.Err() != nil {
				break
			}

			if err := r.limiter.Acquire(ctx); err != nil {
				break
			}
			wg.Add(1)

			it, p, bodyMap, qp, gh, pp, ot, pn := globalIterIdx, built.requestBody(), built.body, built.queryParams, built.headers, built.pathParams, built.oobTokens, built.pinned
			r.goWorker(func() {
				defer r.limiter.Release()
				defer wg.Done()

				resolvedPath := fillPathParamsFromMap(endpoint.Path, pp)
				result := r.executeGeneratedRequestPinned(
					ctx,
					r.config.BaseURL, resolvedPath, endpoint.Path, endpoint.Method,
					r.config.GlobalHeaders, r.config.Cookies,
					p, profile, qp, gh,
					endpoint.ContentType, ot, pn,
				)
				r.observeRequiredParams(endpoint, bodyMap, qp, result.Status, result.ResponseBody)

				if profile == swagger.ProfileRandom && result.Status >= 200 && result.Status < 300 {
					r.recordSizeBaseline(endpoint.Method, endpoint.Path, result.ResponseSize)
					r.recordTimeBaseline(endpoint.Method, endpoint.Path, result.Duration)
				}

				// A result of a run that has ended (a worker finalise gave up waiting for) is dropped
				// whole: not counted, streamed or kept.
				if !r.sendStats(statsMsg{
					result:           result,
					currentIteration: it + 1,
					totalIterations:  totalPlanned,
					endpoint:         endpoint.Method + " " + endpoint.Path,
					profile:          string(profile),
				}) {
					return
				}
				r.Broadcast(Event{Type: EventResult, Data: result})

				if result.Status >= 200 && result.Status < 300 {
					r.retainActiveResult(result)
				}
			})

			globalIterIdx++
			if delay > 0 {
				time.Sleep(delay)
			}
		}
	}

	wg.Wait()

	r.progress.completedEndpoints.Store(int32(len(endpoints) + profileIdx*len(endpoints) + epIdx + 1)) // #nosec G115
	r.Broadcast(Event{Type: EventProgress, Data: r.GetStats()})
}
