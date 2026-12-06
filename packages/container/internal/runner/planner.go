// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"swazz-engine/internal/generator"
	"swazz-engine/internal/swagger"
)

// getOrderedProfiles returns configured profiles with boundary testing last,
// ensuring cheap profiles run first so results arrive early.
func (r *Runner) getOrderedProfiles() []swagger.FuzzingProfile {
	var light, heavy []swagger.FuzzingProfile
	for _, p := range r.config.Settings.Profiles {
		if p == swagger.ProfileBoundary {
			heavy = append(heavy, p)
		} else {
			light = append(light, p)
		}
	}
	return append(light, heavy...)
}

// calcEffectiveIterations computes how many iterations to run for the given
// profile × endpoint combination, honouring the minimum iterations constraint.
func calcEffectiveIterations(
	profile swagger.FuzzingProfile,
	settings swagger.Settings,
	endpoint *swagger.EndpointConfig,
) int {
	minNeeded := generator.MinIterationsNeeded(profile, settings)
	n := settings.IterationsPerProfile
	if minNeeded > n {
		n = minNeeded
	}
	if hasFields(endpoint) {
		return n
	}
	// No fields: most profiles only need 1 iteration. MALICIOUS needs only its security-header
	// iterations (all of them are, isSecurityHeaderIteration): its body payloads have nowhere to
	// go, and planning them sent the same empty request once per payload.
	if profile == swagger.ProfileMalicious {
		return max(1, generator.MinSecurityHeaderIterations(profile, settings))
	}
	return 1
}

func endpointRequests(profile swagger.FuzzingProfile, settings swagger.Settings, ep *swagger.EndpointConfig) int {
	baseIter := calcEffectiveIterations(profile, settings, ep)
	if settings.ActiveParameterFuzzing {
		fields := collectTargetFields(ep)
		if len(fields) > 0 {
			return len(fields) * baseIter
		}
	}
	return baseIter
}

// calculateTotalPlanned pre-computes the total number of requests that will be
// sent during the run and stores it for progress reporting.
func (r *Runner) calculateTotalPlanned(profiles []swagger.FuzzingProfile) {
	settings := r.config.Settings
	endpoints := r.activeEndpoints()
	var total int64

	// 1. Baseline: 1 request per endpoint.
	total += int64(len(endpoints))

	// 2. Fuzz profiles.
	for _, ep := range endpoints {
		for _, p := range profiles {
			total += int64(endpointRequests(p, settings, &ep))
		}
	}

	// 3. Rate-limit phase burst requests.
	if settings.RateLimitCheck {
		burst := settings.RateLimitBurstSize
		if burst <= 0 {
			burst = 50
		}
		if burst > 1000 {
			burst = 1000
		}
		total += int64(len(endpoints) * burst)
	}

	// 4. Open-redirect phase probes.
	openRedirectProbes := len(r.openRedirectProbes())
	total += int64(openRedirectProbes)

	r.progress.totalPlanned.Store(total)

	totalEP := len(endpoints) + len(profiles)*len(endpoints)
	if settings.RateLimitCheck {
		totalEP += len(endpoints)
	}
	if openRedirectProbes > 0 {
		totalEP++
	}
	r.progress.totalEndpoints.Store(int32(totalEP)) // #nosec G115
}
