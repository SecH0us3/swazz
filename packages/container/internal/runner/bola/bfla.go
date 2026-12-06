// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// bfla.go: Broken Function Level Authorization (OWASP API5:2023).
//
// The BOLA phase already replays every authenticated request under each configured identity.
// BFLA reads the same probes: when an identity gets a 2xx from a function it must not reach,
// the probe is reported as swazz/bfla instead of a BOLA/tenant finding. "Must not reach" is
// either
//
//   - explicit: the identity's deny patterns cover the request (certain, level error), or
//   - inferred: the identity's role ranks below the main credentials' role, the operation looks
//     administrative (privilege.IsPrivilegedEndpoint: path, operationId, tag or OAuth scope),
//     and the response matches the main credentials' one (level warning).
//
// Invariant: BFLA sends nothing of its own. Deny patterns and roles only change how a probe the
// BOLA phase already sent is classified, never what is sent or where.
//
// Non-goals: it does not test functions no identity was configured for, nor functions the main
// credentials never reached (except through the BOLA phase's generated candidates), and it does
// not compare identities of the same rank (that is BOLA's job).
package bola

import (
	"fmt"
	"regexp"

	"swazz-engine/internal/privilege"
	"swazz-engine/internal/swagger"
)

// authErrorRx spots a 2xx whose body says the request was refused, as some APIs answer 200
// {"error":"forbidden"}. Only the start of the body is read.
var authErrorRx = regexp.MustCompile(`(?i)\b(forbidden|access denied|not authori[sz]ed|unauthori[sz]ed|permission denied|insufficient (scope|privilege|permission|right)s?|not allowed)\b`)

const authErrorScanBytes = 2048

// looksLikeAuthError reports whether a 2xx response body reads as a refusal.
func looksLikeAuthError(body []byte) bool {
	if len(body) > authErrorScanBytes {
		body = body[:authErrorScanBytes]
	}
	return authErrorRx.Match(body)
}

// htmlDocRx spots an HTML document at the start of a body.
var htmlDocRx = regexp.MustCompile(`(?i)^\s*(<!doctype html|<html)`)

// isSPAFallback reports whether the probe got an HTML page where the main credentials got
// something else: many servers answer any unknown path with 200 and the app's index.html, which
// is not the function at all.
func isSPAFallback(baseline, probe []byte) bool {
	return htmlDocRx.Match(probe) && !htmlDocRx.Match(baseline)
}

// compileDenyRules compiles every identity's deny patterns once per phase. initRun has already
// validated them; an identity whose patterns fail here anyway is logged and gets none.
func (d *Detector) compileDenyRules() map[string][]privilege.DenyRule {
	out := make(map[string][]privilege.DenyRule)
	for name, id := range d.ctx.Config().AuthIdentities {
		if len(id.Deny) == 0 {
			continue
		}
		rules, err := privilege.ParseDenyRules(id.Deny)
		if err != nil {
			d.ctx.LogError("BFLA: identity %s: %v", name, err)
			continue
		}
		out[name] = rules
	}
	return out
}

// bflaFinding decides whether an identity's 2xx probe is a BFLA, and builds the finding.
func (d *Detector) bflaFinding(
	idName, displayName string,
	cand, res *swagger.FuzzResult,
	ep swagger.EndpointConfig,
	resolvedPath string,
	sim float64,
) (swagger.AnalysisFinding, bool) {
	body := responseBodyToBytes(res.ReceivedBody())
	identity := d.ctx.Config().AuthIdentities[idName]

	if rule, ok := privilege.MatchAny(d.denyRules[idName], cand.Method, cand.Endpoint, resolvedPath); ok {
		if looksLikeAuthError(body) || isSPAFallback(responseBodyToBytes(cand.ReceivedBody()), body) {
			return swagger.AnalysisFinding{}, false
		}
		return buildBFLAFinding(displayName, identity.Role, cand.Method, resolvedPath, res.Status,
			"deny rule "+rule.String(), "error", sim), true
	}

	settings := d.ctx.Config().Settings
	if !privilege.LessPrivileged(identity.Role, settings.PrimaryIdentityRole) {
		return swagger.AnalysisFinding{}, false
	}
	privileged, why := privilege.IsPrivilegedEndpoint(privilege.Endpoint{
		Path:           cand.Endpoint,
		OperationID:    ep.OperationID,
		Tags:           ep.Tags,
		SecurityScopes: ep.SecurityScopes,
	})
	if !privileged || sim < bolaThreshold(settings) || looksLikeAuthError(body) {
		return swagger.AnalysisFinding{}, false
	}
	return buildBFLAFinding(displayName, identity.Role, cand.Method, resolvedPath, res.Status,
		"privileged "+why, "warning", sim), true
}

// buildBFLAFinding renders a swazz/bfla finding.
func buildBFLAFinding(displayName, role, method, resolvedPath string, status int, reason, level string, sim float64) swagger.AnalysisFinding {
	who := displayName
	if role != "" {
		who = fmt.Sprintf("%s (role %s)", displayName, role)
	}
	return swagger.AnalysisFinding{
		RuleID:   "swazz/bfla",
		Level:    level,
		Message:  fmt.Sprintf("Broken Function Level Authorization: identity %s called a function it must not reach.", who),
		Evidence: fmt.Sprintf("Identity: %s, Endpoint: %s %s, Status: %d, Reason: %s (Similarity: %.2f)", who, method, resolvedPath, status, reason, sim),
	}
}
