// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// retest.go: send one finding's request again and say whether the finding still reproduces.
//
// The dashboard asks a runner to retest a result (agent message retest_request). The runner sends
// the original method, path, query and payload once more, with the project's *current*
// credentials for the identity that sent it (User A: global headers and cookies, after the
// auth_sequence; another identity: its auth_identities entry; Anonymous: none), runs the same
// analyzers on the response, and gives a verdict per finding.
//
// Trust: the request comes from the project owner's dashboard through the coordinator, which
// routes it only to that user's runner or a shared one, as for a parse request. The target is
// reached through the same client (safenet unless private networks are allowed) as a scan.
//
// Non-goals: findings that a scan phase builds from many requests (timing baselines, rate
// limits, OOB callbacks, upload follow-ups, open-redirect probes) are reported "not_retestable"
// unless the single response shows them again; the retest never runs a phase.
package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"swazz-engine/internal/swagger"
)

// RetestRequest is one result to send again, as the dashboard has it.
type RetestRequest struct {
	Method   string `json:"method"`
	Endpoint string `json:"endpoint"`
	// Path is the path as sent, with its query string if it had one.
	Path    string            `json:"path"`
	Payload json.RawMessage   `json:"payload,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	// Identity is who sent it: "User A" (or empty), an auth_identities name or its display name
	// ("User B"), or "Anonymous".
	Identity string   `json:"identity,omitempty"`
	RuleIDs  []string `json:"ruleIds"`
}

// Retest verdicts.
const (
	VerdictReproduced    = "reproduced"
	VerdictNotReproduced = "not_reproduced"
	VerdictInconclusive  = "inconclusive"
	VerdictNotRetestable = "not_retestable"
)

// RetestVerdict is what the retest says about one finding of the original result.
type RetestVerdict struct {
	RuleID  string `json:"ruleId"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

// RetestOutcome is the retest's response and verdicts.
type RetestOutcome struct {
	Status          int                       `json:"status"`
	DurationMs      int64                     `json:"durationMs"`
	Error           string                    `json:"error,omitempty"`
	ResponsePreview string                    `json:"responsePreview,omitempty"`
	Findings        []swagger.AnalysisFinding `json:"findings,omitempty"`
	Verdicts        []RetestVerdict           `json:"verdicts"`
}

// maxRetestRules bounds the verdicts one retest computes.
const maxRetestRules = 32

// accessControlRules are decided by who got in, not by an analyzer reading the response.
var accessControlRules = map[string]bool{
	"swazz/bola-idor":               true,
	"swazz/tenant-isolation-bypass": true,
	"swazz/unauthorized-access":     true,
	"swazz/bfla":                    true,
}

// phaseRules are found by a scan phase from many requests or out of band; one request cannot
// show they are gone.
var phaseRules = map[string]bool{
	"swazz/time-based-sqli":          true,
	"swazz/time-based-cmdi":          true,
	"swazz/no-rate-limit":            true,
	"swazz/rate-limit-active":        true,
	"swazz/oob-interaction":          true,
	"swazz/response-size-anomaly":    true,
	"swazz/deprecated-api-leak":      true,
	"swazz/unvalidated-file-upload":  true,
	"swazz/open-redirect":            true,
	"swazz/ssti-leak":                true,
	"swazz/timeout":                  true,
	"swazz/schema-drift":             true,
	"swazz/privilege-escalation":     true,
	"swazz/shadow-api-detected":      true,
	"swazz/differential-auth-bypass": true,
}

var refusalRx = regexp.MustCompile(`(?i)\b(forbidden|access denied|not authori[sz]ed|unauthori[sz]ed|permission denied|insufficient (scope|privilege|permission|right)s?|not allowed)\b`)

// retestMethods are the HTTP methods a retest sends; other protocols are not retested.
var retestMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}

// Retest sends req once more against cfg's base URL with cfg's current credentials and judges
// each of req.RuleIDs. cfg is the project config as the dashboard holds it; Retest copies what it
// changes. client is the scan client (safenet unless private networks are allowed).
func Retest(ctx context.Context, cfg *swagger.Config, client *http.Client, req RetestRequest) RetestOutcome {
	rules := uniqueRules(req.RuleIDs)
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if !retestMethods[method] {
		return allVerdicts(rules, VerdictNotRetestable, fmt.Sprintf("%s requests are not retested; only HTTP is", req.Method))
	}
	if cfg == nil {
		return allVerdicts(rules, VerdictInconclusive, "no project configuration")
	}
	path, query, err := splitPathQuery(req.Path)
	if err != nil {
		return allVerdicts(rules, VerdictInconclusive, err.Error())
	}

	runCfg := retestConfig(cfg)
	r := New(runCfg, client)
	defer r.Close()

	headers, cookies, credErr := r.retestCredentials(ctx, req.Identity)
	if credErr != nil {
		out := allVerdicts(rules, VerdictInconclusive, "could not sign in as "+displayIdentity(req.Identity)+": "+credErr.Error())
		return out
	}

	extra, contentType, storedCookies := retestExtraHeaders(req.Headers, runCfg.Settings)
	for k, v := range storedCookies {
		if _, set := cookies[k]; !set {
			cookies[k] = v
		}
	}

	var payload any
	if len(req.Payload) > 0 && string(req.Payload) != "null" {
		if err := json.Unmarshal(req.Payload, &payload); err != nil {
			return allVerdicts(rules, VerdictInconclusive, "the stored payload is not valid JSON")
		}
	}

	endpoint := req.Endpoint
	if endpoint == "" {
		endpoint = path
	}
	start := time.Now()
	res := r.ExecuteRequest(ctx, runCfg.BaseURL, path, endpoint, method, headers, cookies, payload,
		swagger.ProfileRetest, query, extra, contentType)
	out := RetestOutcome{
		Status:          res.Status,
		DurationMs:      time.Since(start).Milliseconds(),
		Error:           res.Error,
		ResponsePreview: previewAny(res.ResponseBody, 1024),
		Findings:        res.AnalyzerFindings,
	}
	out.Verdicts = judge(rules, res)
	return out
}

// judge gives each rule its verdict from the fresh response.
func judge(rules []string, res *swagger.FuzzResult) []RetestVerdict {
	found := make(map[string]bool, len(res.AnalyzerFindings))
	for _, f := range res.AnalyzerFindings {
		found[f.RuleID] = true
	}
	body := []byte(previewAny(res.ResponseBody, 2048))
	out := make([]RetestVerdict, 0, len(rules))
	for _, rule := range rules {
		out = append(out, verdictFor(rule, res, found[rule], body))
	}
	return out
}

func verdictFor(rule string, res *swagger.FuzzResult, foundAgain bool, body []byte) RetestVerdict {
	v := RetestVerdict{RuleID: rule}
	switch {
	case res.Error != "" || res.Status == 0:
		v.Verdict, v.Reason = VerdictInconclusive, "the request failed: "+firstLine(res.Error)
	case res.Status == http.StatusTooManyRequests || res.Status == http.StatusServiceUnavailable:
		v.Verdict, v.Reason = VerdictInconclusive, fmt.Sprintf("the target answered %d; try again later", res.Status)
	case foundAgain:
		v.Verdict, v.Reason = VerdictReproduced, "the same finding was reported on the new response"
	case accessControlRules[rule]:
		v.Verdict, v.Reason = judgeAccess(res.Status, body)
	case res.Status == http.StatusUnauthorized || res.Status == http.StatusForbidden:
		// The credentials were refused, so the request never reached the code that had the flaw.
		v.Verdict, v.Reason = VerdictInconclusive, fmt.Sprintf("the target refused the credentials (%d); check the project's auth settings", res.Status)
	case res.Status == http.StatusNotFound:
		// The object the request named is gone (deleted since the scan), not necessarily fixed.
		v.Verdict, v.Reason = VerdictInconclusive, "the target answered 404: the resource may be gone; run the scan again"
	case phaseRules[rule]:
		v.Verdict, v.Reason = VerdictNotRetestable, "a scan phase found this from many requests; one request cannot show it is gone"
	default:
		v.Verdict, v.Reason = VerdictNotReproduced, fmt.Sprintf("the target answered %d and the finding was not reported", res.Status)
	}
	return v
}

// judgeAccess decides an access-control finding: the identity still getting a 2xx means it
// still gets in.
func judgeAccess(status int, body []byte) (string, string) {
	switch {
	case status >= 200 && status < 300 && refusalRx.Match(body):
		return VerdictNotReproduced, fmt.Sprintf("the target answered %d with a refusal", status)
	case status >= 200 && status < 300:
		return VerdictReproduced, fmt.Sprintf("the identity still gets %d", status)
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound:
		return VerdictNotReproduced, fmt.Sprintf("the identity is now refused (%d)", status)
	default:
		return VerdictInconclusive, fmt.Sprintf("the target answered %d", status)
	}
}

// retestConfig copies cfg with everything that would make the retest send more than one
// request (upload follow-ups, auto-chaining) switched off.
func retestConfig(cfg *swagger.Config) *swagger.Config {
	c := *cfg
	off := false
	c.Settings.EnableUploadFollowUp = &off
	c.Settings.EnableAutoChaining = &off
	c.Settings.Concurrency = 1
	c.GlobalHeaders = cloneStrings(cfg.GlobalHeaders)
	c.Cookies = cloneStrings(cfg.Cookies)
	if c.Variables == nil {
		c.Variables = make(map[string]any)
	}
	return &c
}

// retestCredentials returns the headers and cookies the identity signs in with now.
func (r *Runner) retestCredentials(ctx context.Context, identity string) (map[string]string, map[string]string, error) {
	cfg := r.config
	switch {
	case isPrimaryIdentity(identity):
		if len(cfg.AuthSequence) > 0 {
			return r.ExecuteAuthSequence(ctx, cfg.AuthSequence, cfg.GlobalHeaders, cfg.Cookies)
		}
		return cloneStrings(cfg.GlobalHeaders), cloneStrings(cfg.Cookies), nil
	case strings.EqualFold(strings.TrimSpace(identity), "Anonymous"):
		return withoutNames(cfg.GlobalHeaders, authHeaderNames(cfg.Settings)), withoutNames(cfg.Cookies, authCookieNames(cfg.Settings)), nil
	}
	name, id, ok := findIdentity(cfg.AuthIdentities, identity)
	if !ok {
		return nil, nil, fmt.Errorf("identity %q is not in the project's auth_identities", identity)
	}
	base := withoutNames(cfg.GlobalHeaders, authHeaderNames(cfg.Settings))
	for k, v := range id.Headers {
		base[k] = v
	}
	baseCookies := withoutNames(cfg.Cookies, authCookieNames(cfg.Settings))
	for k, v := range id.Cookies {
		baseCookies[k] = v
	}
	if len(id.AuthSequence) > 0 {
		h, c, err := r.ExecuteAuthSequence(ctx, id.AuthSequence, base, baseCookies)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, err)
		}
		return h, c, nil
	}
	return base, baseCookies, nil
}

func isPrimaryIdentity(identity string) bool {
	s := strings.TrimSpace(identity)
	return s == "" || strings.EqualFold(s, "User A")
}

func displayIdentity(identity string) string {
	if isPrimaryIdentity(identity) {
		return "User A"
	}
	return identity
}

// findIdentity matches an identity by its config key or its display name ("User B" for userB).
func findIdentity(ids map[string]swagger.AuthIdentity, identity string) (string, swagger.AuthIdentity, bool) {
	want := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(identity), " ", ""))
	for name, id := range ids {
		if strings.ToLower(strings.ReplaceAll(name, " ", "")) == want {
			return name, id, true
		}
	}
	return "", swagger.AuthIdentity{}, false
}

// retestExtraHeaders keeps the stored request headers that are not credentials or transport
// details, and splits out the content type and the non-credential cookies.
func retestExtraHeaders(stored map[string]string, s swagger.Settings) (extra map[string]string, contentType string, cookies map[string]string) {
	extra = make(map[string]string)
	cookies = make(map[string]string)
	authHeaders := authHeaderNames(s)
	authCookies := authCookieNames(s)
	for k, v := range stored {
		switch {
		case strings.EqualFold(k, "Content-Type"):
			contentType = v
		case strings.EqualFold(k, "Cookie"):
			for _, part := range strings.Split(v, ";") {
				name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
				if ok && name != "" && !containsFold(authCookies, name) {
					cookies[name] = val
				}
			}
		case containsFold(authHeaders, k), isHopHeader(k):
			// Credentials come from the current config; transport headers are set by the client.
		default:
			extra[k] = v
		}
	}
	return extra, contentType, cookies
}

func isHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "host", "content-length", "connection", "transfer-encoding", "accept-encoding", "te", "upgrade", "proxy-authorization":
		return true
	}
	return false
}

// splitPathQuery separates a sent path from its query string.
func splitPathQuery(p string) (string, map[string]any, error) {
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", nil, fmt.Errorf("the path to retest must start with /")
	}
	u, err := url.Parse(p)
	if err != nil {
		return "", nil, fmt.Errorf("the path to retest does not parse: %w", err)
	}
	if u.Scheme != "" || u.Host != "" {
		return "", nil, fmt.Errorf("the path to retest must not name a host")
	}
	var query map[string]any
	if u.RawQuery != "" {
		query = make(map[string]any)
		for k, vs := range u.Query() {
			if len(vs) == 1 {
				query[k] = vs[0]
			} else {
				arr := make([]any, len(vs))
				for i, v := range vs {
					arr[i] = v
				}
				query[k] = arr
			}
		}
	}
	return u.EscapedPath(), query, nil
}

func authHeaderNames(s swagger.Settings) []string {
	if len(s.AuthHeaders) > 0 {
		return s.AuthHeaders
	}
	return swagger.DefaultSettings().AuthHeaders
}

func authCookieNames(s swagger.Settings) []string {
	if len(s.AuthCookies) > 0 {
		return s.AuthCookies
	}
	return swagger.DefaultSettings().AuthCookies
}

func withoutNames(m map[string]string, names []string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		if !containsFold(names, k) {
			out[k] = v
		}
	}
	return out
}

func containsFold(list []string, s string) bool {
	for _, item := range list {
		if strings.EqualFold(item, s) {
			return true
		}
	}
	return false
}

func cloneStrings(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func uniqueRules(ids []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, id := range ids {
		if id == "" || seen[id] || len(out) == maxRetestRules {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func allVerdicts(rules []string, verdict, reason string) RetestOutcome {
	out := RetestOutcome{Verdicts: make([]RetestVerdict, 0, len(rules))}
	for _, r := range rules {
		out.Verdicts = append(out.Verdicts, RetestVerdict{RuleID: r, Verdict: verdict, Reason: reason})
	}
	return out
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
