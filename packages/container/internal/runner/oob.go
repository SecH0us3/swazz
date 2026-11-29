// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"swazz-engine/internal/generator"
	"swazz-engine/internal/generator/payloads"

	"swazz-engine/internal/logger"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/swagger"
)

// maxHandedOverOOBTokens bounds the tokens a run hands to the coordinator when it ends (the most
// recently sent are kept), and oobPendingBatchSize how many go in one event, which keeps each
// event well under the coordinator's 128 KB message limit.
const (
	maxHandedOverOOBTokens = 2000
	oobPendingBatchSize    = 25
)

// OOBPendingBatch is the data of an EventOOBPending event.
type OOBPendingBatch struct {
	Tokens []oob.PendingToken `json:"tokens"`
}

// handOverPendingOOB sends the run's unanswered OOB tokens, in batches, before the run's end
// event: the coordinator accepts a run's events only until it ends. A callback that arrives
// later is then reported by the coordinator instead of being lost with the run's store.
// Only a run whose OOB server is the coordinator hands its tokens over (HandOverOOBTokens): with
// another server, or in CLI mode, nothing could report a later callback.
func (r *Runner) handOverPendingOOB() {
	if !r.handOverOOB.Load() {
		return
	}
	waiting := r.oobStore.Size()
	tokens := r.oobStore.TakePending(maxHandedOverOOBTokens)
	if len(tokens) == 0 {
		return
	}
	if waiting > len(tokens) {
		r.logWarn("[OOB] %d OOB tokens were still waiting when the run ended; only the %d most recent can be reported if their callback comes later", waiting, len(tokens))
	}
	for start := 0; start < len(tokens); start += oobPendingBatchSize {
		end := min(start+oobPendingBatchSize, len(tokens))
		r.Broadcast(Event{Type: EventOOBPending, Data: OOBPendingBatch{Tokens: tokens[start:end]}})
	}
}

// announceOOBHandOver tells the coordinator, with an empty batch, that the run will hand its
// tokens over when it ends. It is sent at the start of the grace period, well before the tokens
// leave the store, so a callback that comes as they move is looked up again rather than lost.
func (r *Runner) announceOOBHandOver() {
	if r.handOverOOB.Load() {
		r.Broadcast(Event{Type: EventOOBPending, Data: OOBPendingBatch{Tokens: []oob.PendingToken{}}})
	}
}

// HandOverOOBTokens makes the run hand its unanswered OOB tokens to the coordinator when it ends.
// The agent calls it for a run whose OOB callbacks go to the coordinator.
func (r *Runner) HandOverOOBTokens() {
	r.handOverOOB.Store(true)
	r.oobReceiver.Store(true)
}

// DefaultOOBWait is how long a run waits for late OOB callbacks after its last request, and
// MaxOOBWait the most SetOOBWait accepts.
const (
	DefaultOOBWait = 5 * time.Second
	MaxOOBWait     = time.Hour
)

// UseOOBListener tells the run that its own listener delivers its OOB callbacks (the CLI's
// --oob-listen), and, when dnsDomain is set, that its DNS listener serves that zone, so callback
// URLs carry their token in the host name too. Call it before Start.
func (r *Runner) UseOOBListener(dnsDomain string) {
	r.oobDNSDomain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(dnsDomain)), ".")
	r.oobReceiver.Store(true)
}

// SetOOBWait sets how long the run waits for late OOB callbacks after its last request, clamped
// to [0, MaxOOBWait].
func (r *Runner) SetOOBWait(d time.Duration) {
	r.oobWait.Store(int64(min(max(d, 0), MaxOOBWait)))
}

// OOBConfirmed is the number of OOB callbacks the run has reported.
func (r *Runner) OOBConfirmed() int64 { return r.oobConfirmed.Load() }

// oobStatus says how the run detects OOB callbacks, for its log: never silently off, so a scan
// without findings is not read as a target without blind SSRF.
func (r *Runner) oobStatus() (status string, ok bool) {
	server := r.config.Settings.OOBServerURL
	switch {
	case !r.oobCategoryRequested():
		return "OOB (blind SSRF) detection: off (the malicious_oob_interaction payload category is not selected)", true
	case !generator.OOBEnabled(r.config.Settings):
		return "OOB (blind SSRF) detection is OFF: no OOB callback server is configured, so no OOB payloads are sent and blind SSRF cannot be found. Use --oob-listen/--oob-public-url (CLI) or settings.oob_server_url", false
	case !r.oobReceiver.Load():
		return fmt.Sprintf("OOB payloads call back to %s, which this scan does not receive: swazz cannot confirm them, so no OOB finding can appear here. Check that server for callbacks, or use --oob-listen", server), false
	case r.oobDNSDomain != "":
		return fmt.Sprintf("OOB (blind SSRF) detection: on (HTTP %s, DNS *.%s)", server, r.oobDNSDomain), true
	}
	return fmt.Sprintf("OOB (blind SSRF) detection: on (%s)", server), true
}

// oobCategoryRequested reports whether the scan's settings ask for OOB payloads at all.
func (r *Runner) oobCategoryRequested() bool {
	s := r.config.Settings
	hasMalicious := len(s.Profiles) == 0
	for _, p := range s.Profiles {
		if p == swagger.ProfileMalicious {
			hasMalicious = true
		}
	}
	if !hasMalicious {
		return false
	}
	ids, ok := s.PayloadCategories[swagger.ProfileMalicious]
	if !ok || len(ids) == 0 {
		return true
	}
	return slices.Contains(ids, payloads.CatOOBInteraction)
}

// oobRedirectGuard wraps a client's redirect policy so it never follows a redirect to one of the
// run's OOB callback URLs: the request would come from swazz, not from the target, and be
// reported as the target's SSRF. The redirect response itself is returned as is.
func (r *Runner) oobRedirectGuard(next func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if r.isOOBCallbackURL(req.URL) {
			logger.Debug("[OOB] Not following a redirect to an OOB callback URL: %s", req.URL.Redacted())
			return http.ErrUseLastResponse
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
}

// isOOBCallbackURL reports whether u points at one of the run's OOB callbacks: it carries a token
// the run is waiting on, or names the run's OOB server or DNS zone.
func (r *Runner) isOOBCallbackURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	for _, tok := range oobUUIDsInRequest(u.String(), nil, nil) {
		if canon, ok := oob.ParseToken(tok); ok && r.oobStore.Has(canon) {
			return true
		}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if d := r.oobDNSDomain; d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
		return true
	}
	if !generator.OOBEnabled(r.config.Settings) {
		return false
	}
	base, err := url.Parse(generator.OOBBaseURL(r.config.Settings.OOBServerURL))
	if err != nil || base.Host == "" {
		return false
	}
	return strings.EqualFold(base.Host, u.Host) && strings.HasPrefix(u.Path, base.Path)
}

// HandleOOBTrigger reports an HTTP callback for uuid, with nothing known of who made it.
func (r *Runner) HandleOOBTrigger(uuid string) {
	r.HandleOOBInteraction(uuid, oob.Interaction{Protocol: oob.ProtocolHTTP})
}

// HandleOOBInteraction reports a callback for an OOB token this run sent: the target (or
// whatever acted on the payload) made a request, or a DNS lookup, for the URL it was given. A
// token the run did not send, or one already reported, is ignored: the first interaction for a
// token makes the finding. in is attacker-influenced and cleaned here before it is shown.
func (r *Runner) HandleOOBInteraction(uuid string, in oob.Interaction) {
	if tok, ok := oob.ParseToken(uuid); ok {
		uuid = tok
	}
	ctx, ok := r.oobStore.GetAndRemoveUUID(uuid)
	if !ok {
		logger.Debug("OOB UUID not found or already processed: %s", uuid)
		return
	}
	in = in.Clean()
	r.oobConfirmed.Add(1)

	where := ctx.EndpointWithParam()
	logger.Warn("[OOB] Out-of-Band (OOB) %s interaction detected for %s", strings.ToUpper(in.Protocol), where)

	// Parse method and path template from ctx.Endpoint (which has format "METHOD PATH")
	method := "FUZZ"
	endpointPath := ctx.Endpoint
	if parts := strings.Split(ctx.Endpoint, " "); len(parts) >= 2 {
		method = parts[0]
		endpointPath = parts[1]
	}

	res := &swagger.FuzzResult{
		ID:           "oob-" + uuid,
		Endpoint:     endpointPath,
		ResolvedPath: endpointPath, // Fallback if resolved path isn't known
		Method:       method,
		Profile:      swagger.ProfileMalicious,
		Status:       0, // Indicates OOB callback triggered independently
		Timestamp:    time.Now().UnixMilli(),
		Payload:      ctx.Payload,
	}

	if ctx.Request != nil {
		res.Method = ctx.Request.Method
		res.ResolvedPath = ctx.Request.ResolvedPath
		res.RequestHeaders = ctx.Request.Headers
	}

	finding := oobFinding(ctx, uuid, in)
	res.AnalyzerFindings = []swagger.AnalysisFinding{finding}
	res.OWASPCategory = finding.OWASPCategory

	// A result like any other: the agent turns it into its wire form (ToSSE) and the CLI's
	// collector classifies it into the reports. Sent as the wire form itself, the CLI dropped it
	// from every report and the agent logged it as an unknown result type.
	r.Broadcast(Event{Type: EventResult, Data: res})
}

// oobKind is what an OOB callback shows, by the payload that carried its token.
type oobKind struct {
	what     string
	owasp    []string
	owaspAPI []string
	cwe      []string
}

var (
	oobKindSSRF = oobKind{"server-side request forgery (SSRF)",
		[]string{"A01:2025 Broken Access Control"}, []string{"API7:2023 Server Side Request Forgery"}, []string{"CWE-918"}}
	oobKindCmdi = oobKind{"blind OS command injection",
		[]string{"A05:2025 Injection"}, nil, []string{"CWE-78"}}
	oobKindXSS = oobKind{"blind cross-site scripting (the payload ran where it was later displayed)",
		[]string{"A05:2025 Injection"}, nil, []string{"CWE-79"}}
	oobKindXXE = oobKind{"blind XML external entity (XXE) resolution",
		[]string{"A02:2025 Security Misconfiguration"}, []string{"API7:2023 Server Side Request Forgery"}, []string{"CWE-611", "CWE-918"}}
)

func classifyOOBPayload(payload any) oobKind {
	p, _ := payload.(string)
	lower := strings.ToLower(strings.TrimSpace(p))
	switch {
	case strings.HasPrefix(lower, "curl ") || strings.HasPrefix(lower, "wget "):
		return oobKindCmdi
	case strings.HasPrefix(lower, "<script"):
		return oobKindXSS
	case strings.Contains(lower, "<!entity") || strings.Contains(lower, "<!doctype"):
		return oobKindXXE
	}
	return oobKindSSRF
}

// oobFinding is the finding for the callback in to the token uuid of ctx.
func oobFinding(ctx *oob.OOBContext, uuid string, in oob.Interaction) swagger.AnalysisFinding {
	kind := classifyOOBPayload(ctx.Payload)
	how := "made an HTTP request to"
	if in.Protocol == oob.ProtocolDNS {
		how = "resolved the host name of"
	}
	msg := fmt.Sprintf("Out-of-Band (OOB) interaction confirmed: the target %s the unique callback URL sent to %s, indicating %s. Payload: %v",
		how, ctx.EndpointWithParam(), kind.what, ctx.Payload)

	evidence := []string{"token=" + uuid, "protocol=" + in.Protocol}
	if in.RemoteAddr != "" {
		evidence = append(evidence, "source="+in.RemoteAddr)
	}
	if in.Method != "" {
		evidence = append(evidence, "method="+in.Method)
	}
	if in.UserAgent != "" {
		evidence = append(evidence, fmt.Sprintf("user-agent=%q", in.UserAgent))
	}
	if in.QName != "" {
		evidence = append(evidence, "query="+in.QName+" "+in.QType)
	}
	if !ctx.SentAt.IsZero() && !in.At.IsZero() {
		if d := in.At.Sub(ctx.SentAt); d >= 0 {
			evidence = append(evidence, "delay="+d.Round(time.Millisecond).String())
		}
	}
	if in.Protocol == oob.ProtocolDNS {
		evidence = append(evidence, "note=a DNS lookup shows the name was resolved (usually by the target's resolver), not that a connection followed")
	}
	return swagger.AnalysisFinding{
		RuleID:           "swazz/oob-interaction",
		Level:            "error",
		Message:          msg,
		Evidence:         strings.Join(evidence, " | "),
		OWASPCategory:    kind.owasp,
		OWASPAPICategory: kind.owaspAPI,
		CWEIDs:           kind.cwe,
	}
}
