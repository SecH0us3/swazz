// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"errors"
	"fmt"
	"net"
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

// isOOBCallbackURL reports whether u points at one of the run's OOB callbacks: it names the
// run's OOB server (its host and port, whatever the path: a listener finds a token anywhere in
// it) or DNS zone, or carries a token the run is waiting on, in any form a listener accepts.
// Hosts are compared in one normalized form (oobHostPort), the same for both sides.
func (r *Runner) isOOBCallbackURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	query, _ := url.QueryUnescape(u.RawQuery)
	for _, tok := range oob.TokensIn(u.Hostname() + " " + u.Path + " " + query + " " + u.Fragment) {
		if r.oobStore.Has(tok) || r.oobHeldHas(tok) {
			return true
		}
	}
	host, port := oobHostPort(u)
	if d := r.oobDNSDomain; d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
		return true
	}
	if !generator.OOBEnabled(r.config.Settings) {
		return false
	}
	base, err := url.Parse(generator.OOBBaseURL(r.config.Settings.OOBServerURL))
	if err != nil || base.Hostname() == "" {
		return false
	}
	bh, bp := oobHostPort(base)
	return host == bh && port == bp
}

// oobHostPort is u's host, lowercased, without a trailing dot and with an IP in its canonical
// form, and its port, the scheme's default when u names none.
func oobHostPort(u *url.URL) (host, port string) {
	host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	port = u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https", "wss":
			port = "443"
		case "http", "ws":
			port = "80"
		}
	}
	return host, port
}

// HandleOOBTrigger reports an HTTP callback for uuid, with nothing known of who made it.
func (r *Runner) HandleOOBTrigger(uuid string) {
	r.HandleOOBInteraction(uuid, oob.Interaction{Protocol: oob.ProtocolHTTP})
}

// maxDNSUpgradeWindow is the longest a DNS interaction is held for an HTTP request for the same
// token to follow (a target resolves the host, then connects), so the finding shows both. It is
// never longer than the run's OOB wait, and the run reports what it holds before it ends.
const maxDNSUpgradeWindow = 3 * time.Second

// heldOOB is a token whose DNS interaction is being held for an HTTP one (heldDNS).
type heldOOB struct {
	ctx   *oob.OOBContext
	dns   oob.Interaction
	timer *time.Timer
}

// HandleOOBInteraction reports a callback for an OOB token this run sent: the target (or
// whatever acted on the payload) made a request, or a DNS lookup, for the URL it was given. A
// token the run did not send, or one already reported, is ignored. in is attacker-influenced and
// cleaned here before it is shown.
//
// A token is reported once. An HTTP interaction reports it at once. A DNS interaction is held
// for a short window (maxDNSUpgradeWindow, at most the run's OOB wait): an HTTP one for the same
// token in it makes one dns+http finding, and otherwise the DNS one is reported alone.
func (r *Runner) HandleOOBInteraction(uuid string, in oob.Interaction) {
	if tok, ok := oob.ParseToken(uuid); ok {
		uuid = tok
	}
	in = in.Clean()
	if !r.beginOOBReport() {
		// The run has sent its last results (flushHeldOOB): a report now would follow its end event.
		logger.Debug("[OOB] Ignoring a callback after the run's end: %s", uuid)
		return
	}
	defer r.oobReporting.Done()

	if in.Protocol == oob.ProtocolHTTP {
		if held := r.takeHeldOOB(uuid); held != nil {
			r.reportOOB(held.ctx, uuid, held.dns, &in)
			return
		}
	}
	ctx, ok := r.oobStore.GetAndRemoveUUID(uuid)
	if !ok {
		logger.Debug("OOB UUID not found or already processed: %s", uuid)
		return
	}
	if in.Protocol == oob.ProtocolDNS {
		if window := min(time.Duration(r.oobWait.Load()), maxDNSUpgradeWindow); window > 0 && r.holdDNS(ctx, uuid, in, window) {
			return
		}
	}
	r.reportOOB(ctx, uuid, in, nil)
}

// holdDNS holds the DNS interaction in for uuid for window, and reports false when it cannot,
// because the run is already reporting its last results (flushHeldOOB).
func (r *Runner) holdDNS(ctx *oob.OOBContext, uuid string, in oob.Interaction, window time.Duration) bool {
	r.oobHeldMu.Lock()
	defer r.oobHeldMu.Unlock()
	if r.oobHeldClosed {
		return false
	}
	if r.oobHeld == nil {
		r.oobHeld = make(map[string]*heldOOB)
	}
	h := &heldOOB{ctx: ctx, dns: in}
	h.timer = time.AfterFunc(window, func() {
		if !r.beginOOBReport() {
			return // flushHeldOOB reports it
		}
		defer r.oobReporting.Done()
		if held := r.takeHeldOOB(uuid); held != nil {
			r.reportOOB(held.ctx, uuid, held.dns, nil)
		}
	})
	r.oobHeld[uuid] = h
	return true
}

// takeHeldOOB removes and returns the held DNS interaction for uuid, or nil.
func (r *Runner) takeHeldOOB(uuid string) *heldOOB {
	r.oobHeldMu.Lock()
	defer r.oobHeldMu.Unlock()
	h, ok := r.oobHeld[uuid]
	if !ok {
		return nil
	}
	delete(r.oobHeld, uuid)
	h.timer.Stop()
	return h
}

// beginOOBReport counts a report in progress (oobReporting), so flushHeldOOB can wait for it
// before the run's end event, and reports false once the run has sent its last results.
func (r *Runner) beginOOBReport() bool {
	r.oobHeldMu.Lock()
	defer r.oobHeldMu.Unlock()
	if r.oobHeldClosed {
		return false
	}
	r.oobReporting.Add(1)
	return true
}

// oobHeldCount is the number of DNS interactions held for an HTTP one.
func (r *Runner) oobHeldCount() int {
	r.oobHeldMu.Lock()
	defer r.oobHeldMu.Unlock()
	return len(r.oobHeld)
}

func (r *Runner) oobHeldHas(uuid string) bool {
	r.oobHeldMu.Lock()
	defer r.oobHeldMu.Unlock()
	_, ok := r.oobHeld[uuid]
	return ok
}

// flushHeldOOB reports every held DNS interaction now, after the reports in progress: the run is
// ending, and its results must reach its reports before its end event. No report starts after it.
func (r *Runner) flushHeldOOB() {
	r.oobHeldMu.Lock()
	r.oobHeldClosed = true
	r.oobHeldMu.Unlock()
	r.oobReporting.Wait()
	r.oobHeldMu.Lock()
	held := r.oobHeld
	r.oobHeld = nil
	r.oobHeldMu.Unlock()
	uuids := make([]string, 0, len(held))
	for uuid, h := range held {
		h.timer.Stop()
		uuids = append(uuids, uuid)
	}
	slices.Sort(uuids)
	for _, uuid := range uuids {
		r.reportOOB(held[uuid].ctx, uuid, held[uuid].dns, nil)
	}
}

// resetOOB forgets the held DNS interactions without reporting them, and the count of reported
// ones: a new run starts.
func (r *Runner) resetOOB() {
	r.oobHeldMu.Lock()
	for _, h := range r.oobHeld {
		h.timer.Stop()
	}
	r.oobHeld = nil
	r.oobHeldClosed = false
	r.oobHeldMu.Unlock()
	r.oobConfirmed.Store(0)
}

// SetOOBDropCounter gives the run a count of the callbacks its listeners dropped at their rate
// limit, so its summary can say its OOB results may be incomplete.
func (r *Runner) SetOOBDropCounter(dropped func() int64) {
	if dropped == nil {
		r.oobDropped.Store(nil)
		return
	}
	r.oobDropped.Store(&dropped)
}

// oobDroppedCount is the number of callbacks the run's listeners dropped, 0 when unknown.
func (r *Runner) oobDroppedCount() int64 {
	if f := r.oobDropped.Load(); f != nil {
		return (*f)()
	}
	return 0
}

// reportOOB publishes the finding for the token uuid of ctx: in is its first interaction, and
// then, when set, the HTTP request that followed a DNS lookup.
func (r *Runner) reportOOB(ctx *oob.OOBContext, uuid string, in oob.Interaction, then *oob.Interaction) {
	r.oobConfirmed.Add(1)

	where := ctx.EndpointWithParam()
	proto := in.Protocol
	if then != nil {
		proto = oob.ProtocolDNSHTTP
	}
	logger.Warn("[OOB] Out-of-Band (OOB) %s interaction detected for %s", strings.ToUpper(proto), where)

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

	finding := oobFinding(ctx, uuid, in, then)
	res.AnalyzerFindings = []swagger.AnalysisFinding{finding}
	res.OWASPCategory = finding.OWASPCategory
	r.maskRunTokens(res)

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

// oobFinding is the finding for the token uuid of ctx: in is its first interaction, then the
// HTTP request that followed a DNS lookup, if any. A DNS lookup alone is a warning (something
// resolved the name, usually the target's resolver); an HTTP request is an error.
func oobFinding(ctx *oob.OOBContext, uuid string, in oob.Interaction, then *oob.Interaction) swagger.AnalysisFinding {
	kind := classifyOOBPayload(ctx.Payload)
	proto, how, level := in.Protocol, "made an HTTP request to", "error"
	switch {
	case then != nil:
		proto, how = oob.ProtocolDNSHTTP, "resolved the host name of, then made an HTTP request to,"
	case in.Protocol == oob.ProtocolDNS:
		how, level = "resolved the host name of", "warning"
	}
	msg := fmt.Sprintf("Out-of-Band (OOB) interaction confirmed: the target %s the unique callback URL sent to %s, indicating %s. Payload: %v",
		how, ctx.EndpointWithParam(), kind.what, ctx.Payload)

	evidence := []string{"token=" + uuid, "protocol=" + proto}
	if ctx.Param != "" {
		evidence = append(evidence, "param="+ctx.Param)
	}
	httpIn := in
	if then != nil {
		httpIn = *then
	}
	if httpIn.RemoteAddr != "" {
		evidence = append(evidence, "source="+httpIn.RemoteAddr)
	}
	if then != nil && in.RemoteAddr != "" {
		evidence = append(evidence, "resolver="+in.RemoteAddr)
	}
	if httpIn.Method != "" {
		evidence = append(evidence, "method="+httpIn.Method)
	}
	if httpIn.UserAgent != "" {
		evidence = append(evidence, fmt.Sprintf("user-agent=%q", httpIn.UserAgent))
	}
	if in.QName != "" {
		evidence = append(evidence, "query="+in.QName+" "+in.QType)
	}
	if !ctx.SentAt.IsZero() && !in.At.IsZero() {
		if d := in.At.Sub(ctx.SentAt); d >= 0 {
			evidence = append(evidence, "delay="+d.Round(time.Millisecond).String())
		}
	}
	if proto == oob.ProtocolDNS {
		evidence = append(evidence, "note=a DNS lookup shows the name was resolved (usually by the target's resolver), not that a connection followed")
	}
	return swagger.AnalysisFinding{
		RuleID:           swagger.OOBInteractionRuleID,
		Level:            level,
		Message:          msg,
		Evidence:         strings.Join(evidence, " | "),
		OWASPCategory:    kind.owasp,
		OWASPAPICategory: kind.owaspAPI,
		CWEIDs:           kind.cwe,
	}
}
