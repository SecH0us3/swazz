// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// runner.go: Core execution engine for the swazz fuzzer.
//
// # Execution Phases
//
//  1. Baseline phase   — one safe request per endpoint to record size/time baselines.
//  2. Fuzzing phases   — N iterations × M profiles, concurrent goroutine dispatch.
//  3. BOLA phase       — replays harvested IDs with alternate identities.
//  4. Rate-limit phase — burst-probe each endpoint for rate-limit enforcement.
//
// # Concurrency Model (summary — see doc.go for the full picture)
//
// The struct is divided into embedded sub-structs that group related
// synchronisation primitives together, making lock ownership obvious at a
// glance.  The hot path (per-iteration loop) only touches atomic flags
// (runnerLifecycle / runnerProgress); heavier mutex work is in runnerPause
// and the per-field mutexes that own their own data.

package runner

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"swazz-engine/internal/analyzer"
	"swazz-engine/internal/differential"
	"swazz-engine/internal/license"
	"swazz-engine/internal/logger"
	"swazz-engine/internal/mcp"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/runner/bola"
	"swazz-engine/internal/security"
	"swazz-engine/internal/sstistore"
	"swazz-engine/internal/swagger"
	"swazz-engine/internal/wafcheck"
)

var uuidRegex = regexp.MustCompile(`[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}`)

var scanDurationUnit = time.Minute

const (
	maxRetriesOn429  = 3
	defaultBackoffMs = 2000
)

func (r *Runner) Config() *swagger.Config {
	return r.config
}

// Results returns the successful results kept for the post-scan phases (see retainResult): a
// bounded sample, in which results marked Slim carry their findings but no payload, body or
// headers. Use WholeResults where those are needed.
func (r *Runner) Results() []*swagger.FuzzResult {
	r.resultsMu.Lock()
	defer r.resultsMu.Unlock()
	res := make([]*swagger.FuzzResult, len(r.allResults))
	copy(res, r.allResults)
	return res
}

// WholeResults returns the kept results that still carry their payload, body and headers.
func (r *Runner) WholeResults() []*swagger.FuzzResult {
	r.resultsMu.Lock()
	defer r.resultsMu.Unlock()
	return replayCandidates(r.allResults)
}

// GetWAFCheckResult returns the result of the pre-scan WAF check, if any.
func (r *Runner) GetWAFCheckResult() *wafcheck.Result {
	return r.wafCheckResult.Load()
}

// ─── embedded sub-structs ────────────────────────────────────────────────────

// runnerLifecycle groups the atomic control-flow flags and the lifecycle mutex.
// All flag reads on the hot path are zero-lock; Start/Stop/Close are the only
// callers that need the mutex.
type runnerLifecycle struct {
	isRunning  atomic.Bool
	isPaused   atomic.Bool
	shouldStop atomic.Bool
	// held is a pause the embedding program asks for (Hold), apart from the user's: the agent
	// holds its scans while their events cannot reach the coordinator.
	held atomic.Bool
	// heldSince is when the current hold began, heldTotal adds up the holds that ended (guarded by
	// Runner.pause.mu; monotonic). A held scan's time does not count toward MaxScanDurationMin.
	heldSince time.Time
	heldTotal time.Duration

	mu     sync.Mutex // guards cancel only
	cancel context.CancelFunc
}

// runnerProgress groups the atomic progress counters written by the main loop
// and read by the stats aggregator goroutine.
type runnerProgress struct {
	currentEndpoint    atomic.Value // string
	currentProfile     atomic.Value // string
	completedEndpoints atomic.Int32
	totalEndpoints     atomic.Int32
	totalPlanned       atomic.Int64
	totalRequests      atomic.Int64
}

// runnerPause groups the pause/resume condvar, intentionally separate from
// the lifecycle mutex to avoid priority inversion between the hot iteration
// path and Start/Stop state transitions.
type runnerPause struct {
	mu   sync.Mutex
	cond *sync.Cond
}

// ─── Runner ──────────────────────────────────────────────────────────────────

// Runner orchestrates fuzzing runs across endpoints × profiles × iterations.
type Runner struct {
	config *swagger.Config
	client *http.Client

	lifecycle runnerLifecycle
	progress  runnerProgress
	// The run's workers (goWorker), so a run that ends abnormally can wait for them and no run
	// starts while one of the last run's is still running.
	workers        workerGroup
	workerPanicked atomic.Bool
	// How long finalise waits for the workers of a run that ended abnormally; 0 means
	// defaultWorkerStopTimeout.
	workerStopTimeout time.Duration
	// Runs in Start once the run is initialised; tests only.
	afterInitHook func(context.Context)
	// Repeats of the same warning or error in one run's user-facing log (see logging.go).
	userLogRepeats logRepeats
	pause          runnerPause

	// Stats aggregation — the current run's statsPipe, owned by its statsAggregator goroutine.
	stats          atomic.Pointer[statsPipe]
	latestStats    atomic.Pointer[swagger.RunStats]
	wafCheckResult atomic.Pointer[wafcheck.Result]

	subsMu        sync.RWMutex
	subs          map[chan Event]struct{}
	eventQueue    *MPSCQueue
	doneCh        chan struct{}
	broadcastDone chan struct{}

	// Config variable substitution — written once per config reload.
	configMu    sync.RWMutex
	varReplacer *strings.Replacer

	// Domain state & regex cache — used by chaining rules.
	stateMu       sync.RWMutex
	state         map[string]string
	stateReplacer *strings.Replacer
	regexCache    map[string]*regexp.Regexp
	regexCacheMu  sync.RWMutex

	chain atomic.Pointer[autoChainState]

	// Auth & CSRF — protected by their own fine-grained mutexes.
	reauthMu        sync.Mutex
	csrfMu          sync.RWMutex
	activeCSRFToken string
	lastProbeTime   time.Time
	authVersion     atomic.Uint64

	// Per-run baselines, results, and concurrency control.
	sizeBaselines  *sync.Map
	timeBaselines  *sync.Map
	requiredParams *RequiredParamTracker
	resultsMu      sync.Mutex
	allResults     []*swagger.FuzzResult // see retainResult
	retained       retainedResults
	limiter        *ConcurrencyLimiter
	gate           license.Gate

	analyzer *analyzer.AnalyzerRegistry
	// detector harvests IDs from responses during a run and replays them in its BOLA phase.
	// initRun gives each run a new one; it is atomic because a worker the previous run gave up
	// waiting for (workerStopTimeout) may still be reading it. Such a worker can harvest into
	// the new run's detector; that is not prevented.
	detector atomic.Pointer[bola.Detector]

	// This run's OOB tokens and SSTI expressions. Per runner, never process-wide: the agent runs
	// several scans at once, and each must only ever clear or match its own.
	oobStore  *oob.Store
	sstiStore *sstistore.Store
	// handOverOOB: the run's unanswered OOB tokens go to the coordinator when it ends (oob.go).
	handOverOOB atomic.Bool
	// oobReceiver: something delivers this run's OOB callbacks to it (the coordinator, or the
	// CLI's own listener). Without it, callbacks to the OOB server are never seen (oob.go).
	oobReceiver atomic.Bool
	// oobDNSDomain is the zone of the run's DNS listener, if any (UseOOBListener).
	oobDNSDomain string
	// oobWait is how long the run waits for late callbacks after its last request (SetOOBWait).
	oobWait atomic.Int64
	// oobConfirmed counts the callbacks the run has reported.
	oobConfirmed atomic.Int64
	// oobHeld holds DNS interactions waiting for an HTTP one for the same token (oob.go).
	oobHeldMu sync.Mutex
	oobHeld   map[string]*heldOOB
	// oobHeldClosed: the run has reported what it held and holds nothing more (flushHeldOOB).
	oobHeldClosed bool
	// oobReporting counts the OOB reports in progress (beginOOBReport).
	oobReporting sync.WaitGroup
	// oobDropped, when set, counts the callbacks the run's listeners dropped (SetOOBDropCounter).
	oobDropped atomic.Pointer[func() int64]

	mcpClient      mcp.Client
	mcpMutex       sync.Mutex
	mcpRateLimiter *mcp.RateLimiter

	grpcClients sync.Map // map[string]*swazzGrpc.Client
	// detectedUploadCategories holds per-run in-memory smart probing results (not persisted across checkpoints).
	detectedUploadCategories sync.Map // map[string][]payloads.FileCategory
	uploadFollowUpSeen       sync.Map // map[string]struct{}
	uploadFollowUpCount      atomic.Int32

	// authIssued holds the session headers and cookies the main auth sequence set (credentialKey),
	// guarded by configMu; deprecatedOps the operations the spec marks deprecated, keyed
	// "METHOD path", built by initRun and read-only during the run.
	authIssued    map[string]credentialOrigin
	deprecatedOps atomic.Pointer[map[string]bool]
	// weakTokens is every weak token value swazz/weak-token found this run, masked in every
	// result that leaves an executor (see token_redaction.go); cleared by initRun.
	weakTokens weakTokenSet

	proxyOnce   sync.Once
	proxyClient atomic.Pointer[http.Client] // see proxiedClient
	proxyTurn   atomic.Uint32               // rotation through Settings.ProxyList
}

// New creates a new Runner with sensible defaults.
// An optional license gate caps concurrency and gates paid features.
func New(config *swagger.Config, client *http.Client, gates ...license.Gate) *Runner {
	if config == nil {
		return nil
	}
	if client == nil {
		client = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   30 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				ForceAttemptHTTP2:     true,
				TLSHandshakeTimeout:   10 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			},
		}
		security.ConfigureTransport(client.Transport.(*http.Transport))
	} else if client.Transport == nil {
		clonedClient := *client
		clonedClient.Transport = &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
		security.ConfigureTransport(clonedClient.Transport.(*http.Transport))
		client = &clonedClient
	} else if transport, ok := client.Transport.(*http.Transport); ok {
		clonedClient := *client
		clonedTransport := transport.Clone()
		security.ConfigureTransport(clonedTransport)
		clonedClient.Transport = clonedTransport
		client = &clonedClient
	}
	client.Transport = security.WrapWithSSRFProtection(client.Transport, config.Security.AllowPrivateIPs)
	if !config.Security.AllowPrivateIPs {
		if transport, ok := client.Transport.(*http.Transport); ok && transport.Proxy != nil {
			baseProxy := transport.Proxy
			envProxyTargets := &publicTargets{}
			transport.Proxy = func(req *http.Request) (*url.URL, error) {
				proxyURL, err := baseProxy(req)
				if err != nil || proxyURL == nil {
					return proxyURL, err
				}
				if err := envProxyTargets.check(req, proxyURL); err != nil {
					return nil, err
				}
				return proxyURL, nil
			}
		}
	}

	var gate license.Gate = license.NewCommunityGate()
	if len(gates) > 0 && gates[0] != nil {
		gate = gates[0]
	}
	r := &Runner{
		config:         config,
		client:         client,
		gate:           gate,
		subs:           make(map[chan Event]struct{}),
		eventQueue:     NewMPSCQueue(),
		doneCh:         make(chan struct{}),
		broadcastDone:  make(chan struct{}),
		oobStore:       oob.NewStore(),
		sstiStore:      sstistore.NewStore(),
		sizeBaselines:  &sync.Map{},
		timeBaselines:  &sync.Map{},
		requiredParams: newRequiredParamTracker(),
		state:          make(map[string]string),
		regexCache:     make(map[string]*regexp.Regexp),
		mcpRateLimiter: mcp.NewRateLimiter(100, 50),
	}
	r.oobWait.Store(int64(DefaultOOBWait))
	// The engine itself must never request an OOB callback URL: following a target's redirect to
	// one (an open redirect) would report the scanner's own request as the target's.
	guarded := *r.client
	guarded.CheckRedirect = r.oobRedirectGuard(guarded.CheckRedirect)
	r.client = &guarded
	r.oobStore.OnFirstDrop(func() {
		r.logWarn("[OOB] The run has more pending OOB tokens than it keeps (%d); the oldest are dropped, and their callbacks will not be reported", oob.DefaultMaxEntries)
	})
	r.sstiStore.OnFirstDrop(func() {
		r.logWarn("[SSTI] The run has sent more SSTI probes than it keeps (%d); responses to the oldest are no longer checked", sstistore.DefaultMaxEntries)
	})
	r.analyzer = analyzer.NewRegistry(r.sstiStore)
	if config.MCPServer != nil {
		client, err := mcp.NewClientFromConfig(
			config.MCPServer, config.GlobalHeaders, config.Cookies,
			config.Security.AllowPrivateIPs, nil)
		if err != nil {
			logger.Error("[Runner] %v", err)
		} else {
			r.mcpClient = client
		}
	}
	r.limiter = NewConcurrencyLimiter(config.Settings.Concurrency, gate.ConcurrencyCeiling())
	r.pause.cond = sync.NewCond(&r.pause.mu)
	r.updateReplacer()
	r.detector.Store(bola.NewDetector(r))

	r.stats.Store(stoppedStatsPipe()) // until a run starts, stats have nowhere to go
	empty := newEmptyStats()
	r.latestStats.Store(&empty)
	go r.broadcastLoop()
	return r
}

// Start begins the fuzzing run. It blocks until the run completes or is stopped.
// Returns an error only when a run is already in progress.
func (r *Runner) Start(ctx context.Context) error {
	runCtx, err := r.initRun(ctx)
	if err != nil {
		return err
	}

	// A panic, in Start or in one of its workers (goWorker), must not be reported as a completed
	// scan: finaliseRun would broadcast "complete". The run ends with an error instead, and a
	// panic in Start goes on.
	defer func() {
		p := recover()
		if p == nil && !r.workerPanicked.Load() {
			r.finaliseRun()
			return
		}
		r.finaliseRunAfterPanic()
		if p != nil {
			panic(p)
		}
	}()
	if r.afterInitHook != nil {
		r.afterInitHook(runCtx)
	}
	r.inspectSessionCredentials()

	if r.config.Settings.MaxScanDurationMin > 0 {
		timerCtx, cancelTimer := context.WithCancel(runCtx)
		defer cancelTimer()
		maxDuration := time.Duration(r.config.Settings.MaxScanDurationMin) * scanDurationUnit
		started, heldBefore := time.Now(), r.heldFor()
		heldCheckFloor := scanDurationUnit / 60 // a second
		go func() {
			timer := time.NewTimer(maxDuration)
			defer timer.Stop()
			for {
				select {
				case <-timer.C:
					if left := maxDuration - (time.Since(started) - (r.heldFor() - heldBefore)); left > 0 {
						// Held meanwhile: that time is not the scan's. While still held, the time
						// left does not shrink, so check back no more often than once a second.
						if r.Held() && left < heldCheckFloor {
							left = heldCheckFloor
						}
						timer.Reset(left)
						continue
					}
					r.logDebug("Scan exceeded maximum duration of %d minutes. Stopping...", r.config.Settings.MaxScanDurationMin)
					r.Stop()
					return
				case <-timerCtx.Done():
					return
				}
			}
		}()
	}

	r.runPreScanLLM(runCtx)
	r.runPreScanWAFCheck(runCtx)

	profiles := r.getOrderedProfiles()
	r.calculateTotalPlanned(profiles)
	r.logStartupSummary(profiles)

	endpoints := r.activeEndpoints()
	r.logDebug("Start run: len(endpoints)=%d, profiles=%v sizeBaselinesIsNil=%t",
		len(endpoints), profiles, r.sizeBaselines == nil)

	r.limiter.SetTarget(r.config.Settings.Concurrency)

	resumeProfile := ""
	resumeEndpoint := ""
	resumeIteration := 0
	resuming := false

	if r.config.Settings.Checkpoint != nil {
		// Defensively validate that the checkpoint's profile and endpoint exist in current config
		profileExists := false
		for _, p := range profiles {
			if string(p) == r.config.Settings.Checkpoint.Profile {
				profileExists = true
				break
			}
		}
		endpointExists := false
		for _, ep := range endpoints {
			epKey := ep.Method + " " + ep.Path
			if epKey == r.config.Settings.Checkpoint.Endpoint {
				endpointExists = true
				break
			}
		}

		if profileExists && endpointExists {
			resumeProfile = r.config.Settings.Checkpoint.Profile
			resumeEndpoint = r.config.Settings.Checkpoint.Endpoint
			resumeIteration = r.config.Settings.Checkpoint.Iteration
			resuming = true
			r.lifecycle.isPaused.Store(r.config.Settings.Checkpoint.Paused)
		} else {
			r.logDebug("Checkpoint profile or endpoint not found in current configuration. Starting from beginning. Checkpoint: %+v", r.config.Settings.Checkpoint)
		}
	}

	var skippedRequests int64 = 0
	if resuming {
		for _, profile := range profiles {
			if string(profile) != resumeProfile {
				for _, endpoint := range endpoints {
					skippedRequests += int64(endpointRequests(profile, r.config.Settings, &endpoint))
				}
				continue
			}
			for _, endpoint := range endpoints {
				epKey := endpoint.Method + " " + endpoint.Path
				if epKey != resumeEndpoint {
					skippedRequests += int64(endpointRequests(profile, r.config.Settings, &endpoint))
					continue
				}
				skippedRequests += int64(resumeIteration)
				break
			}
			break
		}
		r.progress.totalRequests.Store(skippedRequests)
	}

	if !resuming {
		r.baselinePhase(runCtx)
	} else {
		// #nosec G115 -- Number of endpoints will never exceed int32 max
		r.progress.completedEndpoints.Store(int32(len(endpoints)))
		r.seedResumeProducers(runCtx, profiles, resumeProfile, resumeEndpoint)
	}

	for profileIdx, profile := range profiles {
		if r.stopped() {
			break
		}

		if resuming && string(profile) != resumeProfile {
			// #nosec G115 -- Number of endpoints will never exceed int32 max
			r.progress.completedEndpoints.Add(int32(len(endpoints)))
			continue
		}

		r.progress.currentProfile.Store(string(profile))

		for epIdx, endpoint := range endpoints {
			if r.stopped() || runCtx.Err() != nil {
				break
			}

			if resuming {
				epKey := endpoint.Method + " " + endpoint.Path
				if epKey != resumeEndpoint {
					r.progress.completedEndpoints.Add(1)
					continue
				}
			}

			epStr := endpoint.Method + " " + endpoint.Path
			gen := r.newGenerator(profile, epStr)
			safeGen := r.newGenerator(swagger.ProfileRandom, epStr)
			r.applyDetectedUploadCategories(epStr, gen, safeGen)

			iterToSkip := 0
			if resuming {
				iterToSkip = resumeIteration
				resuming = false
			}

			r.fuzzEndpoint(runCtx, profileIdx, profile, epIdx, endpoint, gen, safeGen, iterToSkip)
		}
	}

	r.resultsMu.Lock()
	// The replay phases resend the requests as they were sent, weak tokens and all; whatever
	// they produce goes out through sendRequest and is masked again.
	candidates := asSent(replayCandidates(r.allResults))
	r.resultsMu.Unlock()

	// The run's detector holds the IDs harvested from the responses above.
	_ = r.detector.Load().BolaPhase(runCtx, candidates)

	diffPhase := differential.NewPhase(r)
	_ = diffPhase.Run(runCtx, candidates)

	r.openRedirectPhase(runCtx)

	r.rateLimitPhase(runCtx)

	// Wait a grace period for late OOB callbacks (a queue worker, a delayed job). Only a run whose
	// callbacks reach it has anything to wait for.
	// A DNS interaction held for its HTTP request (holdDNS) is waited for too.
	if wait := time.Duration(r.oobWait.Load()); !r.stopped() && r.oobStore.Size()+r.oobHeldCount() > 0 && r.oobReceiver.Load() && wait > 0 {
		r.announceOOBHandOver()
		logger.Info("[OOB] Waiting %s for pending OOB interactions (%d token(s) unanswered, %d DNS lookup(s) awaiting their HTTP request)...", wait, r.oobStore.Size(), r.oobHeldCount())
		select {
		case <-runCtx.Done():
		case <-time.After(wait):
		}
	}

	return nil
}

// ─── Phases ──────────────────────────────────────────────────────────────────

// baselinePhase sends one safe request per endpoint that has not yet been
// baselined, recording size and latency medians for anomaly detection.
func (r *Runner) baselinePhase(ctx context.Context) {
	r.progress.currentProfile.Store("BASELINE")
	r.Broadcast(Event{Type: EventProgress, Data: r.GetStats()})

	endpoints := r.activeEndpoints()
	var waves [][]int
	if st := r.chain.Load(); st != nil && st.plan != nil && len(st.plan.Waves) > 0 {
		waves = st.plan.Waves
	} else if len(endpoints) > 0 {
		w := make([]int, len(endpoints))
		for i := range endpoints {
			w[i] = i
		}
		waves = [][]int{w}
	}

	for _, wave := range waves {
		if r.stopped() || ctx.Err() != nil {
			break
		}
		var wg sync.WaitGroup
		for _, epIdx := range wave {
			r.waitIfPaused(ctx)
			if r.stopped() || ctx.Err() != nil {
				break
			}
			endpoint := endpoints[epIdx]
			key := fmt.Sprintf("%s %s", strings.ToUpper(endpoint.Method), endpoint.Path)
			if _, alreadyDone := r.sizeBaselines.Load(key); alreadyDone {
				r.progress.completedEndpoints.Add(1)
				continue
			}

			sac := r.prepareEndpointPool(ctx, epIdx)

			if err := r.limiter.Acquire(ctx); err != nil {
				break
			}
			wg.Add(1)

			idx, ep, sacVals := epIdx, endpoint, sac
			r.goWorker(func() {
				defer r.limiter.Release()
				defer wg.Done()

				epKey := ep.Method + " " + ep.Path
				r.progress.currentEndpoint.Store(epKey)
				r.Broadcast(Event{Type: EventProgress, Data: r.GetStats()})

				safeGen := r.newGenerator(swagger.ProfileRandom, epKey)
				built := buildSafePayload(ep, safeGen)
				r.overlayBindings(idx, &built, sacVals)
				resolvedPath := fillPathParamsFromMap(ep.Path, built.pathParams)

				result := r.executeGeneratedRequestPinned(
					ctx,
					r.config.BaseURL, resolvedPath, ep.Path, ep.Method,
					r.config.GlobalHeaders, r.config.Cookies,
					built.requestBody(),
					swagger.FuzzingProfile("BASELINE"),
					built.queryParams,
					built.headers,
					ep.ContentType, built.oobTokens, built.pinned,
				)

				r.maybeProbeUploadCategories(ctx, ep, epKey, resolvedPath, built, result.Status)

				r.logDebug("Baseline run: method=%s path=%s status=%d size=%d err=%v",
					ep.Method, ep.Path, result.Status, result.ResponseSize, result.Error)

				if result.Status >= 200 && result.Status < 300 {
					r.recordSizeBaseline(ep.Method, ep.Path, result.ResponseSize)
					r.recordTimeBaseline(ep.Method, ep.Path, result.Duration)
				}

				// A result of a run that has ended (a worker finalise gave up waiting for) is dropped
				// whole: not counted, streamed or kept.
				if !r.sendStats(statsMsg{
					result:           result,
					currentIteration: 1,
					totalIterations:  1,
					endpoint:         epKey,
					profile:          "BASELINE",
				}) {
					return
				}
				r.Broadcast(Event{Type: EventResult, Data: result})

				r.progress.completedEndpoints.Add(1)
				r.Broadcast(Event{Type: EventProgress, Data: r.GetStats()})
			})
		}
		wg.Wait()
	}
}

// RunnerContext implementation for bola.Detector
func (r *Runner) RLockConfig()   { r.configMu.RLock() }
func (r *Runner) RUnlockConfig() { r.configMu.RUnlock() }
func (r *Runner) LockConfig()    { r.configMu.Lock() }
func (r *Runner) UnlockConfig() {
	r.configMu.Unlock()
	r.updateReplacer()
}

// AuthVersion returns a monotonically increasing counter bumped whenever
// RunAuthSequence updates the runner's active credentials.
func (r *Runner) AuthVersion() uint64 {
	return r.authVersion.Load()
}

// SnapshotAuthConfig returns a thread-safe copy of the runner's active
// GlobalHeaders, Cookies, and Variables.
func (r *Runner) SnapshotAuthConfig() (map[string]string, map[string]string, map[string]any) {
	r.configMu.RLock()
	defer r.configMu.RUnlock()
	return maps.Clone(r.config.GlobalHeaders), maps.Clone(r.config.Cookies), maps.Clone(r.config.Variables)
}

func (r *Runner) LockResults()   { r.resultsMu.Lock() }
func (r *Runner) UnlockResults() { r.resultsMu.Unlock() }

func (r *Runner) LogDebug(format string, args ...any) { r.logDebug(format, args...) }
func (r *Runner) LogInfo(format string, args ...any)  { r.logInfo(format, args...) }
func (r *Runner) LogWarn(format string, args ...any)  { r.logWarn(format, args...) }
func (r *Runner) LogError(format string, args ...any) { r.logError(format, args...) }

func (r *Runner) BroadcastProgress() { r.Broadcast(Event{Type: EventProgress, Data: r.GetStats()}) }
func (r *Runner) BroadcastResult(res *swagger.FuzzResult) {
	if res != nil && res.NotSent {
		return
	}
	r.Broadcast(Event{Type: EventResult, Data: res})
}

func (r *Runner) UpdateProgressProfile(profile string) { r.progress.currentProfile.Store(profile) }
func (r *Runner) UpdateProgressEndpoint(epKey string)  { r.progress.currentEndpoint.Store(epKey) }
func (r *Runner) AddTotalEndpoints(n int32)            { r.progress.totalEndpoints.Add(n) }
func (r *Runner) AddCompletedEndpoints(n int32)        { r.progress.completedEndpoints.Add(n) }
func (r *Runner) AddTotalPlanned(n int64)              { r.progress.totalPlanned.Add(n) }

func (r *Runner) SendStat(res *swagger.FuzzResult, currentIteration, totalIterations int) {
	r.sendStats(statsMsg{
		result:           res,
		currentIteration: currentIteration,
		totalIterations:  totalIterations,
	})
}

func (r *Runner) ExecuteRequest(ctx context.Context, baseURL, resolvedPath, epPath, method string,
	globalHeaders map[string]string, globalCookies map[string]string,
	body any, profile swagger.FuzzingProfile, queryParams map[string]any,
	headers map[string]string, contentType string) *swagger.FuzzResult {
	return r.executeRequest(ctx, baseURL, resolvedPath, epPath, method, globalHeaders, globalCookies, body, profile, queryParams, headers, contentType)
}

func (r *Runner) SetLimiterTarget(concurrency int)         { r.limiter.SetTarget(concurrency) }
func (r *Runner) LimiterAcquire(ctx context.Context) error { return r.limiter.Acquire(ctx) }
func (r *Runner) LimiterRelease()                          { r.limiter.Release() }
