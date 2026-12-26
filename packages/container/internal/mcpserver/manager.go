// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"swazz-engine/internal/classifier"
	"swazz-engine/internal/config"
	"swazz-engine/internal/license"
	"swazz-engine/internal/logger"
	"swazz-engine/internal/runner"
	"swazz-engine/internal/swagger"
)

const (
	defaultMaxConcurrentScans = 2
	hardMaxConcurrentScans    = 4
	defaultMaxBodyBytes       = 16384
	hardMaxBodyBytes          = 65536
	defaultMaxExchangesPerRun = 10000
	hardMaxExchangesPerRun    = 50000
	defaultMaxFindingsPerRun  = 2000
	defaultMaxStoredRuns      = 100
	defaultIterations         = 10
	maxIterations             = 100
	defaultMaxDurationSec     = 120
	minDurationSec            = 5
	maxDurationSec            = 600
	runEndDrainTimeout        = 15 * time.Second
)

// ManagerConfig configures the scan manager's security and resource bounds.
type ManagerConfig struct {
	AllowPrivateIPs    bool
	EnableWAFCheck     bool
	MaxConcurrentScans int
	MaxBodyBytes       int
	MaxStoredRuns      int
	MaxFindingsPerRun  int
	Gate               license.Gate
}

// ScanStartRequest defines the validated parameters accepted by swazz_scan_start.
// Note: allow_private_ips is intentionally absent and cannot be supplied via MCP.
type ScanStartRequest struct {
	TargetURL          string                   `json:"target_url,omitempty"`
	SwaggerURL         string                   `json:"swagger_url,omitempty"`
	ConfigPath         string                   `json:"config_path,omitempty"`
	Endpoints          []swagger.EndpointConfig `json:"endpoints,omitempty"`
	Headers            map[string]string        `json:"headers,omitempty"`
	Profiles           []string                 `json:"profiles,omitempty"`
	Iterations         int                      `json:"iterations,omitempty"`
	MaxDurationSec     int                      `json:"max_duration_sec,omitempty"`
	Concurrency        int                      `json:"concurrency,omitempty"`
	StoreExchanges     string                   `json:"store_exchanges,omitempty"`
	MaxExchangesPerRun *int                     `json:"max_exchanges_per_run,omitempty"`
}

// ScanStartResult is returned immediately when a scan is launched.
type ScanStartResult struct {
	RunID           string `json:"run_id"`
	Status          string `json:"status"`
	TargetURL       string `json:"target_url"`
	Endpoints       int    `json:"endpoints"`
	Concurrency     int    `json:"concurrency"`
	Iterations      int    `json:"iterations"`
	MaxDurationSec  int    `json:"max_duration_sec"`
	AllowPrivateIPs bool   `json:"allow_private_ips"`
}

// ScanStatusResult is returned by swazz_scan_status.
type ScanStatusResult struct {
	RunID             string            `json:"run_id"`
	Status            string            `json:"status"`
	TargetURL         string            `json:"target_url"`
	StartedAt         int64             `json:"started_at"`
	FinishedAt        int64             `json:"finished_at,omitempty"`
	DurationMs        int64             `json:"duration_ms"`
	TotalRequests     int64             `json:"total_requests"`
	TotalPlanned      int64             `json:"total_planned"`
	FindingsCount     int64             `json:"findings_count"`
	ErrorMessage      string            `json:"error_message,omitempty"`
	Incomplete        bool              `json:"incomplete,omitempty"`
	FindingsTruncated bool              `json:"findings_truncated,omitempty"`
	Progress          *swagger.Progress `json:"progress,omitempty"`
}

type activeScan struct {
	runID         string
	runner        *runner.Runner
	cancel        context.CancelFunc
	stopRequested atomic.Bool
	findingsCount atomic.Int64
	done          chan struct{}
}

// Manager coordinates concurrent fuzzing runs and persists their telemetry to Store.
type Manager struct {
	store *Store
	cfg   ManagerConfig

	mu     sync.Mutex
	active map[string]*activeScan
	closed bool
	wg     sync.WaitGroup
}

// NewManager creates a new scan Manager with normalized resource limits.
func NewManager(store *Store, cfg ManagerConfig) *Manager {
	if cfg.MaxConcurrentScans <= 0 {
		cfg.MaxConcurrentScans = defaultMaxConcurrentScans
	}
	if cfg.MaxConcurrentScans > hardMaxConcurrentScans {
		cfg.MaxConcurrentScans = hardMaxConcurrentScans
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBodyBytes
	}
	if cfg.MaxBodyBytes > hardMaxBodyBytes {
		cfg.MaxBodyBytes = hardMaxBodyBytes
	}
	if cfg.MaxStoredRuns <= 0 {
		cfg.MaxStoredRuns = defaultMaxStoredRuns
	}
	if cfg.MaxFindingsPerRun <= 0 {
		cfg.MaxFindingsPerRun = defaultMaxFindingsPerRun
	}
	if cfg.Gate == nil {
		cfg.Gate = license.NewCommunityGate()
	}
	return &Manager{
		store:  store,
		cfg:    cfg,
		active: make(map[string]*activeScan),
	}
}

// StartScan validates the request, enforces security invariants, persists the
// run row, and launches the fuzzing engine asynchronously.
func (m *Manager) StartScan(ctx context.Context, req ScanStartRequest) (*ScanStartResult, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("server is shutting down")
	}
	if len(m.active) >= m.cfg.MaxConcurrentScans {
		m.mu.Unlock()
		return nil, fmt.Errorf("maximum concurrent scans (%d) reached; wait for a scan to finish or stop one", m.cfg.MaxConcurrentScans)
	}
	m.mu.Unlock()

	storeExchanges := req.StoreExchanges
	if storeExchanges == "" {
		storeExchanges = "anomalies"
	}
	switch storeExchanges {
	case "anomalies", "findings_only", "all":
	default:
		return nil, fmt.Errorf("invalid store_exchanges %q: must be 'anomalies', 'findings_only', or 'all'", storeExchanges)
	}

	maxExchanges := defaultMaxExchangesPerRun
	if req.MaxExchangesPerRun != nil {
		maxExchanges = *req.MaxExchangesPerRun
		if maxExchanges < 0 {
			maxExchanges = 0
		}
		if maxExchanges > hardMaxExchangesPerRun {
			maxExchanges = hardMaxExchangesPerRun
		}
	}

	iterations := req.Iterations
	if iterations == 0 {
		iterations = defaultIterations
	}
	if iterations < 1 || iterations > maxIterations {
		return nil, fmt.Errorf("iterations must be between 1 and %d", maxIterations)
	}

	durSec := req.MaxDurationSec
	if durSec == 0 {
		durSec = defaultMaxDurationSec
	}
	if durSec < minDurationSec || durSec > maxDurationSec {
		return nil, fmt.Errorf("max_duration_sec must be between %d and %d", minDurationSec, maxDurationSec)
	}

	ceiling := m.cfg.Gate.ConcurrencyCeiling()
	concurrency := req.Concurrency
	if concurrency == 0 {
		concurrency = min(5, ceiling)
	}
	if concurrency < 1 || concurrency > ceiling {
		return nil, fmt.Errorf("concurrency must be between 1 and %d", ceiling)
	}

	cliCfg := config.CliConfig{
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: m.cfg.AllowPrivateIPs,
		},
		Settings: swagger.DefaultSettings(),
	}

	if req.ConfigPath != "" {
		cleanPath := filepath.Clean(req.ConfigPath)
		raw, err := config.ReadRegularFileLimited(cleanPath, config.MaxLocalSpecBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to read config_path %q: %v", filepath.Base(cleanPath), err)
		}
		stripped := swagger.StripJSONC(raw)
		if err := json.Unmarshal(stripped, &cliCfg); err != nil {
			return nil, fmt.Errorf("invalid JSON in config_path %q", filepath.Base(cleanPath))
		}
		if cliCfg.MCPServer != nil && strings.EqualFold(cliCfg.MCPServer.Type, "stdio") {
			return nil, errors.New("mcp_server with type 'stdio' is rejected in MCP mode")
		}
	}

	if req.TargetURL != "" {
		cliCfg.BaseURL = req.TargetURL
	}
	if req.SwaggerURL != "" {
		cliCfg.SwaggerURLs = []string{req.SwaggerURL}
	}
	if len(req.Endpoints) > 0 {
		cliCfg.EndpointDefinitions = append(cliCfg.EndpointDefinitions, req.Endpoints...)
	}
	if len(req.Headers) > 0 {
		if cliCfg.Headers == nil {
			cliCfg.Headers = make(map[string]string, len(req.Headers))
		}
		for k, v := range req.Headers {
			cliCfg.Headers[k] = v
		}
	}

	if err := validateMCPConfigURLs(req, &cliCfg); err != nil {
		return nil, err
	}

	scrubber := NewSecretScrubber()
	scrubber.AddFromCliConfig(&cliCfg, req.Headers)

	defaults := swagger.DefaultSettings()
	if cliCfg.Settings.TimeoutMs <= 0 {
		cliCfg.Settings.TimeoutMs = defaults.TimeoutMs
	}
	if cliCfg.Settings.MaxPayloadSizeBytes <= 0 {
		cliCfg.Settings.MaxPayloadSizeBytes = defaults.MaxPayloadSizeBytes
	}
	if cliCfg.Settings.ResponseSizeAnomalyMultiplier <= 0 {
		cliCfg.Settings.ResponseSizeAnomalyMultiplier = defaults.ResponseSizeAnomalyMultiplier
	}
	if cliCfg.Settings.TimeAnomalyThresholdMs <= 0 {
		cliCfg.Settings.TimeAnomalyThresholdMs = defaults.TimeAnomalyThresholdMs
	}
	cliCfg.Settings.IterationsPerProfile = iterations
	cliCfg.Settings.Concurrency = concurrency
	if len(req.Profiles) > 0 {
		profs := make([]swagger.FuzzingProfile, 0, len(req.Profiles))
		for _, p := range req.Profiles {
			profs = append(profs, swagger.FuzzingProfile(strings.ToUpper(strings.TrimSpace(p))))
		}
		cliCfg.Settings.Profiles = profs
	} else if len(cliCfg.Settings.Profiles) == 0 {
		cliCfg.Settings.Profiles = defaults.Profiles
	}

	// Fail-closed MCP security invariants:
	// - enforce CLI-only SSRF flag
	// - disable LLM prepass, AI gateway, smart triage, OOB callbacks, and custom proxies
	// - disable external WAF check unless explicitly opted in via --enable-waf-check
	applyMCPSecurityDefaults := func(s *swagger.Settings, sec *swagger.SecurityConfig) {
		sec.AllowPrivateIPs = m.cfg.AllowPrivateIPs
		s.UseLLMPrepass = false
		s.AIGatewayURL = ""
		s.CFAigToken = ""
		s.OOBServerURL = ""
		s.ProxyList = nil
		s.EnableSmartTriage = false
		wafEnabled := m.cfg.EnableWAFCheck
		s.EnableWAFCheck = &wafEnabled
	}
	applyMCPSecurityDefaults(&cliCfg.Settings, &cliCfg.Security)

	runCfg, err := config.BuildRunnerConfigWithOptions(ctx, &cliCfg, config.BuildOptions{
		StrictLocalFiles:  true,
		MaxLocalFileBytes: config.MaxLocalSpecBytes,
	})
	if err != nil {
		// Sanitize error so local file contents or URL credentials are never echoed back.
		return nil, fmt.Errorf("failed to build scan config: %s", EvidencePreview(scrubber.Scrub(err.Error()), 240))
	}
	// Re-enforce fail-closed MCP security settings on built RunnerConfig.
	applyMCPSecurityDefaults(&runCfg.Settings, &runCfg.Security)

	runID := "run-" + uuid.NewString()
	runCfg.RunID = runID

	sanitizedTargetURL := scrubber.Scrub(SanitizeURL(runCfg.BaseURL))
	configSummary := scrubber.Scrub(BuildConfigSummaryJSON(&cliCfg, len(runCfg.Endpoints), durSec, storeExchanges, maxExchanges))
	startedAt := time.Now().UnixMilli()

	if err := m.store.CreateRun(ctx, RunRecord{
		ID:                runID,
		Status:            "running",
		TargetURL:         sanitizedTargetURL,
		StartedAt:         startedAt,
		ConfigSummaryJSON: configSummary,
		StatsJSON:         "{}",
	}); err != nil {
		return nil, fmt.Errorf("persist run: %w", err)
	}

	client := &http.Client{Timeout: time.Duration(runCfg.Settings.TimeoutMs) * time.Millisecond}
	r := runner.New(runCfg, client, m.cfg.Gate)
	if r == nil {
		_ = m.store.FinishRun(ctx, runID, "failed", time.Now().UnixMilli(), 0, 0, 0, 0, "failed to initialize runner", "{}", false, false)
		return nil, errors.New("failed to initialize runner")
	}

	clsRules := buildClassifierRules(runCfg.Rules)
	cls := classifier.New(clsRules)

	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(durSec)*time.Second)
	scan := &activeScan{
		runID:  runID,
		runner: r,
		cancel: cancel,
		done:   make(chan struct{}),
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cancel()
		r.Close()
		_ = m.store.FinishRun(ctx, runID, "stopped", time.Now().UnixMilli(), 0, 0, 0, 0, "server shutting down", "{}", true, false)
		return nil, errors.New("server is shutting down")
	}
	if len(m.active) >= m.cfg.MaxConcurrentScans {
		m.mu.Unlock()
		cancel()
		r.Close()
		_ = m.store.FinishRun(ctx, runID, "failed", time.Now().UnixMilli(), 0, 0, 0, 0, "concurrency limit reached", "{}", true, false)
		return nil, fmt.Errorf("maximum concurrent scans (%d) reached", m.cfg.MaxConcurrentScans)
	}
	m.active[runID] = scan
	m.wg.Add(1)
	m.mu.Unlock()

	go m.executeScan(runCtx, scan, runCfg, cls, storeExchanges, maxExchanges, scrubber, startedAt)

	return &ScanStartResult{
		RunID:           runID,
		Status:          "running",
		TargetURL:       sanitizedTargetURL,
		Endpoints:       len(runCfg.Endpoints),
		Concurrency:     concurrency,
		Iterations:      iterations,
		MaxDurationSec:  durSec,
		AllowPrivateIPs: m.cfg.AllowPrivateIPs,
	}, nil
}

func (m *Manager) executeScan(
	runCtx context.Context,
	scan *activeScan,
	runCfg *swagger.Config,
	cls *classifier.Classifier,
	storeExchanges string,
	maxExchanges int,
	scrubber *SecretScrubber,
	startedAt int64,
) {
	defer m.wg.Done()
	defer close(scan.done)
	defer scan.cancel()
	defer func() {
		m.mu.Lock()
		delete(m.active, scan.runID)
		m.mu.Unlock()
	}()
	defer scan.runner.Close()

	// Stop runner when context deadline or cancellation fires.
	stopWatcherDone := make(chan struct{})
	go func() {
		select {
		case <-runCtx.Done():
			scan.runner.Stop()
		case <-stopWatcherDone:
		}
	}()
	defer close(stopWatcherDone)

	collector := cls.NewCollector()
	eventsCh := scan.runner.Subscribe()

	var (
		endedCh           = make(chan struct{})
		consumerDone      = make(chan struct{})
		seenEnd           bool
		lastStats         swagger.RunStats
		findingSeq        int
		findingsTruncated atomic.Bool
		lastFlushTime     = time.Now()
	)

	persistCtx := context.WithoutCancel(runCtx)
	var lastAuthVersion atomic.Uint64
	syncScrubber := func() {
		v := scan.runner.AuthVersion()
		if v != lastAuthVersion.Load() {
			lastAuthVersion.Store(v)
			h, c, vars := scan.runner.SnapshotAuthConfig()
			scrubber.UpdateFromAuthSnapshot(h, c, vars)
		}
	}
	go func() {
		defer close(consumerDone)
		for evt := range eventsCh {
			switch evt.Type {
			case runner.EventResult:
				syncScrubber()
				res, ok := evt.Data.(*swagger.FuzzResult)
				if !ok || res == nil {
					continue
				}
				prevFindings := len(collector.Findings())
				collector.Add(res)
				allFindings := collector.Findings()
				newFindings := len(allFindings) > prevFindings
				if newFindings {
					for i := prevFindings; i < len(allFindings); i++ {
						if findingSeq >= m.cfg.MaxFindingsPerRun {
							findingsTruncated.Store(true)
							break
						}
						findingSeq++
						f := allFindings[i]
						fid := fmt.Sprintf("%s-f%d", scan.runID, findingSeq)
						rec := FindingRecord{
							ID:           fid,
							RunID:        scan.runID,
							RuleID:       f.RuleID,
							Severity:     string(f.Level),
							Method:       f.Method,
							Endpoint:     scrubber.Scrub(f.Endpoint),
							ResolvedPath: scrubber.Scrub(f.ResolvedPath),
							Status:       f.Status,
							DurationMs:   f.Duration,
							Source:       f.Source,
							PayloadText:  scrubber.Scrub(AnyToString(f.Payload)),
							ResponseBody: scrubber.Scrub(AnyToString(f.ResponseBody)),
							ErrorText:    scrubber.Scrub(f.Error),
							OWASP:        f.OWASPCategory,
							OWASPAPI:     f.OWASPAPICategory,
							CWE:          f.CWEIDs,
							TimestampMs:  f.Timestamp,
						}
						if err := m.store.InsertFinding(persistCtx, rec, m.cfg.MaxBodyBytes); err != nil {
							logger.Warn("[MCP] failed to persist finding: %v", err)
						}
					}
					scan.findingsCount.Store(int64(findingSeq))
				}

				shouldStore := false
				switch storeExchanges {
				case "all":
					shouldStore = true
				case "findings_only":
					shouldStore = newFindings || len(res.AnalyzerFindings) > 0
				case "anomalies":
					shouldStore = newFindings || len(res.AnalyzerFindings) > 0 || res.Status >= 500 || res.Status == 0 || res.Error != ""
				}
				if shouldStore {
					exID := res.ID
					if exID == "" {
						exID = uuid.NewString()
					}
					extraHeaders := scrubber.ExtraHeaders()
					reqHeaders := RedactHeaderMap(res.RequestHeaders, extraHeaders)
					for k, v := range reqHeaders {
						reqHeaders[k] = scrubber.Scrub(v)
					}
					respHeaders := RedactHTTPHeader(res.ResponseHeaders, extraHeaders)
					for k, v := range respHeaders {
						respHeaders[k] = scrubber.Scrub(v)
					}
					ex := ExchangeRecord{
						ID:              exID,
						RunID:           scan.runID,
						Method:          res.Method,
						Endpoint:        scrubber.Scrub(res.Endpoint),
						ResolvedPath:    scrubber.Scrub(res.ResolvedPath),
						RequestURI:      scrubber.Scrub(res.RequestURI),
						Profile:         string(res.Profile),
						Status:          res.Status,
						DurationMs:      res.Duration,
						PayloadSize:     res.PayloadSize,
						ResponseSize:    res.ResponseSize,
						IsAnomaly:       res.Status >= 500 || res.Status == 0 || res.Error != "" || len(res.AnalyzerFindings) > 0,
						HasFinding:      newFindings || len(res.AnalyzerFindings) > 0,
						RequestHeaders:  reqHeaders,
						ResponseHeaders: respHeaders,
						PayloadText:     scrubber.Scrub(AnyToString(res.Payload)),
						ResponseBody:    scrubber.Scrub(AnyToString(res.ResponseBody)),
						Error:           scrubber.Scrub(res.Error),
						TimestampMs:     res.Timestamp,
					}
					if err := m.store.InsertExchange(persistCtx, ex, maxExchanges, m.cfg.MaxBodyBytes); err != nil {
						logger.Warn("[MCP] failed to persist exchange: %v", err)
					}
				}
			case runner.EventProgress:
				if st, ok := evt.Data.(swagger.RunStats); ok {
					lastStats = st
					if time.Since(lastFlushTime) >= 500*time.Millisecond {
						lastFlushTime = time.Now()
						statsB, _ := json.Marshal(st)
						_ = m.store.UpdateRunProgress(persistCtx, scan.runID, st.TotalRequests, st.TotalPlanned, scan.findingsCount.Load(), st.TotalDurationMs, string(statsB))
					}
				}
			case runner.EventComplete, runner.EventError:
				if !seenEnd {
					seenEnd = true
					close(endedCh)
				}
			}
		}
	}()

	var runErr error
	if len(runCfg.AuthSequence) > 0 {
		if err := scan.runner.RunAuthSequence(runCtx); err != nil {
			runErr = fmt.Errorf("authentication failed: %w", err)
		} else {
			syncScrubber()
		}
	}
	if runErr == nil {
		if err := scan.runner.Start(runCtx); err != nil {
			runErr = err
		}
	}

	// Wait briefly for trailing events to drain before unsubscribing.
	if runErr == nil {
		select {
		case <-endedCh:
		case <-time.After(runEndDrainTimeout):
		}
	}
	scan.runner.Unsubscribe(eventsCh)
	<-consumerDone
	syncScrubber()

	finalStats := scan.runner.GetStats()
	if finalStats.TotalRequests == 0 && lastStats.TotalRequests > 0 {
		finalStats = lastStats
	}
	statsB, _ := json.Marshal(finalStats)

	finishedAt := time.Now().UnixMilli()
	durationMs := finalStats.TotalDurationMs
	if durationMs == 0 {
		durationMs = finishedAt - startedAt
	}

	finalStatus := "completed"
	incomplete := false
	errMsg := ""
	switch {
	case scan.stopRequested.Load():
		finalStatus = "stopped"
		incomplete = true
	case errors.Is(runCtx.Err(), context.DeadlineExceeded):
		finalStatus = "timed_out"
		incomplete = true
		errMsg = "scan reached max_duration_sec timeout"
	case runErr != nil:
		if errors.Is(runCtx.Err(), context.Canceled) {
			finalStatus = "stopped"
			incomplete = true
		} else {
			finalStatus = "failed"
			incomplete = true
			errMsg = EvidencePreview(scrubber.Scrub(runErr.Error()), 300)
		}
	}

	_ = m.store.FinishRun(
		persistCtx,
		scan.runID,
		finalStatus,
		finishedAt,
		durationMs,
		finalStats.TotalRequests,
		finalStats.TotalPlanned,
		scan.findingsCount.Load(),
		errMsg,
		string(statsB),
		incomplete,
		findingsTruncated.Load(),
	)
	_ = m.store.PruneOldRuns(persistCtx, m.cfg.MaxStoredRuns)
}

// GetStatus returns live status for an active scan or persisted status from SQLite.
func (m *Manager) GetStatus(ctx context.Context, runID string) (*ScanStatusResult, error) {
	m.mu.Lock()
	scan, isActive := m.active[runID]
	m.mu.Unlock()

	run, err := m.store.GetRun(ctx, runID)
	if err != nil {
		return nil, err
	}

	res := &ScanStatusResult{
		RunID:             run.ID,
		Status:            run.Status,
		TargetURL:         run.TargetURL,
		StartedAt:         run.StartedAt,
		FinishedAt:        run.FinishedAt,
		DurationMs:        run.DurationMs,
		TotalRequests:     run.TotalRequests,
		TotalPlanned:      run.TotalPlanned,
		FindingsCount:     run.FindingsCount,
		ErrorMessage:      run.ErrorMessage,
		Incomplete:        run.Incomplete,
		FindingsTruncated: run.FindingsTruncated,
	}

	if isActive && scan != nil {
		st := scan.runner.GetStats()
		res.TotalRequests = st.TotalRequests
		res.TotalPlanned = st.TotalPlanned
		res.DurationMs = st.TotalDurationMs
		res.FindingsCount = scan.findingsCount.Load()
		prog := st.Progress
		res.Progress = &prog
	}
	return res, nil
}

// StopScan requests graceful cancellation of a running scan.
func (m *Manager) StopScan(ctx context.Context, runID string) (*ScanStatusResult, error) {
	m.mu.Lock()
	scan, isActive := m.active[runID]
	m.mu.Unlock()

	if !isActive {
		run, err := m.store.GetRun(ctx, runID)
		if err != nil {
			return nil, err
		}
		return &ScanStatusResult{
			RunID:             run.ID,
			Status:            run.Status,
			TargetURL:         run.TargetURL,
			StartedAt:         run.StartedAt,
			FinishedAt:        run.FinishedAt,
			DurationMs:        run.DurationMs,
			TotalRequests:     run.TotalRequests,
			TotalPlanned:      run.TotalPlanned,
			FindingsCount:     run.FindingsCount,
			ErrorMessage:      run.ErrorMessage,
			Incomplete:        run.Incomplete,
			FindingsTruncated: run.FindingsTruncated,
		}, nil
	}

	scan.stopRequested.Store(true)
	scan.runner.Stop()
	scan.cancel()

	select {
	case <-scan.done:
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
	}

	return m.GetStatus(ctx, runID)
}

// Shutdown stops all active scans and waits for their goroutines to exit.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	scans := make([]*activeScan, 0, len(m.active))
	for _, s := range m.active {
		scans = append(scans, s)
	}
	m.mu.Unlock()

	for _, s := range scans {
		s.stopRequested.Store(true)
		s.runner.Stop()
		s.cancel()
	}

	allDone := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(allDone)
	}()

	select {
	case <-allDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func isURLCandidate(s string) bool {
	if strings.Contains(s, "://") {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(s))
	for _, prefix := range []string{"http://", "https://", "ws://", "wss://", "grpc://", "grpcs://"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func validateMCPURL(raw, fieldName string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL in %s", fieldName)
	}
	if u.Host != "" {
		if p := u.Port(); p != "" {
			portNum, convErr := strconv.Atoi(p)
			if convErr != nil || portNum < 1 || portNum > 65535 {
				return fmt.Errorf("invalid URL in %s", fieldName)
			}
		}
	}
	return nil
}

func validateMCPConfigURLs(req ScanStartRequest, cliCfg *config.CliConfig) error {
	if req.TargetURL != "" {
		if err := validateMCPURL(req.TargetURL, "target_url"); err != nil {
			return err
		}
	}
	if cliCfg.BaseURL != "" {
		if err := validateMCPURL(cliCfg.BaseURL, "base_url"); err != nil {
			return err
		}
	}
	if req.SwaggerURL != "" && isURLCandidate(req.SwaggerURL) {
		if err := validateMCPURL(req.SwaggerURL, "swagger_url"); err != nil {
			return err
		}
	}
	for _, u := range cliCfg.SwaggerURLs {
		if u != "" && isURLCandidate(u) {
			if err := validateMCPURL(u, "swagger_urls"); err != nil {
				return err
			}
		}
	}
	for _, u := range cliCfg.SwaggerURLsAlias {
		if u != "" && isURLCandidate(u) {
			if err := validateMCPURL(u, "_swagger_urls"); err != nil {
				return err
			}
		}
	}
	for _, step := range cliCfg.AuthSequence {
		if step.URL != "" {
			if err := validateMCPURL(step.URL, "auth_sequence.url"); err != nil {
				return err
			}
		}
	}
	for _, ident := range cliCfg.AuthIdentities {
		for _, step := range ident.AuthSequence {
			if step.URL != "" {
				if err := validateMCPURL(step.URL, "auth_identities.auth_sequence.url"); err != nil {
					return err
				}
			}
		}
	}
	if cliCfg.MCPServer != nil && cliCfg.MCPServer.URL != "" {
		if err := validateMCPURL(cliCfg.MCPServer.URL, "mcp_server.url"); err != nil {
			return err
		}
	}
	return nil
}

func buildClassifierRules(r *swagger.RulesConfig) *classifier.RulesConfig {
	if r == nil {
		return &classifier.RulesConfig{}
	}
	clsRules := &classifier.RulesConfig{
		Ignore:      r.Ignore,
		IgnoreRules: r.IgnoreRules,
	}
	if len(r.Severity) > 0 {
		clsRules.Severity = make(map[string]classifier.Severity, len(r.Severity))
		for k, v := range r.Severity {
			clsRules.Severity[k] = classifier.Severity(v)
		}
	}
	if len(r.Defaults) > 0 {
		clsRules.Defaults = make(map[string]classifier.Severity, len(r.Defaults))
		for k, v := range r.Defaults {
			clsRules.Defaults[k] = classifier.Severity(v)
		}
	}
	return clsRules
}
