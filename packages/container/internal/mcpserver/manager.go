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
	"os"
	"path/filepath"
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
	MaxConcurrentScans int
	MaxBodyBytes       int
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
	RunID         string         `json:"run_id"`
	Status        string         `json:"status"`
	TargetURL     string         `json:"target_url"`
	StartedAt     int64          `json:"started_at"`
	FinishedAt    int64          `json:"finished_at,omitempty"`
	DurationMs    int64          `json:"duration_ms"`
	TotalRequests int64          `json:"total_requests"`
	TotalPlanned  int64          `json:"total_planned"`
	FindingsCount int64          `json:"findings_count"`
	ErrorMessage  string         `json:"error_message,omitempty"`
	Progress      *swagger.Progress `json:"progress,omitempty"`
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
	}

	if req.ConfigPath != "" {
		cleanPath := filepath.Clean(req.ConfigPath)
		raw, err := os.ReadFile(cleanPath) // #nosec G304 -- local operator-supplied config path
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

	if cliCfg.Settings.TimeoutMs <= 0 {
		cliCfg.Settings = swagger.DefaultSettings()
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
		cliCfg.Settings.Profiles = swagger.DefaultSettings().Profiles
	}

	// Fail-closed SSRF invariant: always override with CLI flag value.
	cliCfg.Security.AllowPrivateIPs = m.cfg.AllowPrivateIPs

	runCfg, err := config.BuildRunnerConfig(&cliCfg)
	if err != nil {
		// Sanitize error so local file contents are never echoed back.
		return nil, fmt.Errorf("failed to build scan config: %s", EvidencePreview(err.Error(), 240))
	}
	// Re-enforce fail-closed SSRF setting on built RunnerConfig.
	runCfg.Security.AllowPrivateIPs = m.cfg.AllowPrivateIPs

	runID := "run-" + uuid.NewString()
	runCfg.RunID = runID

	configSummary := BuildConfigSummaryJSON(&cliCfg, len(runCfg.Endpoints), durSec, storeExchanges, maxExchanges)
	startedAt := time.Now().UnixMilli()

	if err := m.store.CreateRun(ctx, RunRecord{
		ID:                runID,
		Status:            "running",
		TargetURL:         runCfg.BaseURL,
		StartedAt:         startedAt,
		ConfigSummaryJSON: configSummary,
		StatsJSON:         "{}",
	}); err != nil {
		return nil, fmt.Errorf("persist run: %w", err)
	}

	client := &http.Client{Timeout: time.Duration(runCfg.Settings.TimeoutMs) * time.Millisecond}
	r := runner.New(runCfg, client, m.cfg.Gate)
	if r == nil {
		_ = m.store.FinishRun(ctx, runID, "failed", time.Now().UnixMilli(), 0, 0, 0, 0, "failed to initialize runner", "{}")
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
		_ = m.store.FinishRun(ctx, runID, "stopped", time.Now().UnixMilli(), 0, 0, 0, 0, "server shutting down", "{}")
		return nil, errors.New("server is shutting down")
	}
	if len(m.active) >= m.cfg.MaxConcurrentScans {
		m.mu.Unlock()
		cancel()
		r.Close()
		_ = m.store.FinishRun(ctx, runID, "failed", time.Now().UnixMilli(), 0, 0, 0, 0, "concurrency limit reached", "{}")
		return nil, fmt.Errorf("maximum concurrent scans (%d) reached", m.cfg.MaxConcurrentScans)
	}
	m.active[runID] = scan
	m.wg.Add(1)
	m.mu.Unlock()

	extraSensitive := make(map[string]string, len(req.Headers))
	for k := range req.Headers {
		extraSensitive[k] = ""
	}

	go m.executeScan(runCtx, scan, runCfg, cls, storeExchanges, maxExchanges, extraSensitive, startedAt)

	return &ScanStartResult{
		RunID:           runID,
		Status:          "running",
		TargetURL:       runCfg.BaseURL,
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
	extraSensitive map[string]string,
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
		endedCh       = make(chan struct{})
		consumerDone  = make(chan struct{})
		seenEnd       bool
		lastStats     swagger.RunStats
		findingSeq    int
		lastFlushTime = time.Now()
	)

	persistCtx := context.WithoutCancel(runCtx)
	go func() {
		defer close(consumerDone)
		for evt := range eventsCh {
			switch evt.Type {
			case runner.EventResult:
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
						findingSeq++
						f := allFindings[i]
						fid := fmt.Sprintf("%s-f%d", scan.runID, findingSeq)
						rec := FindingRecord{
							ID:           fid,
							RunID:        scan.runID,
							RuleID:       f.RuleID,
							Severity:     string(f.Level),
							Method:       f.Method,
							Endpoint:     f.Endpoint,
							ResolvedPath: f.ResolvedPath,
							Status:       f.Status,
							DurationMs:   f.Duration,
							Source:       f.Source,
							PayloadText:  AnyToString(f.Payload),
							ResponseBody: AnyToString(f.ResponseBody),
							ErrorText:    f.Error,
							OWASP:        f.OWASPCategory,
							OWASPAPI:     f.OWASPAPICategory,
							CWE:          f.CWEIDs,
							TimestampMs:  f.Timestamp,
						}
						if err := m.store.InsertFinding(persistCtx, rec, m.cfg.MaxBodyBytes); err != nil {
							logger.Warn("[MCP] failed to persist finding: %v", err)
						}
					}
					scan.findingsCount.Store(int64(len(allFindings)))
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
					ex := ExchangeRecord{
						ID:              exID,
						RunID:           scan.runID,
						Method:          res.Method,
						Endpoint:        res.Endpoint,
						ResolvedPath:    res.ResolvedPath,
						RequestURI:      res.RequestURI,
						Profile:         string(res.Profile),
						Status:          res.Status,
						DurationMs:      res.Duration,
						PayloadSize:     res.PayloadSize,
						ResponseSize:    res.ResponseSize,
						IsAnomaly:       res.Status >= 500 || res.Status == 0 || res.Error != "" || len(res.AnalyzerFindings) > 0,
						HasFinding:      newFindings || len(res.AnalyzerFindings) > 0,
						RequestHeaders:  RedactHeaderMap(res.RequestHeaders, extraSensitive),
						ResponseHeaders: RedactHTTPHeader(res.ResponseHeaders, extraSensitive),
						PayloadText:     AnyToString(res.Payload),
						ResponseBody:    AnyToString(res.ResponseBody),
						Error:           res.Error,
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
	errMsg := ""
	if runErr != nil {
		if scan.stopRequested.Load() || errors.Is(runCtx.Err(), context.Canceled) {
			finalStatus = "stopped"
		} else {
			finalStatus = "failed"
			errMsg = EvidencePreview(runErr.Error(), 300)
		}
	} else if scan.stopRequested.Load() {
		finalStatus = "stopped"
	}

	_ = m.store.FinishRun(
		persistCtx,
		scan.runID,
		finalStatus,
		finishedAt,
		durationMs,
		finalStats.TotalRequests,
		finalStats.TotalPlanned,
		int64(len(collector.Findings())),
		errMsg,
		string(statsB),
	)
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
		RunID:         run.ID,
		Status:        run.Status,
		TargetURL:     run.TargetURL,
		StartedAt:     run.StartedAt,
		FinishedAt:    run.FinishedAt,
		DurationMs:    run.DurationMs,
		TotalRequests: run.TotalRequests,
		TotalPlanned:  run.TotalPlanned,
		FindingsCount: run.FindingsCount,
		ErrorMessage:  run.ErrorMessage,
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
			RunID:         run.ID,
			Status:        run.Status,
			TargetURL:     run.TargetURL,
			StartedAt:     run.StartedAt,
			FinishedAt:    run.FinishedAt,
			DurationMs:    run.DurationMs,
			TotalRequests: run.TotalRequests,
			TotalPlanned:  run.TotalPlanned,
			FindingsCount: run.FindingsCount,
			ErrorMessage:  run.ErrorMessage,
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
