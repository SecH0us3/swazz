// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// ErrNotFound is returned when a requested run, finding, or exchange does not exist.
var ErrNotFound = errors.New("not found")

// Store persists MCP scan runs, classified findings, and HTTP/protocol exchanges in SQLite.
type Store struct {
	db        *sql.DB
	dbPath    string
	exCountMu sync.Mutex
	exCounts  map[string]int
}

// DefaultDBPath returns ~/.swazz/mcp-runs.db.
func DefaultDBPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".swazz", "mcp-runs.db"), nil
}

// OpenStore opens or creates a SQLite database at dbPath (or ":memory:" for tests),
// enforcing safe directory/file permissions and SQLite pragmas.
func OpenStore(dbPath string) (*Store, error) {
	if dbPath == "" {
		var err error
		dbPath, err = DefaultDBPath()
		if err != nil {
			return nil, err
		}
	}

	isMemory := dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:")
	dsn := dbPath
	if !isMemory {
		cleanPath := filepath.Clean(dbPath)
		dir := filepath.Dir(cleanPath)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
		if info, err := os.Lstat(cleanPath); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("refusing to open symlink database path: %s", cleanPath)
			}
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("refusing to open non-regular database path: %s", cleanPath)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			f, createErr := os.OpenFile(cleanPath, os.O_CREATE|os.O_RDWR, 0600) // #nosec G304 -- validated non-symlink local DB path
			if createErr != nil {
				return nil, fmt.Errorf("create database file: %w", createErr)
			}
			_ = f.Close()
		} else {
			return nil, fmt.Errorf("stat database path: %w", err)
		}
		dbPath = cleanPath
		dsn = cleanPath
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	if !isMemory {
		if err := os.Chmod(dbPath, 0600); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("chmod database file: %w", err)
		}
	}

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply sqlite pragma %q: %w", p, err)
		}
	}

	s := &Store{
		db:       db,
		dbPath:   dbPath,
		exCounts: make(map[string]int),
	}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate sqlite schema: %w", err)
	}
	if err := s.ReconcileStaleRuns(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("reconcile stale runs: %w", err)
	}
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS runs (
	id TEXT PRIMARY KEY,
	status TEXT NOT NULL,
	target_url TEXT NOT NULL,
	started_at INTEGER NOT NULL,
	finished_at INTEGER NOT NULL DEFAULT 0,
	duration_ms INTEGER NOT NULL DEFAULT 0,
	total_requests INTEGER NOT NULL DEFAULT 0,
	total_planned INTEGER NOT NULL DEFAULT 0,
	findings_count INTEGER NOT NULL DEFAULT 0,
	error_message TEXT NOT NULL DEFAULT '',
	config_summary_json TEXT NOT NULL DEFAULT '{}',
	stats_json TEXT NOT NULL DEFAULT '{}',
	incomplete INTEGER NOT NULL DEFAULT 0,
	findings_truncated INTEGER NOT NULL DEFAULT 0,
	owner_pid INTEGER NOT NULL DEFAULT 0,
	lease_expires_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
	rule_id TEXT NOT NULL,
	severity TEXT NOT NULL,
	method TEXT NOT NULL,
	endpoint TEXT NOT NULL,
	resolved_path TEXT NOT NULL,
	status INTEGER NOT NULL,
	duration_ms INTEGER NOT NULL,
	source TEXT NOT NULL,
	evidence_preview TEXT NOT NULL,
	payload_text TEXT NOT NULL DEFAULT '',
	response_body TEXT NOT NULL DEFAULT '',
	error_text TEXT NOT NULL DEFAULT '',
	owasp_json TEXT NOT NULL DEFAULT '[]',
	owasp_api_json TEXT NOT NULL DEFAULT '[]',
	cwe_json TEXT NOT NULL DEFAULT '[]',
	timestamp_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_run_id ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_run_sev ON findings(run_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_run_rule ON findings(run_id, rule_id);

CREATE TABLE IF NOT EXISTS exchanges (
	id TEXT PRIMARY KEY,
	run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
	method TEXT NOT NULL,
	endpoint TEXT NOT NULL,
	resolved_path TEXT NOT NULL,
	request_uri TEXT NOT NULL DEFAULT '',
	profile TEXT NOT NULL DEFAULT '',
	status INTEGER NOT NULL,
	duration_ms INTEGER NOT NULL,
	payload_size INTEGER NOT NULL DEFAULT 0,
	response_size INTEGER NOT NULL DEFAULT 0,
	is_anomaly INTEGER NOT NULL DEFAULT 0,
	has_finding INTEGER NOT NULL DEFAULT 0,
	request_headers_json TEXT NOT NULL DEFAULT '{}',
	response_headers_json TEXT NOT NULL DEFAULT '{}',
	payload_text TEXT NOT NULL DEFAULT '',
	response_body TEXT NOT NULL DEFAULT '',
	error_text TEXT NOT NULL DEFAULT '',
	timestamp_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_exchanges_run_id ON exchanges(run_id);
CREATE INDEX IF NOT EXISTS idx_exchanges_run_status ON exchanges(run_id, status);
CREATE INDEX IF NOT EXISTS idx_exchanges_run_ep ON exchanges(run_id, endpoint);
`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	alterCols := []string{
		`ALTER TABLE runs ADD COLUMN incomplete INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE runs ADD COLUMN findings_truncated INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE runs ADD COLUMN owner_pid INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE runs ADD COLUMN lease_expires_at INTEGER NOT NULL DEFAULT 0`,
	}
	for _, stmt := range alterCols {
		if _, err := s.db.Exec(stmt); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return err
		}
	}
	return nil
}

// RunRecord represents a persisted scan run.
type RunRecord struct {
	ID                string `json:"id"`
	Status            string `json:"status"`
	TargetURL         string `json:"target_url"`
	StartedAt         int64  `json:"started_at"`
	FinishedAt        int64  `json:"finished_at,omitempty"`
	DurationMs        int64  `json:"duration_ms"`
	TotalRequests     int64  `json:"total_requests"`
	TotalPlanned      int64  `json:"total_planned"`
	FindingsCount     int64  `json:"findings_count"`
	ErrorMessage      string `json:"error_message,omitempty"`
	ConfigSummaryJSON string `json:"config_summary_json,omitempty"`
	StatsJSON         string `json:"stats_json,omitempty"`
	Incomplete        bool   `json:"incomplete,omitempty"`
	FindingsTruncated bool   `json:"findings_truncated,omitempty"`
	OwnerPID          int    `json:"-"`
	LeaseExpiresAt    int64  `json:"-"`
}

// FindingRecord represents a stored finding before detail projection.
type FindingRecord struct {
	ID              string   `json:"id"`
	RunID           string   `json:"run_id"`
	RuleID          string   `json:"rule_id"`
	Severity        string   `json:"severity"`
	Method          string   `json:"method"`
	Endpoint        string   `json:"endpoint"`
	ResolvedPath    string   `json:"resolved_path"`
	Status          int      `json:"status"`
	DurationMs      int64    `json:"duration_ms"`
	Source          string   `json:"source"`
	EvidencePreview string   `json:"evidence_preview"`
	PayloadText     string   `json:"-"`
	ResponseBody    string   `json:"-"`
	ErrorText       string   `json:"-"`
	OWASP           []string `json:"owasp,omitempty"`
	OWASPAPI        []string `json:"owasp_api,omitempty"`
	CWE             []string `json:"cwe,omitempty"`
	TimestampMs     int64    `json:"timestamp_ms"`
}

// FindingDetail is returned by swazz_finding_get with untrusted-data framing and body caps.
type FindingDetail struct {
	FindingRecord
	Payload             string `json:"payload"`
	PayloadTruncated    bool   `json:"payload_truncated,omitempty"`
	ResponseBody        string `json:"response_body"`
	ResponseTruncated   bool   `json:"response_truncated,omitempty"`
	Evidence            string `json:"evidence,omitempty"`
	UntrustedTargetData bool   `json:"untrusted_target_data"`
	SecurityNotice      string `json:"security_notice"`
}

// ExchangeRecord represents a stored exchange before detail projection.
type ExchangeRecord struct {
	ID              string            `json:"id"`
	RunID           string            `json:"run_id"`
	Method          string            `json:"method"`
	Endpoint        string            `json:"endpoint"`
	ResolvedPath    string            `json:"resolved_path"`
	RequestURI      string            `json:"request_uri,omitempty"`
	Profile         string            `json:"profile,omitempty"`
	Status          int               `json:"status"`
	DurationMs      int64             `json:"duration_ms"`
	PayloadSize     int               `json:"payload_size"`
	ResponseSize    int64             `json:"response_size"`
	IsAnomaly       bool              `json:"is_anomaly"`
	HasFinding      bool              `json:"has_finding"`
	PayloadPreview  string            `json:"payload_preview,omitempty"`
	ResponsePreview string            `json:"response_preview,omitempty"`
	Error           string            `json:"error,omitempty"`
	TimestampMs     int64             `json:"timestamp_ms"`
	RequestHeaders  map[string]string `json:"-"`
	ResponseHeaders map[string]string `json:"-"`
	PayloadText     string            `json:"-"`
	ResponseBody    string            `json:"-"`
}

// ExchangeDetail is returned by swazz_exchange_get with untrusted-data framing and body caps.
type ExchangeDetail struct {
	ExchangeRecord
	RequestHeaders      map[string]string `json:"request_headers"`
	ResponseHeaders     map[string]string `json:"response_headers"`
	Payload             string            `json:"payload"`
	PayloadTruncated    bool              `json:"payload_truncated,omitempty"`
	ResponseBody        string            `json:"response_body"`
	ResponseTruncated   bool              `json:"response_truncated,omitempty"`
	UntrustedTargetData bool              `json:"untrusted_target_data"`
	SecurityNotice      string            `json:"security_notice"`
}

// CreateRun inserts a new run row.
func (s *Store) CreateRun(ctx context.Context, r RunRecord) error {
	ownerPID := r.OwnerPID
	if ownerPID == 0 {
		ownerPID = os.Getpid()
	}
	leaseExp := r.LeaseExpiresAt
	if leaseExp == 0 && r.Status == "running" {
		leaseExp = time.Now().Add(60 * time.Second).UnixMilli()
	}
	incomplete := 0
	if r.Incomplete {
		incomplete = 1
	}
	findingsTruncated := 0
	if r.FindingsTruncated {
		findingsTruncated = 1
	}
	const q = `
INSERT INTO runs (id, status, target_url, started_at, finished_at, duration_ms, total_requests, total_planned, findings_count, error_message, config_summary_json, stats_json, incomplete, findings_truncated, owner_pid, lease_expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.ExecContext(ctx, q,
		r.ID, r.Status, r.TargetURL, r.StartedAt, r.FinishedAt, r.DurationMs,
		r.TotalRequests, r.TotalPlanned, r.FindingsCount, r.ErrorMessage,
		r.ConfigSummaryJSON, r.StatsJSON, incomplete, findingsTruncated, ownerPID, leaseExp,
	)
	return err
}

// UpdateRunProgress updates live counters and refreshes the run lease.
func (s *Store) UpdateRunProgress(ctx context.Context, runID string, totalReq, totalPlanned, findingsCount, durationMs int64, statsJSON string) error {
	leaseExp := time.Now().Add(60 * time.Second).UnixMilli()
	const q = `
UPDATE runs
SET total_requests = ?, total_planned = ?, findings_count = ?, duration_ms = ?, stats_json = ?, lease_expires_at = ?
WHERE id = ?`
	_, err := s.db.ExecContext(ctx, q, totalReq, totalPlanned, findingsCount, durationMs, statsJSON, leaseExp, runID)
	return err
}

// FinishRun marks a run as completed, stopped, timed_out, or failed.
func (s *Store) FinishRun(ctx context.Context, runID, status string, finishedAt, durationMs, totalReq, totalPlanned, findingsCount int64, errMsg, statsJSON string, incomplete, findingsTruncated bool) error {
	incInt := 0
	if incomplete {
		incInt = 1
	}
	ftInt := 0
	if findingsTruncated {
		ftInt = 1
	}
	const q = `
UPDATE runs
SET status = ?, finished_at = ?, duration_ms = ?, total_requests = ?, total_planned = ?, findings_count = ?, error_message = ?, stats_json = ?, incomplete = ?, findings_truncated = ?, lease_expires_at = 0
WHERE id = ?`
	_, err := s.db.ExecContext(ctx, q, status, finishedAt, durationMs, totalReq, totalPlanned, findingsCount, errMsg, statsJSON, incInt, ftInt, runID)
	return err
}

// ReconcileStaleRuns marks orphaned 'running' rows from dead processes or expired leases as stopped.
func (s *Store) ReconcileStaleRuns(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, owner_pid, lease_expires_at FROM runs WHERE status = 'running'`)
	if err != nil {
		return err
	}
	type staleRow struct {
		id  string
		pid int
		exp int64
	}
	var candidates []staleRow
	for rows.Next() {
		var r staleRow
		if scanErr := rows.Scan(&r.id, &r.pid, &r.exp); scanErr != nil {
			_ = rows.Close()
			return scanErr
		}
		candidates = append(candidates, r)
	}
	if closeErr := rows.Err(); closeErr != nil {
		_ = rows.Close()
		return closeErr
	}
	_ = rows.Close()

	nowMs := time.Now().UnixMilli()
	selfPID := os.Getpid()
	for _, c := range candidates {
		stale := c.pid <= 0 || c.pid == selfPID || !isProcessAlive(c.pid) || (c.exp > 0 && c.exp < nowMs)
		if !stale {
			continue
		}
		if _, err := s.db.ExecContext(ctx,
			`UPDATE runs SET status = 'stopped', incomplete = 1, finished_at = ?, error_message = 'interrupted by process termination', lease_expires_at = 0 WHERE id = ? AND status = 'running'`,
			nowMs, c.id,
		); err != nil {
			return err
		}
	}
	return nil
}

// PruneOldRuns deletes the oldest non-running runs beyond maxStoredRuns.
func (s *Store) PruneOldRuns(ctx context.Context, maxStoredRuns int) error {
	if maxStoredRuns <= 0 {
		return nil
	}
	const q = `
DELETE FROM runs
WHERE status != 'running'
  AND id NOT IN (SELECT id FROM runs ORDER BY started_at DESC LIMIT ?)`
	_, err := s.db.ExecContext(ctx, q, maxStoredRuns)
	return err
}

// InsertFinding persists a finding row.
func (s *Store) InsertFinding(ctx context.Context, f FindingRecord, maxBodyBytes int) error {
	owaspB, _ := json.Marshal(f.OWASP)
	owaspAPIB, _ := json.Marshal(f.OWASPAPI)
	cweB, _ := json.Marshal(f.CWE)

	method, _ := SanitizeUntrustedText(f.Method, 32)
	endpoint, _ := SanitizeUntrustedText(f.Endpoint, 512)
	resolvedPath, _ := SanitizeUntrustedText(f.ResolvedPath, 1024)
	payloadText, _ := SanitizeUntrustedText(f.PayloadText, maxBodyBytes)
	respBody, _ := SanitizeUntrustedText(f.ResponseBody, maxBodyBytes)
	errText, _ := SanitizeUntrustedText(f.ErrorText, maxBodyBytes)
	preview := f.EvidencePreview
	if preview == "" {
		preview = EvidencePreview(f.ErrorText, DefaultEvidencePreviewRunes)
	} else {
		preview = EvidencePreview(preview, DefaultEvidencePreviewRunes)
	}

	const q = `
INSERT OR IGNORE INTO findings (
	id, run_id, rule_id, severity, method, endpoint, resolved_path, status, duration_ms,
	source, evidence_preview, payload_text, response_body, error_text,
	owasp_json, owasp_api_json, cwe_json, timestamp_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.ExecContext(ctx, q,
		f.ID, f.RunID, f.RuleID, f.Severity, method, endpoint, resolvedPath,
		f.Status, f.DurationMs, f.Source, preview, payloadText, respBody, errText,
		string(owaspB), string(owaspAPIB), string(cweB), f.TimestampMs,
	)
	return err
}

// InsertExchange persists an exchange row if the run has fewer than maxExchanges stored.
func (s *Store) InsertExchange(ctx context.Context, ex ExchangeRecord, maxExchanges, maxBodyBytes int) error {
	if maxExchanges <= 0 {
		return nil
	}

	s.exCountMu.Lock()
	count, ok := s.exCounts[ex.RunID]
	if !ok {
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM exchanges WHERE run_id = ?`, ex.RunID).Scan(&count); err != nil {
			s.exCountMu.Unlock()
			return err
		}
		s.exCounts[ex.RunID] = count
	}
	if count >= maxExchanges {
		s.exCountMu.Unlock()
		return nil
	}
	s.exCounts[ex.RunID] = count + 1
	s.exCountMu.Unlock()

	method, _ := SanitizeUntrustedText(ex.Method, 32)
	endpoint, _ := SanitizeUntrustedText(ex.Endpoint, 512)
	resolvedPath, _ := SanitizeUntrustedText(ex.ResolvedPath, 1024)
	reqURI, _ := SanitizeUntrustedText(SanitizeURL(ex.RequestURI), 2048)

	reqHdrB, _ := json.Marshal(ex.RequestHeaders)
	respHdrB, _ := json.Marshal(ex.ResponseHeaders)
	payloadText, _ := SanitizeUntrustedText(ex.PayloadText, maxBodyBytes)
	respBody, _ := SanitizeUntrustedText(ex.ResponseBody, maxBodyBytes)
	errText, _ := SanitizeUntrustedText(ex.Error, 2048)

	isAnomaly := 0
	if ex.IsAnomaly {
		isAnomaly = 1
	}
	hasFinding := 0
	if ex.HasFinding {
		hasFinding = 1
	}

	const q = `
INSERT OR IGNORE INTO exchanges (
	id, run_id, method, endpoint, resolved_path, request_uri, profile, status, duration_ms,
	payload_size, response_size, is_anomaly, has_finding, request_headers_json,
	response_headers_json, payload_text, response_body, error_text, timestamp_ms
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	_, err := s.db.ExecContext(ctx, q,
		ex.ID, ex.RunID, method, endpoint, resolvedPath, reqURI, ex.Profile,
		ex.Status, ex.DurationMs, ex.PayloadSize, ex.ResponseSize, isAnomaly, hasFinding,
		string(reqHdrB), string(respHdrB), payloadText, respBody, errText, ex.TimestampMs,
	)
	return err
}

// GetRun fetches a single run by ID.
func (s *Store) GetRun(ctx context.Context, runID string) (*RunRecord, error) {
	const q = `
SELECT id, status, target_url, started_at, finished_at, duration_ms, total_requests, total_planned, findings_count, error_message, config_summary_json, stats_json, incomplete, findings_truncated
FROM runs WHERE id = ?`
	var r RunRecord
	var incInt, ftInt int
	err := s.db.QueryRowContext(ctx, q, runID).Scan(
		&r.ID, &r.Status, &r.TargetURL, &r.StartedAt, &r.FinishedAt, &r.DurationMs,
		&r.TotalRequests, &r.TotalPlanned, &r.FindingsCount, &r.ErrorMessage,
		&r.ConfigSummaryJSON, &r.StatsJSON, &incInt, &ftInt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Incomplete = incInt != 0
	r.FindingsTruncated = ftInt != 0
	return &r, nil
}

// ListRuns returns runs ordered newest-first with optional status filter.
func (s *Store) ListRuns(ctx context.Context, status string, limit, offset int) ([]RunRecord, int, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	var countQ string
	var countArgs []any
	if status != "" {
		countQ = `SELECT COUNT(*) FROM runs WHERE status = ?`
		countArgs = append(countArgs, status)
	} else {
		countQ = `SELECT COUNT(*) FROM runs`
	}
	if err := s.db.QueryRowContext(ctx, countQ, countArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	var q string
	var args []any
	if status != "" {
		q = `SELECT id, status, target_url, started_at, finished_at, duration_ms, total_requests, total_planned, findings_count, error_message, incomplete, findings_truncated FROM runs WHERE status = ? ORDER BY started_at DESC LIMIT ? OFFSET ?`
		args = []any{status, limit, offset}
	} else {
		q = `SELECT id, status, target_url, started_at, finished_at, duration_ms, total_requests, total_planned, findings_count, error_message, incomplete, findings_truncated FROM runs ORDER BY started_at DESC LIMIT ? OFFSET ?`
		args = []any{limit, offset}
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	runs := make([]RunRecord, 0)
	for rows.Next() {
		var r RunRecord
		var incInt, ftInt int
		if err := rows.Scan(
			&r.ID, &r.Status, &r.TargetURL, &r.StartedAt, &r.FinishedAt, &r.DurationMs,
			&r.TotalRequests, &r.TotalPlanned, &r.FindingsCount, &r.ErrorMessage,
			&incInt, &ftInt,
		); err != nil {
			return nil, 0, err
		}
		r.Incomplete = incInt != 0
		r.FindingsTruncated = ftInt != 0
		runs = append(runs, r)
	}
	return runs, total, rows.Err()
}

// RuleCount summarizes findings for a single rule.
type RuleCount struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

// EndpointCount summarizes findings for a single endpoint.
type EndpointCount struct {
	Method   string `json:"method"`
	Endpoint string `json:"endpoint"`
	Count    int    `json:"count"`
}

// StatusCount summarizes exchanges by HTTP status code.
type StatusCount struct {
	Status int `json:"status"`
	Count  int `json:"count"`
}

// RunSummary provides a compact, body-free overview of a scan run.
type RunSummary struct {
	Run                 RunRecord       `json:"run"`
	FindingsBySeverity  map[string]int  `json:"findings_by_severity"`
	TopRules            []RuleCount     `json:"top_rules"`
	TopEndpoints        []EndpointCount `json:"top_endpoints"`
	ExchangeStatuses    []StatusCount   `json:"exchange_statuses"`
	StoredExchanges     int             `json:"stored_exchanges"`
	UntrustedTargetData bool            `json:"untrusted_target_data"`
	SecurityNotice      string          `json:"security_notice"`
}

// GetRunSummary returns aggregated statistics for a run without HTTP bodies.
func (s *Store) GetRunSummary(ctx context.Context, runID string) (*RunSummary, error) {
	run, err := s.GetRun(ctx, runID)
	if err != nil {
		return nil, err
	}

	summary := &RunSummary{
		Run:                 *run,
		FindingsBySeverity:  map[string]int{"error": 0, "warning": 0, "note": 0},
		TopRules:            []RuleCount{},
		TopEndpoints:        []EndpointCount{},
		ExchangeStatuses:    []StatusCount{},
		UntrustedTargetData: true,
		SecurityNotice:      UntrustedDataNotice,
	}

	sevRows, err := s.db.QueryContext(ctx, `SELECT severity, COUNT(*) FROM findings WHERE run_id = ? GROUP BY severity`, runID)
	if err != nil {
		return nil, err
	}
	for sevRows.Next() {
		var sev string
		var cnt int
		if err := sevRows.Scan(&sev, &cnt); err != nil {
			_ = sevRows.Close()
			return nil, err
		}
		summary.FindingsBySeverity[sev] = cnt
	}
	_ = sevRows.Close()

	ruleRows, err := s.db.QueryContext(ctx, `SELECT rule_id, severity, COUNT(*) as c FROM findings WHERE run_id = ? GROUP BY rule_id, severity ORDER BY c DESC LIMIT 20`, runID)
	if err != nil {
		return nil, err
	}
	for ruleRows.Next() {
		var rc RuleCount
		if err := ruleRows.Scan(&rc.RuleID, &rc.Severity, &rc.Count); err != nil {
			_ = ruleRows.Close()
			return nil, err
		}
		summary.TopRules = append(summary.TopRules, rc)
	}
	_ = ruleRows.Close()

	epRows, err := s.db.QueryContext(ctx, `SELECT method, endpoint, COUNT(*) as c FROM findings WHERE run_id = ? GROUP BY method, endpoint ORDER BY c DESC LIMIT 20`, runID)
	if err != nil {
		return nil, err
	}
	for epRows.Next() {
		var ec EndpointCount
		if err := epRows.Scan(&ec.Method, &ec.Endpoint, &ec.Count); err != nil {
			_ = epRows.Close()
			return nil, err
		}
		summary.TopEndpoints = append(summary.TopEndpoints, ec)
	}
	_ = epRows.Close()

	stRows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) as c FROM exchanges WHERE run_id = ? GROUP BY status ORDER BY c DESC LIMIT 20`, runID)
	if err != nil {
		return nil, err
	}
	for stRows.Next() {
		var sc StatusCount
		if err := stRows.Scan(&sc.Status, &sc.Count); err != nil {
			_ = stRows.Close()
			return nil, err
		}
		summary.ExchangeStatuses = append(summary.ExchangeStatuses, sc)
		summary.StoredExchanges += sc.Count
	}
	_ = stRows.Close()

	return summary, nil
}

// ListFindings returns paginated findings for a run without full HTTP bodies.
func (s *Store) ListFindings(ctx context.Context, runID, severity, ruleID, endpoint string, limit, offset int) ([]FindingRecord, int, error) {
	if _, err := s.GetRun(ctx, runID); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}

	where := []string{"run_id = ?"}
	args := []any{runID}
	if severity != "" {
		where = append(where, "severity = ?")
		args = append(args, severity)
	}
	if ruleID != "" {
		where = append(where, "rule_id = ?")
		args = append(args, ruleID)
	}
	if endpoint != "" {
		where = append(where, "endpoint LIKE ?")
		args = append(args, "%"+endpoint+"%")
	}
	whereClause := strings.Join(where, " AND ")

	var total int
	countQ := "SELECT COUNT(*) FROM findings WHERE " + whereClause // #nosec G202 -- whereClause built from static column predicates only
	if err := s.db.QueryRowContext(ctx, countQ, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	q := "SELECT id, run_id, rule_id, severity, method, endpoint, resolved_path, status, duration_ms, source, evidence_preview, owasp_json, owasp_api_json, cwe_json, timestamp_ms FROM findings WHERE " + whereClause + " ORDER BY timestamp_ms DESC LIMIT ? OFFSET ?" // #nosec G202 -- whereClause built from static column predicates only
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, q, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]FindingRecord, 0)
	for rows.Next() {
		var f FindingRecord
		var owaspJ, owaspAPIJ, cweJ string
		if err := rows.Scan(
			&f.ID, &f.RunID, &f.RuleID, &f.Severity, &f.Method, &f.Endpoint, &f.ResolvedPath,
			&f.Status, &f.DurationMs, &f.Source, &f.EvidencePreview,
			&owaspJ, &owaspAPIJ, &cweJ, &f.TimestampMs,
		); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal([]byte(owaspJ), &f.OWASP)
		_ = json.Unmarshal([]byte(owaspAPIJ), &f.OWASPAPI)
		_ = json.Unmarshal([]byte(cweJ), &f.CWE)
		f.Endpoint = EvidencePreview(f.Endpoint, DefaultEvidencePreviewRunes)
		f.ResolvedPath = EvidencePreview(f.ResolvedPath, DefaultEvidencePreviewRunes)
		f.EvidencePreview = EvidencePreview(f.EvidencePreview, DefaultEvidencePreviewRunes)
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// GetFinding returns a single finding with untrusted-data framing and body size caps.
func (s *Store) GetFinding(ctx context.Context, findingID string, maxBodyBytes int) (*FindingDetail, error) {
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultDetailBodyBytes
	}
	if maxBodyBytes > MaxDetailBodyBytes {
		maxBodyBytes = MaxDetailBodyBytes
	}

	const q = `
SELECT id, run_id, rule_id, severity, method, endpoint, resolved_path, status, duration_ms,
       source, evidence_preview, payload_text, response_body, error_text,
       owasp_json, owasp_api_json, cwe_json, timestamp_ms
FROM findings WHERE id = ?`
	var f FindingRecord
	var owaspJ, owaspAPIJ, cweJ string
	err := s.db.QueryRowContext(ctx, q, findingID).Scan(
		&f.ID, &f.RunID, &f.RuleID, &f.Severity, &f.Method, &f.Endpoint, &f.ResolvedPath,
		&f.Status, &f.DurationMs, &f.Source, &f.EvidencePreview,
		&f.PayloadText, &f.ResponseBody, &f.ErrorText,
		&owaspJ, &owaspAPIJ, &cweJ, &f.TimestampMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(owaspJ), &f.OWASP)
	_ = json.Unmarshal([]byte(owaspAPIJ), &f.OWASPAPI)
	_ = json.Unmarshal([]byte(cweJ), &f.CWE)

	payload, payloadTrunc := SanitizeUntrustedText(f.PayloadText, maxBodyBytes)
	respBody, respTrunc := SanitizeUntrustedText(f.ResponseBody, maxBodyBytes)
	evidence, _ := SanitizeUntrustedText(f.ErrorText, maxBodyBytes)

	return &FindingDetail{
		FindingRecord:       f,
		Payload:             payload,
		PayloadTruncated:    payloadTrunc,
		ResponseBody:        respBody,
		ResponseTruncated:   respTrunc,
		Evidence:            evidence,
		UntrustedTargetData: true,
		SecurityNotice:      UntrustedDataNotice,
	}, nil
}

// QueryExchanges returns paginated exchange summaries without full HTTP bodies.
func (s *Store) QueryExchanges(ctx context.Context, runID string, status, minStatus, maxStatus int, method, endpoint string, anomaliesOnly bool, limit, offset int) ([]ExchangeRecord, int, error) {
	if _, err := s.GetRun(ctx, runID); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}

	where := []string{"run_id = ?"}
	args := []any{runID}
	if status > 0 {
		where = append(where, "status = ?")
		args = append(args, status)
	}
	if minStatus > 0 {
		where = append(where, "status >= ?")
		args = append(args, minStatus)
	}
	if maxStatus > 0 {
		where = append(where, "status <= ?")
		args = append(args, maxStatus)
	}
	if method != "" {
		where = append(where, "UPPER(method) = UPPER(?)")
		args = append(args, method)
	}
	if endpoint != "" {
		where = append(where, "endpoint LIKE ?")
		args = append(args, "%"+endpoint+"%")
	}
	if anomaliesOnly {
		where = append(where, "is_anomaly = 1")
	}
	whereClause := strings.Join(where, " AND ")

	var total int
	countQ := "SELECT COUNT(*) FROM exchanges WHERE " + whereClause // #nosec G202 -- whereClause built from static column predicates only
	if err := s.db.QueryRowContext(ctx, countQ, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	q := "SELECT id, run_id, method, endpoint, resolved_path, request_uri, profile, status, duration_ms, payload_size, response_size, is_anomaly, has_finding, payload_text, response_body, error_text, timestamp_ms FROM exchanges WHERE " + whereClause + " ORDER BY timestamp_ms DESC LIMIT ? OFFSET ?" // #nosec G202 -- whereClause built from static column predicates only
	queryArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx, q, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]ExchangeRecord, 0)
	for rows.Next() {
		var ex ExchangeRecord
		var isAnom, hasFind int
		var payloadText, respBody string
		if err := rows.Scan(
			&ex.ID, &ex.RunID, &ex.Method, &ex.Endpoint, &ex.ResolvedPath, &ex.RequestURI,
			&ex.Profile, &ex.Status, &ex.DurationMs, &ex.PayloadSize, &ex.ResponseSize,
			&isAnom, &hasFind, &payloadText, &respBody, &ex.Error, &ex.TimestampMs,
		); err != nil {
			return nil, 0, err
		}
		ex.IsAnomaly = isAnom != 0
		ex.HasFinding = hasFind != 0
		ex.Endpoint = EvidencePreview(ex.Endpoint, DefaultEvidencePreviewRunes)
		ex.ResolvedPath = EvidencePreview(ex.ResolvedPath, DefaultEvidencePreviewRunes)
		ex.RequestURI = EvidencePreview(ex.RequestURI, DefaultEvidencePreviewRunes)
		ex.Error = EvidencePreview(ex.Error, DefaultEvidencePreviewRunes)
		ex.PayloadPreview = EvidencePreview(payloadText, DefaultEvidencePreviewRunes)
		ex.ResponsePreview = EvidencePreview(respBody, DefaultEvidencePreviewRunes)
		out = append(out, ex)
	}
	return out, total, rows.Err()
}

// GetExchange returns a single exchange with redacted headers, body caps, and untrusted-data framing.
func (s *Store) GetExchange(ctx context.Context, exchangeID string, maxBodyBytes int) (*ExchangeDetail, error) {
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultDetailBodyBytes
	}
	if maxBodyBytes > MaxDetailBodyBytes {
		maxBodyBytes = MaxDetailBodyBytes
	}

	const q = `
SELECT id, run_id, method, endpoint, resolved_path, request_uri, profile, status, duration_ms,
       payload_size, response_size, is_anomaly, has_finding, request_headers_json,
       response_headers_json, payload_text, response_body, error_text, timestamp_ms
FROM exchanges WHERE id = ?`
	var ex ExchangeRecord
	var isAnom, hasFind int
	var reqHdrJ, respHdrJ string
	err := s.db.QueryRowContext(ctx, q, exchangeID).Scan(
		&ex.ID, &ex.RunID, &ex.Method, &ex.Endpoint, &ex.ResolvedPath, &ex.RequestURI,
		&ex.Profile, &ex.Status, &ex.DurationMs, &ex.PayloadSize, &ex.ResponseSize,
		&isAnom, &hasFind, &reqHdrJ, &respHdrJ, &ex.PayloadText, &ex.ResponseBody,
		&ex.Error, &ex.TimestampMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ex.IsAnomaly = isAnom != 0
	ex.HasFinding = hasFind != 0
	ex.PayloadPreview = EvidencePreview(ex.PayloadText, DefaultEvidencePreviewRunes)
	ex.ResponsePreview = EvidencePreview(ex.ResponseBody, DefaultEvidencePreviewRunes)

	reqHeaders := map[string]string{}
	respHeaders := map[string]string{}
	_ = json.Unmarshal([]byte(reqHdrJ), &reqHeaders)
	_ = json.Unmarshal([]byte(respHdrJ), &respHeaders)

	payload, payloadTrunc := SanitizeUntrustedText(ex.PayloadText, maxBodyBytes)
	respBody, respTrunc := SanitizeUntrustedText(ex.ResponseBody, maxBodyBytes)

	return &ExchangeDetail{
		ExchangeRecord:      ex,
		RequestHeaders:      reqHeaders,
		ResponseHeaders:     respHeaders,
		Payload:             payload,
		PayloadTruncated:    payloadTrunc,
		ResponseBody:        respBody,
		ResponseTruncated:   respTrunc,
		UntrustedTargetData: true,
		SecurityNotice:      UntrustedDataNotice,
	}, nil
}

// DiffFindingItem summarizes a finding signature in a run diff without full bodies.
type DiffFindingItem struct {
	RuleID          string `json:"rule_id"`
	Severity        string `json:"severity"`
	Method          string `json:"method"`
	Endpoint        string `json:"endpoint"`
	Status          int    `json:"status"`
	SampleID        string `json:"sample_id"`
	EvidencePreview string `json:"evidence_preview"`
	Count           int    `json:"count"`
}

// RunDiff compares two runs (baseRunID -> targetRunID) by finding signature.
type RunDiff struct {
	BaseRunID           string            `json:"base_run_id"`
	TargetRunID         string            `json:"target_run_id"`
	BaseFindings        int               `json:"base_findings"`
	TargetFindings      int               `json:"target_findings"`
	NewFindings         []DiffFindingItem `json:"new_findings"`
	FixedFindings       []DiffFindingItem `json:"fixed_findings"`
	UnchangedGroups     int               `json:"unchanged_groups"`
	SeverityDelta       map[string]int    `json:"severity_delta"`
	Truncated           bool              `json:"truncated,omitempty"`
	HasMore             bool              `json:"has_more,omitempty"`
	UntrustedTargetData bool              `json:"untrusted_target_data"`
	SecurityNotice      string            `json:"security_notice"`
}

type diffSig struct {
	ruleID   string
	method   string
	endpoint string
}

// DiffRuns compares findings between baseRunID and targetRunID without returning full HTTP bodies.
func (s *Store) DiffRuns(ctx context.Context, baseRunID, targetRunID string) (*RunDiff, error) {
	if _, err := s.GetRun(ctx, baseRunID); err != nil {
		return nil, fmt.Errorf("base_run_id %s: %w", baseRunID, err)
	}
	if _, err := s.GetRun(ctx, targetRunID); err != nil {
		return nil, fmt.Errorf("target_run_id %s: %w", targetRunID, err)
	}

	loadGroups := func(runID string) (map[diffSig]*DiffFindingItem, int, map[string]int, error) {
		rows, err := s.db.QueryContext(ctx, `SELECT id, rule_id, severity, method, endpoint, status, evidence_preview FROM findings WHERE run_id = ? ORDER BY timestamp_ms ASC`, runID)
		if err != nil {
			return nil, 0, nil, err
		}
		defer rows.Close()
		groups := make(map[diffSig]*DiffFindingItem)
		sevCounts := map[string]int{"error": 0, "warning": 0, "note": 0}
		total := 0
		for rows.Next() {
			var id, ruleID, sev, method, endpoint, preview string
			var status int
			if err := rows.Scan(&id, &ruleID, &sev, &method, &endpoint, &status, &preview); err != nil {
				return nil, 0, nil, err
			}
			total++
			sevCounts[sev]++
			sig := diffSig{ruleID: ruleID, method: method, endpoint: endpoint}
			if item, ok := groups[sig]; ok {
				item.Count++
			} else {
				groups[sig] = &DiffFindingItem{
					RuleID:          ruleID,
					Severity:        sev,
					Method:          method,
					Endpoint:        EvidencePreview(endpoint, DefaultEvidencePreviewRunes),
					Status:          status,
					SampleID:        id,
					EvidencePreview: EvidencePreview(preview, DefaultEvidencePreviewRunes),
					Count:           1,
				}
			}
		}
		return groups, total, sevCounts, rows.Err()
	}

	baseGroups, baseTotal, baseSev, err := loadGroups(baseRunID)
	if err != nil {
		return nil, err
	}
	targetGroups, targetTotal, targetSev, err := loadGroups(targetRunID)
	if err != nil {
		return nil, err
	}

	diff := &RunDiff{
		BaseRunID:      baseRunID,
		TargetRunID:    targetRunID,
		BaseFindings:   baseTotal,
		TargetFindings: targetTotal,
		NewFindings:    []DiffFindingItem{},
		FixedFindings:  []DiffFindingItem{},
		SeverityDelta: map[string]int{
			"error":   targetSev["error"] - baseSev["error"],
			"warning": targetSev["warning"] - baseSev["warning"],
			"note":    targetSev["note"] - baseSev["note"],
		},
		UntrustedTargetData: true,
		SecurityNotice:      UntrustedDataNotice,
	}

	for sig, item := range targetGroups {
		if _, ok := baseGroups[sig]; ok {
			diff.UnchangedGroups++
		} else {
			diff.NewFindings = append(diff.NewFindings, *item)
		}
	}
	for sig, item := range baseGroups {
		if _, ok := targetGroups[sig]; !ok {
			diff.FixedFindings = append(diff.FixedFindings, *item)
		}
	}

	sort.Slice(diff.NewFindings, func(i, j int) bool {
		return diff.NewFindings[i].RuleID+diff.NewFindings[i].Endpoint < diff.NewFindings[j].RuleID+diff.NewFindings[j].Endpoint
	})
	sort.Slice(diff.FixedFindings, func(i, j int) bool {
		return diff.FixedFindings[i].RuleID+diff.FixedFindings[i].Endpoint < diff.FixedFindings[j].RuleID+diff.FixedFindings[j].Endpoint
	})

	return diff, nil
}
