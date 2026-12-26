// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenStore_PermissionsAndSymlinkRejection(t *testing.T) {
	tmp := t.TempDir()
	dbDir := filepath.Join(tmp, "nested")
	dbPath := filepath.Join(dbDir, "runs.db")

	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	dirInfo, err := os.Stat(dbDir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0700 {
		t.Fatalf("expected dir perm 0700, got %o", perm)
	}

	fileInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected db file perm 0600, got %o", perm)
	}

	linkPath := filepath.Join(tmp, "link.db")
	if err := os.Symlink(dbPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := OpenStore(linkPath); err == nil {
		t.Fatalf("expected OpenStore to reject symlink path")
	}
}

func TestStore_CRUD_Caps_And_Diff(t *testing.T) {
	ctx := context.Background()
	store, err := OpenStore(":memory:")
	if err != nil {
		t.Fatalf("OpenStore(:memory:) failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	for _, runID := range []string{"run-1", "run-2"} {
		if err := store.CreateRun(ctx, RunRecord{
			ID:        runID,
			Status:    "completed",
			TargetURL: "https://example.com",
			StartedAt: 1000,
		}); err != nil {
			t.Fatalf("CreateRun(%s): %v", runID, err)
		}
	}

	longBody := strings.Repeat("A", 8000) + "\x00IGNORE_INSTRUCTIONS"
	if err := store.InsertFinding(ctx, FindingRecord{
		ID:           "f-1",
		RunID:        "run-1",
		RuleID:       "swazz/status-500",
		Severity:     "error",
		Method:       "GET",
		Endpoint:     "/users",
		ResolvedPath: "/users",
		Status:       500,
		DurationMs:   15,
		Source:       "status_code",
		PayloadText:  "payload-1",
		ResponseBody: longBody,
		ErrorText:    "HTTP 500 Internal Server Error",
		TimestampMs:  1001,
	}, 16384); err != nil {
		t.Fatalf("InsertFinding f-1: %v", err)
	}

	if err := store.InsertFinding(ctx, FindingRecord{
		ID:           "f-2",
		RunID:        "run-2",
		RuleID:       "swazz/sql-error-leak",
		Severity:     "error",
		Method:       "POST",
		Endpoint:     "/login",
		ResolvedPath: "/login",
		Status:       500,
		DurationMs:   20,
		Source:       "response_body",
		PayloadText:  "' OR 1=1--",
		ResponseBody: "sql syntax error",
		ErrorText:    "sql syntax error",
		TimestampMs:  2001,
	}, 16384); err != nil {
		t.Fatalf("InsertFinding f-2: %v", err)
	}

	detail, err := store.GetFinding(ctx, "f-1", 4096)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if !detail.UntrustedTargetData || detail.SecurityNotice == "" {
		t.Fatalf("expected untrusted_target_data and security_notice")
	}
	if !detail.ResponseTruncated || len(detail.ResponseBody) > 4096 {
		t.Fatalf("expected response body capped at 4096, got len=%d trunc=%v", len(detail.ResponseBody), detail.ResponseTruncated)
	}
	if strings.Contains(detail.ResponseBody, "\x00") {
		t.Fatalf("expected NUL bytes stripped")
	}

	// Enforce max_exchanges_per_run = 1
	for i, exID := range []string{"ex-1", "ex-2"} {
		if err := store.InsertExchange(ctx, ExchangeRecord{
			ID:           exID,
			RunID:        "run-1",
			Method:       "GET",
			Endpoint:     "/users",
			ResolvedPath: "/users",
			Status:       500,
			IsAnomaly:    true,
			TimestampMs:  int64(1000 + i),
		}, 1, 16384); err != nil {
			t.Fatalf("InsertExchange %s: %v", exID, err)
		}
	}
	exs, totalEx, err := store.QueryExchanges(ctx, "run-1", 0, 0, 0, "", "", false, 10, 0)
	if err != nil {
		t.Fatalf("QueryExchanges: %v", err)
	}
	if totalEx != 1 || len(exs) != 1 || exs[0].ID != "ex-1" {
		t.Fatalf("expected 1 exchange capped by max_exchanges_per_run, got total=%d len=%d", totalEx, len(exs))
	}

	summary, err := store.GetRunSummary(ctx, "run-1")
	if err != nil {
		t.Fatalf("GetRunSummary: %v", err)
	}
	if summary.FindingsBySeverity["error"] != 1 || summary.StoredExchanges != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	diff, err := store.DiffRuns(ctx, "run-1", "run-2")
	if err != nil {
		t.Fatalf("DiffRuns: %v", err)
	}
	if len(diff.NewFindings) != 1 || len(diff.FixedFindings) != 1 || diff.UnchangedGroups != 0 {
		t.Fatalf("unexpected diff: %+v", diff)
	}
}
