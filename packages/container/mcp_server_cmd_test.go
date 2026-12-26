// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	buildBinOnce sync.Once
	builtBinDir  string
	builtBinPath string
	builtBinErr  error
)

func cleanupBuiltSwazzEngineBinary() {
	if builtBinDir != "" {
		_ = os.RemoveAll(builtBinDir)
	}
}

func buildSwazzEngineBinary(t *testing.T) string {
	t.Helper()
	buildBinOnce.Do(func() {
		tmpDir, err := os.MkdirTemp("", "swazz-mcp-e2e-*")
		if err != nil {
			builtBinErr = err
			return
		}
		builtBinDir = tmpDir
		binName := "swazz-engine"
		if runtime.GOOS == "windows" {
			binName += ".exe"
		}
		binPath := filepath.Join(tmpDir, binName)
		cmd := exec.Command("go", "build", "-o", binPath, ".") // #nosec G204 -- test binary build in temp dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			builtBinErr = fmt.Errorf("go build failed: %w\n%s", err, string(out))
			return
		}
		builtBinPath = binPath
	})
	require.NoError(t, builtBinErr)
	return builtBinPath
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

type mcpSubprocess struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	linesCh   chan []byte
	readDone  chan struct{}
	stdoutErr error
	stderr    *syncBuffer
	closedIn  bool
}

func startMCPSubprocess(t *testing.T, binPath string, args ...string) *mcpSubprocess {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)

	cmd := exec.CommandContext(ctx, binPath, args...) // #nosec G204 -- test-built binary
	// Strip SWAZZ_LICENSE_KEY to verify free community mode works without a license key.
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "SWAZZ_LICENSE_KEY=") {
			env = append(env, e)
		}
	}
	cmd.Env = env

	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	stderr := &syncBuffer{}
	cmd.Stderr = stderr

	require.NoError(t, cmd.Start())

	linesCh := make(chan []byte, 32)
	readDone := make(chan struct{})
	p := &mcpSubprocess{
		cmd:      cmd,
		stdin:    stdin,
		linesCh:  linesCh,
		readDone: readDone,
		stderr:   stderr,
	}
	go func() {
		defer close(readDone)
		defer close(linesCh)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			// Every single stdout line must be valid JSON-RPC 2.0 (no BSL banner or logs).
			var obj map[string]any
			if err := json.Unmarshal(line, &obj); err != nil {
				p.stdoutErr = fmt.Errorf("non-JSON stdout line %q: %w", string(line), err)
				return
			}
			if obj["jsonrpc"] != "2.0" {
				p.stdoutErr = fmt.Errorf("stdout line missing jsonrpc=2.0: %s", string(line))
				return
			}
			linesCh <- line
		}
		p.stdoutErr = scanner.Err()
	}()
	t.Cleanup(func() {
		if !p.closedIn {
			_ = p.stdin.Close()
		}
		_ = p.cmd.Wait()
	})
	return p
}

func (p *mcpSubprocess) call(t *testing.T, id int, method string, params any) map[string]any {
	t.Helper()
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
	}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	require.NoError(t, err)
	b = append(b, '\n')
	_, err = p.stdin.Write(b)
	require.NoError(t, err)

	select {
	case line, ok := <-p.linesCh:
		if !ok {
			<-p.readDone
			require.NoError(t, p.stdoutErr, "stdout validation error; stderr: %s", p.stderr.String())
			t.Fatalf("stdout closed unexpectedly; stderr: %s", p.stderr.String())
		}
		var resp map[string]any
		require.NoError(t, json.Unmarshal(line, &resp))
		return resp
	case <-time.After(15 * time.Second):
		t.Fatalf("timed out waiting for %s response; stderr: %s", method, p.stderr.String())
		return nil
	}
}

func (p *mcpSubprocess) notify(t *testing.T, method string, params any) {
	t.Helper()
	req := map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	}
	if params != nil {
		req["params"] = params
	}
	b, err := json.Marshal(req)
	require.NoError(t, err)
	b = append(b, '\n')
	_, err = p.stdin.Write(b)
	require.NoError(t, err)
}

func (p *mcpSubprocess) callTool(t *testing.T, id int, name string, args any) map[string]any {
	t.Helper()
	resp := p.call(t, id, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
	require.Nil(t, resp["error"], "unexpected RPC error for %s: %v", name, resp["error"])
	result, ok := resp["result"].(map[string]any)
	require.True(t, ok, "missing result object for %s", name)
	isErr, _ := result["isError"].(bool)
	content, _ := result["content"].([]any)
	require.NotEmpty(t, content, "empty content for %s", name)
	first, _ := content[0].(map[string]any)
	txt, _ := first["text"].(string)
	require.False(t, isErr, "tool %s returned error: %s", name, txt)

	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(txt), &parsed), "tool %s output not JSON: %s", name, txt)
	return parsed
}

func (p *mcpSubprocess) closeAndWait(t *testing.T) {
	t.Helper()
	p.closedIn = true
	require.NoError(t, p.stdin.Close())
	// Drain any remaining stdout lines (all validated as JSON-RPC 2.0 by reader goroutine).
	for range p.linesCh {
	}
	<-p.readDone
	require.NoError(t, p.stdoutErr, "stdout validation error")
	require.NoError(t, p.cmd.Wait(), "process exited with error; stderr: %s", p.stderr.String())
}

func TestMCPCommand_E2E_Subprocess(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping subprocess binary build in -short mode")
	}

	binPath := buildSwazzEngineBinary(t)
	dbPath := filepath.Join(t.TempDir(), "runs.db")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"}`))
	}))
	defer srv.Close()

	proc := startMCPSubprocess(t, binPath, "mcp", "--db", dbPath, "--allow-private-ips")

	// 1. initialize -> check instructions + capabilities
	initResp := proc.call(t, 1, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"clientInfo":      map[string]any{"name": "e2e-test", "version": "1.0"},
	})
	require.Nil(t, initResp["error"])
	initRes, ok := initResp["result"].(map[string]any)
	require.True(t, ok)
	assert.NotEmpty(t, initRes["instructions"])
	caps, ok := initRes["capabilities"].(map[string]any)
	require.True(t, ok)
	assert.NotNil(t, caps["tools"])
	assert.NotNil(t, caps["prompts"])
	assert.NotNil(t, caps["resources"])

	// 2. notifications/initialized + tools/list
	proc.notify(t, "notifications/initialized", nil)
	listResp := proc.call(t, 2, "tools/list", map[string]any{})
	require.Nil(t, listResp["error"])
	listRes, ok := listResp["result"].(map[string]any)
	require.True(t, ok)
	tools, ok := listRes["tools"].([]any)
	require.True(t, ok)
	assert.NotEmpty(t, tools)

	// 3. swazz_scan_start
	startRes := proc.callTool(t, 3, "swazz_scan_start", map[string]any{
		"target_url": srv.URL,
		"endpoints": []map[string]any{
			{"method": "GET", "path": "/items"},
		},
		"iterations": 1,
		"profiles":   []string{"RANDOM"},
	})
	runID, ok := startRes["run_id"].(string)
	require.True(t, ok)
	require.NotEmpty(t, runID)

	// 4. Poll swazz_scan_status until completed
	var status string
	for i := 0; i < 120; i++ {
		st := proc.callTool(t, 10+i, "swazz_scan_status", map[string]any{"run_id": runID})
		status, _ = st["status"].(string)
		if status == "completed" || status == "failed" || status == "stopped" || status == "timed_out" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	require.Equal(t, "completed", status)

	// 5. swazz_run_summary -> non-zero findings
	summary := proc.callTool(t, 200, "swazz_run_summary", map[string]any{"run_id": runID})
	bySev, ok := summary["findings_by_severity"].(map[string]any)
	require.True(t, ok)
	totalFindings := 0
	for _, v := range bySev {
		if n, ok := v.(float64); ok {
			totalFindings += int(n)
		}
	}
	require.Greater(t, totalFindings, 0, "expected non-zero findings in summary: %v", summary)

	// 6. swazz_findings_list -> swazz_finding_get (untrusted_target_data: true)
	findingsList := proc.callTool(t, 201, "swazz_findings_list", map[string]any{"run_id": runID, "limit": 5})
	findings, ok := findingsList["findings"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, findings)
	firstFinding, _ := findings[0].(map[string]any)
	findingID, _ := firstFinding["id"].(string)
	require.NotEmpty(t, findingID)

	findingDetail := proc.callTool(t, 202, "swazz_finding_get", map[string]any{"finding_id": findingID})
	assert.Equal(t, true, findingDetail["untrusted_target_data"])

	// 7. Close stdin (EOF) -> clean exit 0
	proc.closeAndWait(t)

	// 8. On Unix, SQLite DB file must have 0600 permissions.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dbPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	}

	// 9. Restart new process with same DB -> swazz_runs_list sees persisted run.
	proc2 := startMCPSubprocess(t, binPath, "mcp", "--db", dbPath)
	_ = proc2.call(t, 1, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"clientInfo":      map[string]any{"name": "e2e-test-2", "version": "1.0"},
	})
	proc2.notify(t, "notifications/initialized", nil)
	runsList := proc2.callTool(t, 2, "swazz_runs_list", map[string]any{"limit": 10})
	runs, ok := runsList["runs"].([]any)
	require.True(t, ok)
	found := false
	for _, r := range runs {
		if rm, ok := r.(map[string]any); ok && rm["id"] == runID {
			found = true
			break
		}
	}
	assert.True(t, found, "expected persisted run_id %s in swazz_runs_list", runID)
	proc2.closeAndWait(t)
}

func TestMCPCommand_E2E_SSRFBlockedWithoutAllowPrivateIPs(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping subprocess binary build in -short mode")
	}

	binPath := buildSwazzEngineBinary(t)
	dbPath := filepath.Join(t.TempDir(), "ssrf.db")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Run WITHOUT --allow-private-ips
	proc := startMCPSubprocess(t, binPath, "mcp", "--db", dbPath)
	_ = proc.call(t, 1, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"clientInfo":      map[string]any{"name": "e2e-ssrf", "version": "1.0"},
	})
	proc.notify(t, "notifications/initialized", nil)

	startRes := proc.callTool(t, 2, "swazz_scan_start", map[string]any{
		"target_url": srv.URL,
		"endpoints": []map[string]any{
			{"method": "GET", "path": "/items"},
		},
		"iterations": 1,
		"profiles":   []string{"RANDOM"},
	})
	runID, _ := startRes["run_id"].(string)
	require.NotEmpty(t, runID)

	var finalStatus map[string]any
	var status string
	for i := 0; i < 100; i++ {
		st := proc.callTool(t, 10+i, "swazz_scan_status", map[string]any{"run_id": runID})
		finalStatus = st
		status, _ = st["status"].(string)
		if status == "completed" || status == "failed" || status == "stopped" || status == "timed_out" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	assert.Contains(t, []string{"completed", "failed", "timed_out"}, status)
	assert.EqualValues(t, 0, hits.Load(), "expected SSRF policy to block loopback target")

	exRes := proc.callTool(t, 200, "swazz_exchanges_query", map[string]any{"run_id": runID, "limit": 10})
	exJSON, err := json.Marshal(exRes)
	require.NoError(t, err)
	statusJSON, err := json.Marshal(finalStatus)
	require.NoError(t, err)
	combined := string(statusJSON) + string(exJSON)
	assert.Contains(t, combined, "SSRF", "expected explicit SSRF block indicator in scan status or exchanges: status=%s exchanges=%s", string(statusJSON), string(exJSON))
	proc.closeAndWait(t)
}

func TestMCPSubcommandsCLI(t *testing.T) {
	bin := buildSwazzEngineBinary(t)
	home := t.TempDir()
	work := t.TempDir()

	runCLI := func(args ...string) (string, string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(), "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"))
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}

	t.Run("unknown_subcommand_fails", func(t *testing.T) {
		_, stderr, err := runCLI("mcp", "bogus")
		require.Error(t, err)
		assert.Contains(t, stderr, "unknown mcp subcommand")
	})

	t.Run("help_succeeds", func(t *testing.T) {
		stdout, _, err := runCLI("mcp", "--help")
		require.NoError(t, err)
		assert.Contains(t, stdout, "swazz-engine mcp install")
	})

	t.Run("install_dry_run_and_lifecycle", func(t *testing.T) {
		stdout, _, err := runCLI("mcp", "install", "--client", "claude-code", "--dry-run", "--json")
		require.NoError(t, err)
		var dryOut struct {
			Action  string `json:"action"`
			DryRun  bool   `json:"dry_run"`
			Results []struct {
				Status string `json:"status"`
			} `json:"results"`
		}
		require.NoError(t, json.Unmarshal([]byte(stdout), &dryOut))
		assert.Equal(t, "install", dryOut.Action)
		assert.True(t, dryOut.DryRun)
		require.Len(t, dryOut.Results, 1)
		assert.Equal(t, "dry_run", dryOut.Results[0].Status)
		_, statErr := os.Stat(filepath.Join(home, ".claude.json"))
		assert.True(t, os.IsNotExist(statErr), "dry-run must not create config file")

		_, _, err = runCLI("mcp", "install", "--client", "claude-code", "--allow-private-ips")
		require.NoError(t, err)

		stOut, _, err := runCLI("mcp", "status", "--client", "claude-code", "--scope", "user", "--json")
		require.NoError(t, err)
		assert.Contains(t, stOut, `"status": "present"`)
		assert.Contains(t, stOut, `"--allow-private-ips"`)

		_, _, err = runCLI("mcp", "uninstall", "--client", "claude-code")
		require.NoError(t, err)

		stAfter, _, err := runCLI("mcp", "status", "--client", "claude-code", "--scope", "user", "--json")
		require.NoError(t, err)
		assert.Contains(t, stAfter, `"status": "absent"`)
	})
}
