// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package runner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"swazz-engine/internal/analyzer"
	"swazz-engine/internal/oob"
	"swazz-engine/internal/sstistore"
	"swazz-engine/internal/swagger"
)

func newTestRunner(client *http.Client, config *swagger.Config) *Runner {
	if config == nil {
		config = &swagger.Config{
			Settings: swagger.Settings{
				TimeoutMs: 1000,
			},
			Security: swagger.SecurityConfig{
				AllowPrivateIPs: true,
			},
		}
	}
	return New(config, client)
}

func TestExecuteRequest_ErrorPath(t *testing.T) {
	r := newTestRunner(&http.Client{
		Timeout: 1 * time.Millisecond,
		Transport: &http.Transport{
			DialContext: nil,
		},
	}, nil)
	defer r.Close()

	// Test with invalid URL to ensure client.Do fails immediately
	res := r.executeRequest(
		context.Background(),
		"http://invalid.local::invalid", "/test", "/test", "GET",
		nil, nil, nil, swagger.ProfileRandom, nil, nil, "",
	)

	if res == nil {
		t.Fatal("Expected FuzzResult, got nil")
	}

	if res.Status != 0 {
		t.Errorf("Expected Status 0, got %d", res.Status)
	}

	if res.Error == "" {
		t.Error("Expected error message, got empty string")
	}
}

func TestStartIntegration(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"success":true}`))
	}))
	defer server.Close()

	cfg := &swagger.Config{
		BaseURL: server.URL,
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
		Endpoints: []swagger.EndpointConfig{
			{
				Path:   "/test",
				Method: "GET",
				Schema: swagger.SchemaProperty{},
			},
		},
		Settings: swagger.Settings{
			IterationsPerProfile: 1,
			Concurrency:          1,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom},
		},
	}

	r := New(cfg, nil)
	defer r.Close()

	// Collect results to ensure it broadcasted
	resultsCh := r.Subscribe()
	var resultsCount int
	done := make(chan bool)
	go func() {
		for evt := range resultsCh {
			if evt.Type == EventResult {
				resultsCount++
			}
			if evt.Type == EventComplete {
				break
			}
		}
		done <- true
	}()

	err := r.Start(context.Background())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Wait until EventComplete is received
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for events")
	}
	r.Unsubscribe(resultsCh)

	if resultsCount == 0 {
		t.Errorf("Expected at least 1 result, got %d", resultsCount)
	}

	stats := r.GetStats()
	if stats.TotalRequests == 0 {
		t.Errorf("Expected TotalRequests > 0, got %d", stats.TotalRequests)
	}
}

func TestExecuteRequest_QueryParams(t *testing.T) {
	var capturedURL string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedURL = r.URL.String()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	r := newTestRunner(server.Client(), nil)
	defer r.Close()

	queryParams := map[string]any{
		"q":  "fuzz payload",
		"id": 123,
	}

	res := r.executeRequest(
		context.Background(),
		server.URL, "/test", "/test", "GET",
		nil, nil, nil, swagger.ProfileRandom, queryParams, nil, "",
	)

	if res == nil {
		t.Fatal("Expected FuzzResult, got nil")
	}
	if res.Error != "" {
		t.Fatalf("Expected no error, got %s", res.Error)
	}

	// url.Values.Encode() sorts keys alphabetically
	expectedQuery := "/test?id=123&q=fuzz+payload"
	if capturedURL != expectedQuery {
		t.Errorf("Expected URL to be %s, got: %s", expectedQuery, capturedURL)
	}
}

func TestExecuteRequest_QueryParamsTypedNil(t *testing.T) {
	var capturedURI string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedURI = r.URL.RequestURI()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	r := newTestRunner(server.Client(), nil)
	defer r.Close()

	var typedNilPayload map[string]any = nil
	queryParams := map[string]any{
		"category": "<script>",
	}

	res := r.executeRequest(
		context.Background(),
		server.URL, "/filter", "/filter", "GET",
		nil, nil, any(typedNilPayload), swagger.ProfileMalicious, queryParams, nil, "",
	)

	if res == nil {
		t.Fatal("Expected FuzzResult, got nil")
	}
	if res.Error != "" {
		t.Fatalf("Expected no error, got %s", res.Error)
	}

	assert.Equal(t, queryParams, res.Payload)
	assert.Equal(t, capturedURI, res.RequestURI)
	assert.Contains(t, res.RequestURI, "category=")
}

func TestConcurrentStatsAccuracy(t *testing.T) {
	// Verify that concurrent workers sending results through statsChan
	// produce accurate aggregated counts.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	cfg := &swagger.Config{
		BaseURL: server.URL,
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
		Endpoints: []swagger.EndpointConfig{
			{
				Path:   "/api/test",
				Method: "GET",
				Schema: swagger.SchemaProperty{},
			},
		},
		Settings: swagger.Settings{
			IterationsPerProfile: 20,
			Concurrency:          5,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom},
		},
	}

	r := New(cfg, nil)
	defer r.Close()

	resultsCh := r.Subscribe()
	done := make(chan bool, 1)
	go func() {
		for evt := range resultsCh {
			if evt.Type == EventComplete {
				break
			}
		}
		done <- true
	}()

	err := r.Start(context.Background())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for completion")
	}
	r.Unsubscribe(resultsCh)

	stats := r.GetStats()

	// All requests should have gone to /api/test with status 200
	if stats.TotalRequests == 0 {
		t.Fatal("Expected TotalRequests > 0")
	}

	// Verify status count consistency
	var totalFromStatus int64
	for _, count := range stats.StatusCounts {
		totalFromStatus += count
	}
	if totalFromStatus != stats.TotalRequests {
		t.Errorf("StatusCounts sum (%d) != TotalRequests (%d)", totalFromStatus, stats.TotalRequests)
	}

	// Verify profile count consistency
	var totalFromProfiles int64
	for _, count := range stats.ProfileCounts {
		totalFromProfiles += count
	}
	if totalFromProfiles != stats.TotalRequests {
		t.Errorf("ProfileCounts sum (%d) != TotalRequests (%d)", totalFromProfiles, stats.TotalRequests)
	}

	// Verify endpoint count consistency
	for ep, statusMap := range stats.EndpointCounts {
		var epTotal int64
		for _, count := range statusMap {
			epTotal += count
		}
		t.Logf("Endpoint %s: %d requests", ep, epTotal)
	}
}

func TestStatsAggregatorShutdown(t *testing.T) {
	// Verify that all buffered results are drained before the aggregator exits.
	cfg := &swagger.Config{
		Settings: swagger.Settings{TimeoutMs: 1000},
		Security: swagger.SecurityConfig{AllowPrivateIPs: true},
	}
	r := New(cfg, nil)
	defer r.Close()

	// Manually start the aggregator by mimicking Start's setup
	p := newStatsPipe()
	r.stats.Store(p)
	empty := newEmptyStats()
	r.latestStats.Store(&empty)
	go r.statsAggregator(p)

	// Send 100 results
	const numResults = 100
	for i := 0; i < numResults; i++ {
		p.ch <- statsMsg{
			result: &swagger.FuzzResult{
				Method:   "GET",
				Endpoint: "/test",
				Profile:  swagger.ProfileRandom,
				Status:   200,
			},
			currentIteration: i + 1,
			totalIterations:  numResults,
		}
	}

	// Stop the aggregator and wait for it to finish
	go p.close()
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("aggregator did not shut down in time")
	}

	stats := r.GetStats()
	if stats.TotalRequests != numResults {
		t.Errorf("Expected %d TotalRequests after drain, got %d", numResults, stats.TotalRequests)
	}
}

func TestPauseResumeAtomic(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := &swagger.Config{
		BaseURL: server.URL,
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
		Endpoints: []swagger.EndpointConfig{
			{
				Path:   "/test",
				Method: "POST",
				Schema: swagger.SchemaProperty{
					Type: "object",
					Properties: map[string]*swagger.SchemaProperty{
						"name": {Type: "string"},
					},
				},
			},
		},
		Settings: swagger.Settings{
			IterationsPerProfile: 100,
			Concurrency:          2,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom},
		},
	}

	r := New(cfg, nil)
	defer r.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.Start(context.Background())
	}()

	// Allow some requests to proceed
	time.Sleep(50 * time.Millisecond)

	// Pause
	r.Pause()
	if !r.lifecycle.isPaused.Load() {
		t.Error("Expected isPaused to be true after Pause()")
	}

	// Resume after a brief pause
	time.Sleep(50 * time.Millisecond)
	r.Resume()
	if r.lifecycle.isPaused.Load() {
		t.Error("Expected isPaused to be false after Resume()")
	}

	// Wait for completion
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		r.Stop()
		t.Fatal("runner did not complete in time")
	}

	if r.IsRunning() {
		t.Error("Expected runner to not be running after completion")
	}
}

func TestExecuteRequest_VulnerabilityAnalysis(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`Fatal error: You have an error in your SQL syntax near line 1.`))
	}))
	defer server.Close()

	cfg := &swagger.Config{
		Settings: swagger.Settings{
			AnalyzeResponseBody: true,
			TimeoutMs:           1000,
		},
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
	}

	r := newTestRunner(server.Client(), cfg)
	defer r.Close()

	res := r.executeRequest(
		context.Background(),
		server.URL, "/test", "/test", "POST",
		nil, nil, nil, swagger.ProfileMalicious, nil, nil, "",
	)

	if res == nil {
		t.Fatal("Expected FuzzResult, got nil")
	}

	if len(res.AnalyzerFindings) == 0 {
		t.Fatal("Expected analyzer findings, got none")
	}

	foundSQLi := false
	for _, f := range res.AnalyzerFindings {
		if f.RuleID == "swazz/sql-error-leak" {
			foundSQLi = true
		}
	}

	if !foundSQLi {
		t.Errorf("Expected 'swazz/sql-error-leak' finding, got findings: %+v", res.AnalyzerFindings)
	}
}

func TestRunner_RateLimitPhase(t *testing.T) {
	// A server that returns 200 OK for all requests
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()

	cfg := &swagger.Config{
		BaseURL: server.URL,
		Endpoints: []swagger.EndpointConfig{
			{
				Path:   "/api/ratelimit-test",
				Method: "GET",
			},
		},
		Settings: swagger.Settings{
			RateLimitCheck:     true,
			RateLimitBurstSize: 5,
			TimeoutMs:          1000,
			Concurrency:        2,
			Profiles:           []swagger.FuzzingProfile{swagger.ProfileRandom},
		},
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
	}

	r := newTestRunner(server.Client(), cfg)
	defer r.Close()

	resultsCh := r.Subscribe()

	go func() {
		err := r.Start(context.Background())
		if err != nil {
			t.Errorf("Start failed: %v", err)
		}
	}()

	foundNoRateLimitFinding := false
	timeout := time.After(2 * time.Second)

loop:
	for {
		select {
		case evt, ok := <-resultsCh:
			if !ok {
				break loop
			}
			if evt.Type == EventResult {
				if res, ok := evt.Data.(*swagger.FuzzResult); ok {
					for _, af := range res.AnalyzerFindings {
						if af.RuleID == "swazz/no-rate-limit" {
							foundNoRateLimitFinding = true
						}
					}
				}
			}
			if evt.Type == EventComplete {
				break loop
			}
		case <-timeout:
			t.Fatal("Test timed out waiting for events")
		}
	}

	if !foundNoRateLimitFinding {
		t.Error("Expected to find 'swazz/no-rate-limit' finding, but got none")
	}
}

func TestExecuteRequest_EmptyBodyRandom(t *testing.T) {
	var bodies []string
	var mu sync.Mutex

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		bodyBytes, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(bodyBytes))
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()

	cfg := &swagger.Config{
		BaseURL: server.URL,
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
		Endpoints: []swagger.EndpointConfig{
			{
				Path:   "/test-post",
				Method: "POST",
				Schema: swagger.SchemaProperty{
					Type: "object",
					Properties: map[string]*swagger.SchemaProperty{
						"id":   {Type: "integer"},
						"name": {Type: "string"},
					},
					Required: []string{"id", "name"},
				},
			},
		},
		Settings: swagger.Settings{
			IterationsPerProfile: 60, // 60 iterations makes hitting 15% chance extremely likely
			Concurrency:          1,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom},
		},
	}

	r := newTestRunner(server.Client(), cfg)
	defer r.Close()

	err := r.Start(context.Background())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()

	hasEmptyBody := false
	hasNonEmptyBody := false
	for _, body := range bodies {
		// Clean formatting differences if any (e.g. whitespace, newlines)
		trimmed := strings.TrimSpace(body)
		if trimmed == "{}" {
			hasEmptyBody = true
		} else if strings.Contains(trimmed, `"id"`) && strings.Contains(trimmed, `"name"`) {
			hasNonEmptyBody = true
		}
	}

	if !hasEmptyBody {
		t.Errorf("Expected at least one request to send an empty body '{}' in random profile, got: %v", bodies)
	}
	if !hasNonEmptyBody {
		t.Errorf("Expected at least one request to send a normal populated body, got: %v", bodies)
	}
}

func TestToSSE_OWASPCategoryMapping(t *testing.T) {
	res := &swagger.FuzzResult{
		Status:       500,
		Endpoint:     "/api/test",
		ResolvedPath: "/api/test",
		Method:       "GET",
		AnalyzerFindings: []swagger.AnalysisFinding{
			{
				RuleID:  "swazz/bola-idor",
				Level:   "error",
				Message: "BOLA detected",
			},
		},
	}

	sse := ToSSE(res)

	// Verify parent result OWASPCategory mapping
	expectedResultOWASP := []string{"A10:2025 Mishandling of Exceptional Conditions"}
	if !reflect.DeepEqual(sse.OWASPCategory, expectedResultOWASP) {
		t.Errorf("Expected result OWASPCategory %v, got %v", expectedResultOWASP, sse.OWASPCategory)
	}

	// Verify child analyzer finding OWASPCategory mapping
	if len(sse.AnalyzerFindings) != 1 {
		t.Fatalf("Expected 1 analyzer finding, got %d", len(sse.AnalyzerFindings))
	}
	expectedFindingOWASP := []string{"A01:2025 Broken Access Control"}
	if !reflect.DeepEqual(sse.AnalyzerFindings[0].OWASPCategory, expectedFindingOWASP) {
		t.Errorf("Expected analyzer finding OWASPCategory %v, got %v", expectedFindingOWASP, sse.AnalyzerFindings[0].OWASPCategory)
	}
}

func TestExecuteRequest_PassesBaselineTimeMs(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Simulate a delay so input.Duration > BaselineTimeMs
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	}))
	defer server.Close()

	cfg := &swagger.Config{
		Settings: swagger.Settings{
			AnalyzeResponseBody:    true,
			TimeoutMs:              2000,
			TimeAnomalyThresholdMs: 50, // Small threshold for testing
		},
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
	}

	r := newTestRunner(server.Client(), cfg)
	defer r.Close()

	// Seed the time baseline to something very small (e.g. 5ms)
	r.recordTimeBaseline("GET", "/test", 5)

	// Send a payload that matches Time-Based SQLi
	payload := "SELECT * FROM users WHERE id=1 AND SLEEP(5)"

	res := r.executeRequest(
		context.Background(),
		server.URL, "/test", "/test", "GET",
		nil, nil, payload, swagger.ProfileMalicious, nil, nil, "",
	)

	if res == nil {
		t.Fatal("Expected FuzzResult, got nil")
	}

	foundTimeSQLi := false
	for _, f := range res.AnalyzerFindings {
		if f.RuleID == "swazz/time-based-sqli" {
			foundTimeSQLi = true
		}
	}

	if !foundTimeSQLi {
		t.Errorf("Expected 'swazz/time-based-sqli' finding, got findings: %+v", res.AnalyzerFindings)
	}
}

func TestEndpointTimeBaseline(t *testing.T) {
	baseline := &EndpointTimeBaseline{}

	if baseline.getMedian() != 0 {
		t.Errorf("Expected 0 median for empty baseline, got %d", baseline.getMedian())
	}
	// Call again to hit the b.calculated = true for n == 0
	if baseline.getMedian() != 0 {
		t.Errorf("Expected 0 median for empty baseline, got %d", baseline.getMedian())
	}

	baseline.addTime(100)
	if baseline.getMedian() != 100 {
		t.Errorf("Expected 100 median for single element, got %d", baseline.getMedian())
	}
	// Call again to hit the b.calculated = true
	if baseline.getMedian() != 100 {
		t.Errorf("Expected 100 median for single element, got %d", baseline.getMedian())
	}

	baseline.addTime(200)
	baseline.addTime(300)
	if baseline.getMedian() != 200 {
		t.Errorf("Expected 200 median for 100,200,300, got %d", baseline.getMedian())
	}

	baseline.addTime(400)
	// 100, 200, 300, 400. Median is (200+300)/2 = 250
	if baseline.getMedian() != 250 {
		t.Errorf("Expected 250 median for 100,200,300,400, got %d", baseline.getMedian())
	}
}

func TestRunner_TimeBaseline(t *testing.T) {
	r := &Runner{
		timeBaselines: &sync.Map{},
	}

	median := r.getTimeBaselineMedian("GET", "/test")
	if median != 0 {
		t.Errorf("Expected 0 median for empty baseline, got %d", median)
	}

	r.recordTimeBaseline("GET", "/test", 100)
	r.recordTimeBaseline("GET", "/test", 200)
	r.recordTimeBaseline("GET", "/test", 300)

	median = r.getTimeBaselineMedian("GET", "/test")
	if median != 200 {
		t.Errorf("Expected 200 median, got %d", median)
	}

	median = r.getTimeBaselineMedian("get", "/test")
	if median != 200 {
		t.Errorf("Expected 200 median for lowercase method, got %d", median)
	}
}

func TestRunner_MaxScanDurationTimeout(t *testing.T) {
	// Temporarily override duration unit to millisecond for rapid testing
	scanDurationUnit = time.Millisecond
	defer func() { scanDurationUnit = time.Minute }()

	// Spin up a slow test server that sleeps during request handling
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := &swagger.Config{
		BaseURL: server.URL,
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
		Endpoints: []swagger.EndpointConfig{
			{
				Path:   "/slow",
				Method: "GET",
			},
		},
		Settings: swagger.Settings{
			IterationsPerProfile: 100,
			Concurrency:          1,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom},
			MaxScanDurationMin:   5, // 5 milliseconds (using scanDurationUnit = time.Millisecond)
		},
	}

	r := New(cfg, nil)
	defer r.Close()

	// Capture when it completes
	resultsCh := r.Subscribe()
	done := make(chan bool)
	go func() {
		for evt := range resultsCh {
			if evt.Type == EventComplete {
				break
			}
		}
		done <- true
	}()

	err := r.Start(context.Background())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout waiting for runner to stop on scan duration limit")
	}

	// Verify that the runner actually stopped due to limit and didn't complete all iterations
	stats := r.GetStats()
	if stats.TotalRequests >= 100 {
		t.Errorf("Expected runner to stop early under timeout, but executed all %d iterations", stats.TotalRequests)
	}
}

func TestExecuteRequest_UserAgent(t *testing.T) {
	var lastUserAgent string
	var mu sync.Mutex

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastUserAgent = r.Header.Get("User-Agent")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	r := newTestRunner(&http.Client{Timeout: 5 * time.Second}, &swagger.Config{
		BaseURL: server.URL,
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
	})
	defer r.Close()

	// 1. Without User-Agent in generatedHeaders (should set default)
	r.executeRequest(
		context.Background(),
		server.URL, "/test", "/test", "GET",
		nil, nil, nil, swagger.ProfileRandom, nil, nil, "",
	)

	mu.Lock()
	ua := lastUserAgent
	mu.Unlock()
	if ua != "Swazz/1.0 (+https://github.com/SecH0us3/swazz)" {
		t.Errorf("Expected custom User-Agent, got %q", ua)
	}

	// 2. With User-Agent in generatedHeaders (should retain fuzzed payload value)
	fuzzedUA := "FuzzedUserAgentPayload123"
	genHeaders := map[string]string{
		"User-Agent": fuzzedUA,
	}
	r.executeRequest(
		context.Background(),
		server.URL, "/test", "/test", "GET",
		nil, nil, nil, swagger.ProfileRandom, nil, genHeaders, "",
	)

	mu.Lock()
	ua = lastUserAgent
	mu.Unlock()
	if ua != fuzzedUA {
		t.Errorf("Expected fuzzed User-Agent %q, got %q", fuzzedUA, ua)
	}

	// 3. With User-Agent in global headers (should retain global custom value)
	globalUA := "GlobalUserAgentValue"
	globalHeaders := map[string]string{
		"User-Agent": globalUA,
	}
	r.executeRequest(
		context.Background(),
		server.URL, "/test", "/test", "GET",
		globalHeaders, nil, nil, swagger.ProfileRandom, nil, nil, "",
	)

	mu.Lock()
	ua = lastUserAgent
	mu.Unlock()
	if ua != globalUA {
		t.Errorf("Expected global User-Agent %q, got %q", globalUA, ua)
	}
}

func TestCheckpointResuming(t *testing.T) {
	var requestCount int
	var mu sync.Mutex

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requestCount++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	checkpoint := &swagger.Checkpoint{
		Profile:   "RANDOM",
		Endpoint:  "GET /test2",
		Iteration: 5,
	}

	config := &swagger.Config{
		BaseURL: server.URL,
		Endpoints: []swagger.EndpointConfig{
			{
				Path:   "/test1",
				Method: "GET",
				QueryParams: map[string]*swagger.SchemaProperty{
					"x": {Type: "string"},
				},
			},
			{
				Path:   "/test2",
				Method: "GET",
				QueryParams: map[string]*swagger.SchemaProperty{
					"x": {Type: "string"},
				},
			},
			{
				Path:   "/test3",
				Method: "GET",
				QueryParams: map[string]*swagger.SchemaProperty{
					"x": {Type: "string"},
				},
			},
		},
		Settings: swagger.Settings{
			IterationsPerProfile: 10,
			Concurrency:          1,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom},
			Checkpoint:           checkpoint,
		},
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
	}

	r := newTestRunner(&http.Client{Timeout: 5 * time.Second}, config)
	defer r.Close()

	err := r.Start(context.Background())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	mu.Lock()
	count := requestCount
	mu.Unlock()

	if count != 15 {
		t.Errorf("Expected exactly 15 requests run on resuming, got %d", count)
	}

	stats := r.GetStats()
	if stats.TotalRequests != 30 {
		t.Errorf("Expected stats.TotalRequests to report 30 (including skipped), got %d", stats.TotalRequests)
	}
}

func TestCheckpointWatermark(t *testing.T) {
	r := &Runner{
		doneCh:     make(chan struct{}),
		subs:       make(map[chan Event]struct{}),
		eventQueue: NewMPSCQueue(),
		limiter:    NewConcurrencyLimiter(1),
	}
	r.progress.totalRequests.Store(0)

	// Start the stats aggregator
	p := newStatsPipe()
	r.stats.Store(p)
	go r.statsAggregator(p)

	p.ch <- statsMsg{
		result:           &swagger.FuzzResult{},
		currentIteration: 3,
		totalIterations:  10,
		endpoint:         "GET /test",
		profile:          "RANDOM",
	}
	p.ch <- statsMsg{
		result:           &swagger.FuzzResult{},
		currentIteration: 1,
		totalIterations:  10,
		endpoint:         "GET /test",
		profile:          "RANDOM",
	}
	p.ch <- statsMsg{
		result:           &swagger.FuzzResult{},
		currentIteration: 2,
		totalIterations:  10,
		endpoint:         "GET /test",
		profile:          "RANDOM",
	}

	time.Sleep(200 * time.Millisecond)
	stats := r.GetStats()
	if stats.Progress.CurrentIteration != 3 {
		t.Errorf("Expected watermark iteration to be 3, got %d", stats.Progress.CurrentIteration)
	}

	p.ch <- statsMsg{
		result:           &swagger.FuzzResult{},
		currentIteration: 5,
		totalIterations:  10,
		endpoint:         "GET /test",
		profile:          "RANDOM",
	}
	time.Sleep(200 * time.Millisecond)
	stats = r.GetStats()
	if stats.Progress.CurrentIteration != 3 {
		t.Errorf("Expected watermark iteration to remain 3 because 4 is missing, got %d", stats.Progress.CurrentIteration)
	}

	p.ch <- statsMsg{
		result:           &swagger.FuzzResult{},
		currentIteration: 4,
		totalIterations:  10,
		endpoint:         "GET /test",
		profile:          "RANDOM",
	}
	time.Sleep(200 * time.Millisecond)
	stats = r.GetStats()
	if stats.Progress.CurrentIteration != 5 {
		t.Errorf("Expected watermark iteration to jump to 5 once 4 completed, got %d", stats.Progress.CurrentIteration)
	}

	r.stopStats()
}

func TestInitRun_MCPMethodFuzzing(t *testing.T) {
	enabled := true
	cfg := &swagger.Config{
		MCPServer: &swagger.MCPServerConfig{
			Type: "http",
			URL:  "http://127.0.0.1:8788/mcp",
		},
		Settings: swagger.Settings{
			EnableMCPMethodFuzzing: &enabled,
		},
	}
	r := New(cfg, &http.Client{})
	defer r.Close()
	r.mcpClient = &fakeMCPClient{}

	ctx, err := r.initRun(context.Background())
	if err != nil {
		t.Fatalf("initRun failed: %v", err)
	}
	defer r.finaliseRun()
	_ = ctx

	// Verify that probe endpoints are present
	hasProtoProbe := false
	hasTraversalProbe := false
	for _, ep := range r.config.Endpoints {
		if ep.Path == "mcp://tool/__proto__" {
			hasProtoProbe = true
		}
		if ep.Path == "mcp://tool/../../../etc/passwd" {
			hasTraversalProbe = true
		}
	}
	if !hasProtoProbe {
		t.Errorf("expected mcp://tool/__proto__ probe endpoint in config")
	}
	if !hasTraversalProbe {
		t.Errorf("expected mcp://tool/../../../etc/passwd probe endpoint in config")
	}
}

func TestRunner_RunPreScanLLM(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"choices": [{
				"message": {
					"content": "[\"ai_injected_sqli\", \"ai_injected_xss\"]"
				}
			}]
		}`))
	}))
	defer ts.Close()

	t.Setenv("GOOGLE_API_KEY", "test-key")

	cfg := &swagger.Config{
		Endpoints: []swagger.EndpointConfig{
			{
				Path:   "/api/v1/search",
				Method: "GET",
				QueryParams: map[string]*swagger.SchemaProperty{
					"q": {Type: "string"},
				},
				PathParams: map[string]*swagger.SchemaProperty{
					"id": {Type: "integer"},
				},
				HeaderParams: map[string]*swagger.SchemaProperty{
					"X-Auth": {Type: "string"},
				},
				Schema: swagger.SchemaProperty{
					Properties: map[string]*swagger.SchemaProperty{
						"filter": {Type: "string"},
					},
				},
			},
		},
		Settings: swagger.Settings{
			UseLLMPrepass: true,
			AIGatewayURL:  ts.URL,
			CFAigToken:    "test-token",
		},
		Security: swagger.SecurityConfig{AllowPrivateIPs: true},
	}

	r := New(cfg, &http.Client{})
	defer r.Close()

	r.runPreScanLLM(context.Background())

	require.NotNil(t, r.config.Dictionaries)
	require.Len(t, r.config.Dictionaries["custom_llm"], 2)
	assert.Equal(t, "ai_injected_sqli", r.config.Dictionaries["custom_llm"][0])
}

func TestRunner_GetGRPCClient_Caching(t *testing.T) {
	r := &Runner{}
	defer r.Close()

	c1 := r.getGRPCClient("127.0.0.1:50051", false, nil)
	require.NotNil(t, c1)

	c2 := r.getGRPCClient("127.0.0.1:50051", false, nil)
	assert.Same(t, c1, c2)
}

func TestRunner_Start_AlreadyRunning(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	cfg := &swagger.Config{
		BaseURL: server.URL,
		Security: swagger.SecurityConfig{
			AllowPrivateIPs: true,
		},
		Endpoints: []swagger.EndpointConfig{
			{Path: "/test", Method: "GET"},
		},
		Settings: swagger.Settings{
			IterationsPerProfile: 50,
			Concurrency:          1,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom},
		},
	}
	r := New(cfg, nil)
	defer r.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = r.Start(context.Background())
	}()

	// Wait for runner to start
	time.Sleep(20 * time.Millisecond)

	// Second start should fail
	err := r.Start(context.Background())
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "already running")

	r.Stop()
	wg.Wait()
}

// UnlockConfig is called by every request that extracts a variable from a response. It used to
// replace r.detector, which raced with the workers reading it and threw away the IDs harvested
// so far.
func TestUnlockConfig_KeepsDetector(t *testing.T) {
	r := New(&swagger.Config{Settings: swagger.DefaultSettings()}, &http.Client{})
	defer r.Close()
	d := r.detector.Load()
	r.LockConfig()
	r.UnlockConfig()
	assert.Same(t, d, r.detector.Load())
}

// boladetectorScan runs a scan against a target where GET /items returns an ID in its body and
// GET /items/{itemId} only answers 2xx for that ID. It returns the paths the target saw.
func boladetectorScan(t *testing.T, concurrency, iterations int) []string {
	t.Helper()
	const harvestedID = "harvested-42"
	var mu sync.Mutex
	var seen []string
	var hits atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/items", func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// A new token each time, so every response rewrites the variable (LockConfig/UnlockConfig).
		_, _ = fmt.Fprintf(w, `{"id":"%s","token":"t-%d"}`, harvestedID, n)
	})
	mux.HandleFunc("/items/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/"+harvestedID) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"` + harvestedID + `","owner":"a"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	settings := swagger.DefaultSettings()
	settings.Profiles = []swagger.FuzzingProfile{swagger.ProfileRandom}
	settings.IterationsPerProfile = iterations
	settings.Concurrency = concurrency
	settings.BOLATesting = true

	r := New(&swagger.Config{
		BaseURL:  ts.URL,
		Settings: settings,
		Security: swagger.SecurityConfig{AllowPrivateIPs: true},
		Endpoints: []swagger.EndpointConfig{
			{Path: "/items", Method: "GET", ExtractVariables: map[string]string{"$.token": "TOKEN"}},
			{Path: "/items/{itemId}", Method: "GET", PathParams: map[string]*swagger.SchemaProperty{"itemId": {Type: "string"}}},
		},
	}, ts.Client())
	defer r.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	require.NoError(t, r.Start(ctx))
	require.Positive(t, hits.Load())

	mu.Lock()
	defer mu.Unlock()
	return append([]string(nil), seen...)
}

// An ID harvested during the fuzz loop reaches the BOLA phase: the endpoint that never answered
// 2xx is tried with it. The phase used to run on a new, empty detector.
func TestBolaPhase_UsesIDsHarvestedDuringFuzzing(t *testing.T) {
	paths := boladetectorScan(t, 1, 1)
	assert.Contains(t, paths, "/items/harvested-42")
}

// Variable extraction (LockConfig/UnlockConfig) runs concurrently with other workers harvesting
// through r.detector; run with -race.
func TestHarvest_ConcurrentWithVariableExtraction(t *testing.T) {
	assert.Contains(t, boladetectorScan(t, 8, 30), "/items/harvested-42")
}

// Two scans run at once on one agent: starting and ending one must not wipe, or consume, the OOB
// tokens and SSTI expressions the other is still waiting on.
func TestRunStores_ConcurrentRunsDoNotClearEachOther(t *testing.T) {
	a := New(&swagger.Config{RunID: "run-a"}, nil)
	defer a.Close()
	b := New(&swagger.Config{RunID: "run-b"}, nil)
	defer b.Close()

	a.oobStore.RegisterUUID("token-a", &oob.OOBContext{SessionID: "run-a", Endpoint: "GET /a"})
	a.sstiStore.Register("{{23*37}}", sstistore.SSTIContext{RawExpr: "23*37", Expected: "851"})

	_, err := b.initRun(context.Background())
	require.NoError(t, err)
	b.finaliseRun()

	assert.Equal(t, 1, a.oobStore.Size(), "run b's start or end cleared run a's OOB tokens")
	_, ok := a.sstiStore.Get("{{23*37}}")
	assert.True(t, ok, "run b's start or end cleared run a's SSTI expressions")

	// A callback routed to run b does not consume run a's token.
	b.HandleOOBTrigger("token-a")
	assert.Equal(t, 1, a.oobStore.Size())

	// Run b's analyzer does not match run a's expressions; run a's does.
	input := &analyzer.AnalysisInput{
		SentPayload:  "{{23*37}}",
		ResponseBody: []byte("Hello 851!"),
		Profile:      swagger.ProfileMalicious,
	}
	assert.True(t, hasFinding(a.analyzer.Analyze(input), "swazz/ssti-leak"))
	assert.False(t, hasFinding(b.analyzer.Analyze(input), "swazz/ssti-leak"))
}

func TestRunStores_ClearedWhenTheRunStartsAndEnds(t *testing.T) {
	r := New(&swagger.Config{RunID: "run-c"}, nil)
	defer r.Close()

	r.oobStore.RegisterUUID("stale", &oob.OOBContext{SessionID: "run-c"})
	r.sstiStore.Register("stale", sstistore.SSTIContext{})
	_, err := r.initRun(context.Background())
	require.NoError(t, err)
	assert.Zero(t, r.oobStore.Size(), "a previous run's tokens survived the start")
	_, ok := r.sstiStore.Get("stale")
	assert.False(t, ok)

	r.oobStore.RegisterUUID("pending", &oob.OOBContext{SessionID: "run-c"})
	r.sstiStore.Register("pending", sstistore.SSTIContext{})
	r.finaliseRun()
	assert.Zero(t, r.oobStore.Size(), "the run's tokens outlived it")
	_, ok = r.sstiStore.Get("pending")
	assert.False(t, ok)
}

// The generators a run builds register what they send in that run's stores.
func TestNewGenerator_RegistersInTheRunsStores(t *testing.T) {
	r := New(&swagger.Config{RunID: "run-d"}, nil)
	defer r.Close()

	gen := r.newGenerator(swagger.ProfileMalicious, "GET /d")
	assert.Equal(t, "run-d", gen.RunID)
	assert.Equal(t, "GET /d", gen.Endpoint)
	assert.Same(t, r.oobStore, gen.OOBStore)
	assert.Same(t, r.sstiStore, gen.SSTIStore)
}

func hasFinding(findings []swagger.AnalysisFinding, rule string) bool {
	for _, f := range findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

// Time a scan spends held (the agent's coordinator is away) is not counted against its maximum
// duration: a hold pauses the scan, it must not end it.
func TestRunner_MaxScanDurationExcludesHeldTime(t *testing.T) {
	scanDurationUnit = time.Millisecond
	defer func() { scanDurationUnit = time.Minute }()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	r := New(&swagger.Config{
		BaseURL:   server.URL,
		Security:  swagger.SecurityConfig{AllowPrivateIPs: true},
		Endpoints: []swagger.EndpointConfig{{Path: "/fast", Method: "GET"}},
		Settings: swagger.Settings{
			IterationsPerProfile: 5,
			Concurrency:          1,
			Profiles:             []swagger.FuzzingProfile{swagger.ProfileRandom},
			MaxScanDurationMin:   1000, // 1s here: the scan itself needs far less, even under -race
			// The pre-scan WAF check calls the real WAF-checker API and does not wait for a hold:
			// a slow network outlasted the hold, ran into the scan's time and stopped it.
			EnableWAFCheck: boolPtr(false),
		},
	}, nil)
	defer r.Close()

	r.Hold()
	done := make(chan error, 1)
	go func() { done <- r.Start(context.Background()) }()
	time.Sleep(1300 * time.Millisecond) // held past the maximum
	assert.False(t, r.stopped(), "stopped while held")
	r.Release()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the released scan did not finish")
	}
	assert.False(t, r.stopped(), "the held time was charged to the scan")
	assert.GreaterOrEqual(t, r.heldFor(), 1300*time.Millisecond)
}
