// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"swazz-engine/internal/runner"
	"swazz-engine/internal/safenet"
	"swazz-engine/internal/swagger"
)

// retestTimeout bounds one retest, auth sequence included; the coordinator gives up at 30 s.
const retestTimeout = 25 * time.Second

// maxConcurrentRetests bounds the retests one runner works on at once.
const maxConcurrentRetests = 4

// retestProjectConfig is the part of the dashboard's project config a retest needs. It is
// decoded on its own, not through config.BuildRunnerConfig, which would download the specs.
type retestProjectConfig struct {
	BaseURL        string                          `json:"base_url"`
	GlobalHeaders  map[string]string               `json:"global_headers"`
	Headers        map[string]string               `json:"headers"`
	Cookies        map[string]string               `json:"cookies"`
	Settings       json.RawMessage                 `json:"settings"`
	AuthSequence   []swagger.AuthStep              `json:"auth_sequence"`
	AuthIdentities map[string]swagger.AuthIdentity `json:"auth_identities"`
	Security       swagger.SecurityConfig          `json:"security"`
}

// retestConfigFromJSON builds the runner config a retest runs with, validated like a run's.
func retestConfigFromJSON(raw json.RawMessage) (*swagger.Config, error) {
	var p retestProjectConfig
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("invalid project config: %w", err)
	}
	settings := swagger.DefaultSettings()
	if len(p.Settings) > 0 && string(p.Settings) != "null" {
		if err := json.Unmarshal(p.Settings, &settings); err != nil {
			return nil, fmt.Errorf("invalid project settings: %w", err)
		}
	}
	headers := map[string]string{}
	for k, v := range p.Headers {
		headers[k] = v
	}
	for k, v := range p.GlobalHeaders {
		headers[k] = v
	}
	if p.Cookies == nil {
		p.Cookies = map[string]string{}
	}
	if safenet.AllowLocalNetwork {
		p.Security.AllowPrivateIPs = true
	}
	cfg := &swagger.Config{
		BaseURL:        p.BaseURL,
		GlobalHeaders:  headers,
		Cookies:        p.Cookies,
		Settings:       settings,
		AuthSequence:   p.AuthSequence,
		AuthIdentities: p.AuthIdentities,
		Security:       p.Security,
		Variables:      map[string]any{},
	}
	if cfg.BaseURL == "" {
		return nil, fmt.Errorf("the project has no base URL")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// handleRetestRequest sends one finding's request again (runner.Retest) and replies with a
// retest_result carrying the same reqId.
func (d *AgentDispatcher) handleRetestRequest(wsMsg WSMessageIn) {
	reqID := wsMsg.ReqID
	var p struct {
		Config  json.RawMessage      `json:"config"`
		Request runner.RetestRequest `json:"request"`
	}
	if err := json.Unmarshal(wsMsg.Payload, &p); err != nil {
		d.replyRetest(reqID, nil, "invalid retest request")
		return
	}
	select {
	case d.retestSem <- struct{}{}:
	default:
		d.replyRetest(reqID, nil, "the runner is busy with other retests; try again in a moment")
		return
	}
	go func() { // #nosec G118 -- the retest is bounded by retestTimeout and retestSem
		defer func() { <-d.retestSem }()
		cfg, err := retestConfigFromJSON(p.Config)
		if err != nil {
			d.replyRetest(reqID, nil, err.Error())
			return
		}
		timeout := time.Duration(cfg.Settings.TimeoutMs) * time.Millisecond
		if timeout <= 0 || timeout > retestTimeout {
			timeout = retestTimeout
		}
		var client *http.Client
		if cfg.Security.AllowPrivateIPs || safenet.AllowLocalNetwork {
			client = &http.Client{Timeout: timeout}
		} else {
			client = safenet.NewSafeHTTPClient(timeout)
		}
		ctx, cancel := context.WithTimeout(context.Background(), retestTimeout)
		defer cancel()
		logInfo("[Retest] %s %s as %s (%d finding(s))", p.Request.Method, p.Request.Endpoint, displayRetestIdentity(p.Request.Identity), len(p.Request.RuleIDs))
		out := runner.Retest(ctx, cfg, client, p.Request)
		d.replyRetest(reqID, &out, "")
	}()
}

func displayRetestIdentity(identity string) string {
	if identity == "" {
		return "User A"
	}
	return identity
}

func (d *AgentDispatcher) replyRetest(reqID string, out *runner.RetestOutcome, errMsg string) {
	var payload any = out
	if errMsg != "" {
		payload = map[string]string{"error": errMsg}
	}
	d.queueReply(map[string]any{
		"type":    "retest_result",
		"reqId":   reqID,
		"payload": payload,
	})
}
