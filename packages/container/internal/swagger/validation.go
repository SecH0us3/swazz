// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package swagger

import (
	"fmt"
	"net/url"

	"swazz-engine/internal/privilege"
)

// Validate checks settings fields for sanity.
func (s *Settings) Validate() error {
	if s.Concurrency < 0 {
		return fmt.Errorf("concurrency must be greater than or equal to 0")
	}
	if s.TimeoutMs < 0 {
		return fmt.Errorf("timeout_ms must be greater than or equal to 0")
	}
	if s.MaxNodesBudget <= 0 {
		s.MaxNodesBudget = 50000
	}
	if s.MaxDepthLimit <= 0 {
		s.MaxDepthLimit = 64
	}
	for _, profile := range s.Profiles {
		if profile != ProfileRandom && profile != ProfileBoundary && profile != ProfileMalicious {
			return fmt.Errorf("invalid profile: %q (must be RANDOM, BOUNDARY, or MALICIOUS)", profile)
		}
	}
	if err := privilege.ValidateRole(s.PrimaryIdentityRole); err != nil {
		return fmt.Errorf("settings.primary_identity_role: %w", err)
	}
	return nil
}

// ValidateAuthIdentities checks each identity's role and deny patterns. It fails closed: a
// pattern swazz cannot read would otherwise silently match nothing.
func ValidateAuthIdentities(ids map[string]AuthIdentity) error {
	for name, id := range ids {
		if err := privilege.ValidateRole(id.Role); err != nil {
			return fmt.Errorf("auth_identities.%s.role: %w", name, err)
		}
		if _, err := privilege.ParseDenyRules(id.Deny); err != nil {
			return fmt.Errorf("auth_identities.%s.deny: %w", name, err)
		}
	}
	return nil
}

// Validate checks the full configuration for sanity.
func (c *Config) Validate() error {
	if err := c.Settings.Validate(); err != nil {
		return err
	}
	if err := ValidateAuthIdentities(c.AuthIdentities); err != nil {
		return err
	}
	if err := ValidateBaseURL(c.BaseURL); err != nil {
		return err
	}
	return nil
}

// ValidateBaseURL ensures the base URL is valid and has http/https/grpc/grpcs scheme if present.
func ValidateBaseURL(baseURL string) error {
	if baseURL != "" {
		if IsGRPCURL(baseURL) {
			return nil
		}
		u, err := url.Parse(baseURL)
		if err != nil {
			return fmt.Errorf("invalid base_url: %w", err)
		}
		// ws/wss belong here: executor_http.go routes them to the WebSocket executor
		// and docs/usage.md documents them as base_url values, but they were missing
		// from this list, so the documented flow was rejected before it could run.
		switch u.Scheme {
		case "http", "https", "grpc", "grpcs", "ws", "wss":
		default:
			return fmt.Errorf("base_url must have a valid http, https, ws, wss, grpc, or grpcs scheme")
		}
	}
	return nil
}
