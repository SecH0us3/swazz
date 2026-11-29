// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package swagger

import (
	"encoding/json"
	"testing"
	"time"
)

func boolPtr(b bool) *bool { return &b }

func TestSettings_FeatureFlagsDefaultTrue(t *testing.T) {
	t.Parallel()
	// Unset pointer defaults to enabled.
	if !(Settings{}).WAFCheckEnabled() {
		t.Error("WAFCheckEnabled should default to true when unset")
	}
	if !(Settings{}).MCPMethodFuzzingEnabled() {
		t.Error("MCPMethodFuzzingEnabled should default to true when unset")
	}
	// Explicit values are honoured.
	if (Settings{EnableWAFCheck: boolPtr(false)}).WAFCheckEnabled() {
		t.Error("WAFCheckEnabled should be false when explicitly disabled")
	}
	if !(Settings{EnableWAFCheck: boolPtr(true)}).WAFCheckEnabled() {
		t.Error("WAFCheckEnabled should be true when explicitly enabled")
	}
	if (Settings{EnableMCPMethodFuzzing: boolPtr(false)}).MCPMethodFuzzingEnabled() {
		t.Error("MCPMethodFuzzingEnabled should be false when explicitly disabled")
	}
}

func TestAutoChainingEnabledDefaultAndOverride(t *testing.T) {
	var s Settings
	if !s.AutoChainingEnabled() {
		t.Fatal("expected AutoChainingEnabled() to default to true when nil")
	}
	f := false
	s.EnableAutoChaining = &f
	if s.AutoChainingEnabled() {
		t.Fatal("expected AutoChainingEnabled() to return false when explicitly false")
	}
	tr := true
	s.EnableAutoChaining = &tr
	if !s.AutoChainingEnabled() {
		t.Fatal("expected AutoChainingEnabled() to return true when explicitly true")
	}
}

func TestUploadFollowUpEnabledDefaultAndOverride(t *testing.T) {
	var s Settings
	if !s.UploadFollowUpEnabled() {
		t.Fatal("expected UploadFollowUpEnabled() to default to true when nil")
	}
	f := false
	s.EnableUploadFollowUp = &f
	if s.UploadFollowUpEnabled() {
		t.Fatal("expected UploadFollowUpEnabled() to return false when explicitly false")
	}
	tr := true
	s.EnableUploadFollowUp = &tr
	if !s.UploadFollowUpEnabled() {
		t.Fatal("expected UploadFollowUpEnabled() to return true when explicitly true")
	}
}

func TestSettings_WeakTokenMaxLifetime(t *testing.T) {
	t.Parallel()
	cases := []struct {
		hours int
		want  time.Duration
		on    bool
	}{
		{0, 24 * time.Hour, true},
		{1, time.Hour, true},
		{720, 720 * time.Hour, true},
		{-1, 0, false},
		{1 << 40, maxWeakTokenLifetimeHours * time.Hour, true}, // no overflow
	}
	for _, c := range cases {
		got, on := Settings{WeakTokenMaxLifetimeHours: c.hours}.WeakTokenMaxLifetime()
		if got != c.want || on != c.on {
			t.Errorf("hours=%d: got (%v, %v), want (%v, %v)", c.hours, got, on, c.want, c.on)
		}
	}
	var s Settings
	if err := json.Unmarshal([]byte(`{"weak_token_max_lifetime_hours": 72}`), &s); err != nil || s.WeakTokenMaxLifetimeHours != 72 {
		t.Fatalf("json key not read: %v %d", err, s.WeakTokenMaxLifetimeHours)
	}
}
