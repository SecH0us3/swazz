// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"net/http"
	"strings"
	"testing"

	"swazz-engine/internal/config"
	"swazz-engine/internal/swagger"
)

func TestRedactHeaderMapAndHTTPHeader(t *testing.T) {
	extra := map[string]string{"X-Custom-Tenant": "secret-tenant-val"}
	in := map[string]string{
		"Authorization":   "Bearer super_secret_jwt_token_12345",
		"X-API-Key":       "ak_live_9876543210",
		"Cookie":          "sid=abcdef123456",
		"X-Custom-Tenant": "tenant-secret-999",
		"Content-Type":    "application/json",
		"X-Request-Id":    "req-42",
	}

	out := RedactHeaderMap(in, extra)
	for _, k := range []string{"Authorization", "X-API-Key", "Cookie", "X-Custom-Tenant"} {
		if out[k] == in[k] {
			t.Fatalf("expected header %q to be redacted, got %q", k, out[k])
		}
		if strings.Contains(out[k], "super_secret") || strings.Contains(out[k], "9876543210") || strings.Contains(out[k], "tenant-secret-999") {
			t.Fatalf("secret leaked in redacted header %q: %q", k, out[k])
		}
	}
	if out["Content-Type"] != "application/json" {
		t.Fatalf("unexpected Content-Type: %q", out["Content-Type"])
	}
	if out["X-Request-Id"] != "req-42" {
		t.Fatalf("unexpected X-Request-Id: %q", out["X-Request-Id"])
	}

	h := http.Header{}
	h.Add("Set-Cookie", "session=very_secret_cookie_value; HttpOnly")
	h.Add("X-Server-Key", "sk-1234567890")
	h.Add("Content-Type", "text/plain")
	hOut := RedactHTTPHeader(h, nil)
	if strings.Contains(hOut["Set-Cookie"], "very_secret_cookie_value") {
		t.Fatalf("Set-Cookie was not redacted: %q", hOut["Set-Cookie"])
	}
	if strings.Contains(hOut["X-Server-Key"], "1234567890") {
		t.Fatalf("X-Server-Key was not redacted: %q", hOut["X-Server-Key"])
	}
	if hOut["Content-Type"] != "text/plain" {
		t.Fatalf("unexpected Content-Type: %q", hOut["Content-Type"])
	}
}

func TestSanitizeUntrustedTextAndEvidencePreview(t *testing.T) {
	raw := "hello\x00\x07\x1b[31mworld\nline2\t\x7f!"
	clean, trunc := SanitizeUntrustedText(raw, 1024)
	if trunc {
		t.Fatalf("unexpected truncation")
	}
	if strings.ContainsAny(clean, "\x00\x07\x1b\x7f") {
		t.Fatalf("control bytes remained in %q", clean)
	}
	if !strings.Contains(clean, "\n") || !strings.Contains(clean, "\t") {
		t.Fatalf("expected newline and tab preserved in %q", clean)
	}

	long := strings.Repeat("абвг", 100) // multi-byte UTF-8
	cut, wasTrunc := SanitizeUntrustedText(long, 15)
	if !wasTrunc || len(cut) > 15 {
		t.Fatalf("expected truncation <= 15 bytes, got len=%d trunc=%v", len(cut), wasTrunc)
	}

	prev := EvidencePreview(strings.Repeat("x\n", 150), 200)
	if len([]rune(prev)) > 200 {
		t.Fatalf("preview exceeded 200 runes: %d", len([]rune(prev)))
	}
	if strings.Contains(prev, "\n") {
		t.Fatalf("preview should be single-line: %q", prev)
	}
}

func TestBuildConfigSummaryJSON_NoSecrets(t *testing.T) {
	cliCfg := &config.CliConfig{
		BaseURL:     "https://api.example.com",
		SwaggerURLs: []string{"https://api.example.com/openapi.json"},
		Headers:     map[string]string{"Authorization": "Bearer TOP_SECRET_TOKEN"},
		Cookies:     map[string]string{"sid": "TOP_SECRET_COOKIE"},
		Variables:   map[string]any{"api_secret": "TOP_SECRET_VAR"},
		LicenseKey:  "TOP_SECRET_LICENSE",
		AuthSequence: []swagger.AuthStep{
			{URL: "/login", Body: map[string]string{"password": "TOP_SECRET_PASSWORD"}},
		},
		AuthIdentities: map[string]swagger.AuthIdentity{
			"userB": {Headers: map[string]string{"Authorization": "Bearer USER_B_SECRET"}},
		},
		Settings: swagger.DefaultSettings(),
	}

	summary := BuildConfigSummaryJSON(cliCfg, 5, 120, "anomalies", 10000)
	for _, secret := range []string{"TOP_SECRET_TOKEN", "TOP_SECRET_COOKIE", "TOP_SECRET_VAR", "TOP_SECRET_LICENSE", "TOP_SECRET_PASSWORD", "USER_B_SECRET"} {
		if strings.Contains(summary, secret) {
			t.Fatalf("secret %q leaked into config summary: %s", secret, summary)
		}
	}
	if !strings.Contains(summary, "Authorization") || !strings.Contains(summary, "sid") {
		t.Fatalf("expected header/cookie names in summary: %s", summary)
	}
}
