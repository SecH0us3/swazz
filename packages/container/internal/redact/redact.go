// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// Package redact masks secret values (tokens, keys, passwords) before they are logged or written
// into a finding. It is the one masking rule the runner's logs and the analyzers' evidence share,
// so a report never shows more of a secret than a log line does.
package redact

import "strings"

// Secret masks s, keeping only enough of it to tell two secrets apart: a "Bearer " prefix and the
// first and last characters of the secret. A secret of six characters or fewer is masked whole.
func Secret(s string) string {
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(s), "bearer ") {
		token := s[7:]
		if len(token) <= 6 {
			return "Bearer ****"
		}
		return "Bearer " + token[:3] + "..." + token[len(token)-3:]
	}
	if len(s) <= 6 {
		return "****"
	}
	return s[:2] + "..." + s[len(s)-2:]
}
