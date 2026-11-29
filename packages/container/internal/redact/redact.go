// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

// Package redact masks secret values (tokens, keys, passwords) before they are logged or written
// into a finding. It is the one masking rule the runner's logs and the analyzers' evidence share,
// so a report never shows more of a secret than a log line does.
package redact

import (
	"strings"
	"unicode/utf8"
)

// Secret masks s, keeping only enough of it to tell two secrets apart: a "Bearer " prefix and the
// first and last characters of the secret. A secret of six characters or fewer is masked whole.
// Characters are counted as runes, so a non-ASCII secret is never cut inside a character.
func Secret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) >= 7 && strings.EqualFold(s[:7], "bearer ") {
		// Extra spaces after the scheme do not count towards the secret's length.
		return "Bearer " + keepEnds(strings.TrimLeft(s[7:], " "), 3)
	}
	return keepEnds(s, 2)
}

// keepEnds is s with all but its first and last n runes elided, or "****" for six runes or fewer.
func keepEnds(s string, n int) string {
	if utf8.RuneCountInString(s) <= 6 {
		return "****"
	}
	r := []rune(s)
	return string(r[:n]) + "..." + string(r[len(r)-n:])
}
