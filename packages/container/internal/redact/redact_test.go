// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package redact

import "testing"

func TestSecret(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"":                        "",
		"pass":                    "****",
		"secret":                  "****",
		"secret123":               "se...23",
		"Bearer 1234":             "Bearer ****",
		"bearer abcdefgh":         "Bearer abc...fgh",
		"eyJhbGciOiJIUzI1NiJ9.xy": "ey...xy",
		"Bearer     abc":          "Bearer ****", // extra spaces do not lengthen the secret
		"BEARER abcdefgh":         "Bearer abc...fgh",
		"пароль-секрет":           "па...ет", // cut between runes, never inside one
		"пароль":                  "****",
	}
	for in, want := range cases {
		if got := Secret(in); got != want {
			t.Errorf("Secret(%q) = %q, want %q", in, got, want)
		}
	}
}
