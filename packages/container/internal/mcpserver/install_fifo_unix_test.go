// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

//go:build !windows

package mcpserver

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFIFORejectedWithoutBlockingUnix(t *testing.T) {
	env, home, _ := testEnv(t, "linux")
	env.LookPath = func(string) (string, error) { return "", errors.New("not found") }
	fifoPath := filepath.Join(home, ".claude.json")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0600))

	_, err := Install(env, InstallOptions{
		Client:  "claude-code",
		Scope:   ScopeUser,
		Name:    "swazz",
		Command: "/opt/homebrew/bin/swazz-engine",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "non-regular")
}
