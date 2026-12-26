// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

//go:build !windows

package mcpserver

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStartScan_RejectsFIFOConfigPathImmediately(t *testing.T) {
	store, err := OpenStore(":memory:")
	require.NoError(t, err)
	defer store.Close()

	mgr := NewManager(store, ManagerConfig{AllowPrivateIPs: true})
	fifoPath := filepath.Join(t.TempDir(), "evil.fifo")
	require.NoError(t, syscall.Mkfifo(fifoPath, 0600))

	done := make(chan error, 1)
	go func() {
		_, scanErr := mgr.StartScan(context.Background(), ScanStartRequest{
			ConfigPath: fifoPath,
		})
		done <- scanErr
	}()

	select {
	case scanErr := <-done:
		require.Error(t, scanErr)
		assert.Contains(t, scanErr.Error(), "non-regular")
	case <-time.After(1 * time.Second):
		t.Fatal("StartScan hung on FIFO config_path")
	}
}

func TestOpenStore_FilePermissions0600(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "runs.db")
	store, err := OpenStore(dbPath)
	require.NoError(t, err)
	defer store.Close()

	info, err := os.Stat(dbPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
}
