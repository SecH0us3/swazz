// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"swazz-engine/internal/license"
	"swazz-engine/internal/logger"
	"swazz-engine/internal/mcpserver"
)

func runMCPServer(args []string) {
	if err := runMCPServerErr(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runMCPServerErr(args []string) error {
	// Preserve original stdout exclusively for JSON-RPC 2.0 responses and
	// redirect any incidental stdout writes to stderr.
	protoOut := os.Stdout
	os.Stdout = os.Stderr
	logger.SetNoColor(true)

	defaultDB, err := mcpserver.DefaultDBPath()
	if err != nil {
		defaultDB = ""
	}

	flags := flag.NewFlagSet("mcp", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	dbPath := flags.String("db", defaultDB, "Path to SQLite database (default: ~/.swazz/mcp-runs.db, or :memory:)")
	allowPrivateIPs := flags.Bool("allow-private-ips", false, "Allow scanning private/loopback IP addresses (default: false)")
	enableWAFCheck := flags.Bool("enable-waf-check", false, "Enable external pre-scan WAF fingerprinting via waf.secmy.app (default: false)")
	maxConcurrentScans := flags.Int("max-concurrent-scans", 2, "Maximum concurrent scans (default: 2, max: 4)")
	maxBodyBytes := flags.Int("max-body-bytes", 16384, "Maximum stored/returned body bytes per item (default: 16384, max: 65536)")
	maxStoredRuns := flags.Int("max-stored-runs", 100, "Maximum finished scan runs to retain in SQLite (default: 100, max: 10000)")
	logLevel := flags.String("log-level", "info", "Log level: debug, info, warn, error")

	if err := flags.Parse(args); err != nil {
		return err
	}

	if *maxConcurrentScans < 1 || *maxConcurrentScans > 4 {
		return fmt.Errorf("--max-concurrent-scans must be between 1 and 4 (got %d)", *maxConcurrentScans)
	}
	if *maxBodyBytes < 256 || *maxBodyBytes > 65536 {
		return fmt.Errorf("--max-body-bytes must be between 256 and 65536 (got %d)", *maxBodyBytes)
	}
	if *maxStoredRuns < 1 || *maxStoredRuns > 10000 {
		return fmt.Errorf("--max-stored-runs must be between 1 and 10000 (got %d)", *maxStoredRuns)
	}

	logger.SetLevelByName(*logLevel)

	var activeLicense *license.License
	if lic, err := license.LoadAndVerify(""); err != nil {
		logger.Warn("License verification failed: %v (running in community mode)", err)
	} else {
		activeLicense = lic
	}
	gate := license.GateFromLicense(activeLicense)

	store, err := mcpserver.OpenStore(*dbPath)
	if err != nil {
		return fmt.Errorf("failed to open MCP SQLite store: %w", err)
	}
	defer func() {
		_ = store.Close()
	}()

	manager := mcpserver.NewManager(store, mcpserver.ManagerConfig{
		AllowPrivateIPs:    *allowPrivateIPs,
		EnableWAFCheck:     *enableWAFCheck,
		MaxConcurrentScans: *maxConcurrentScans,
		MaxBodyBytes:       *maxBodyBytes,
		MaxStoredRuns:      *maxStoredRuns,
		Gate:               gate,
	})

	srv := mcpserver.NewServer(os.Stdin, protoOut, manager, store, Version)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	runErr := srv.Run(ctx)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = manager.Shutdown(shutdownCtx)

	return runErr
}
