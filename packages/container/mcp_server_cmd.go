// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"swazz-engine/internal/license"
	"swazz-engine/internal/logger"
	"swazz-engine/internal/mcpserver"
)

func runMCPServer(args []string) {
	if err := runMCPCommand(args, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runMCPCommand(args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		first := args[0]
		if first == "-h" || first == "--help" {
			printMCPHelp(stdout)
			return nil
		}
		if !strings.HasPrefix(first, "-") {
			switch first {
			case "install":
				return runMCPInstall(args[1:], stdout, stderr)
			case "uninstall":
				return runMCPUninstall(args[1:], stdout, stderr)
			case "status":
				return runMCPStatus(args[1:], stdout, stderr)
			case "help":
				printMCPHelp(stdout)
				return nil
			default:
				return fmt.Errorf("unknown mcp subcommand %q (expected install, uninstall, status, or help)", first)
			}
		}
	}
	return runMCPServerErr(args)
}

func printMCPHelp(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  swazz-engine mcp [server-flags]        Start local stdio MCP server (default)")
	fmt.Fprintln(w, "  swazz-engine mcp install [flags]       Register swazz in AI client MCP configs")
	fmt.Fprintln(w, "  swazz-engine mcp uninstall [flags]     Remove swazz from AI client MCP configs")
	fmt.Fprintln(w, "  swazz-engine mcp status [flags]        Show swazz MCP registration status")
	fmt.Fprintln(w, "  swazz-engine mcp help                  Show this help message")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Server flags (for 'swazz-engine mcp'):")
	fmt.Fprintln(w, "  --db <path>                  SQLite database path (default: ~/.swazz/mcp-runs.db, or :memory:)")
	fmt.Fprintln(w, "  --allow-private-ips          Allow scanning private/loopback IP addresses (default: false)")
	fmt.Fprintln(w, "  --enable-waf-check           Enable external pre-scan WAF fingerprinting (default: false)")
	fmt.Fprintln(w, "  --max-concurrent-scans <n>   Maximum concurrent scans (default: 2, max: 4)")
	fmt.Fprintln(w, "  --max-body-bytes <n>         Maximum stored/returned body bytes per item (default: 16384, max: 65536)")
	fmt.Fprintln(w, "  --max-stored-runs <n>        Maximum finished runs retained in SQLite (default: 100, max: 10000)")
	fmt.Fprintln(w, "  --log-level <level>          Log level: debug, info, warn, error (default: info)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Supported clients (--client):")
	fmt.Fprintln(w, "  auto, all, claude-code, claude-desktop, cursor, antigravity, windsurf, vscode, codex")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Examples:")
	fmt.Fprintln(w, "  swazz-engine mcp install")
	fmt.Fprintln(w, "  swazz-engine mcp install --client cursor --allow-private-ips")
	fmt.Fprintln(w, "  swazz-engine mcp install --scope project --dry-run")
	fmt.Fprintln(w, "  swazz-engine mcp status --json")
	fmt.Fprintln(w, "  swazz-engine mcp uninstall --client claude-code")
}

func runMCPInstall(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("mcp install", flag.ContinueOnError)
	flags.SetOutput(stderr)
	client := flags.String("client", "auto", "Target client (auto, all, claude-code, claude-desktop, cursor, antigravity, windsurf, vscode, codex)")
	scope := flags.String("scope", "user", "Config scope: user or project")
	name := flags.String("name", "swazz", "Server entry name (^[a-zA-Z0-9_-]{1,64}$)")
	allowPrivateIPs := flags.Bool("allow-private-ips", false, "Include --allow-private-ips in server args")
	dbPath := flags.String("db", "", "Include --db <path> in server args")
	enableWAFCheck := flags.Bool("enable-waf-check", false, "Include --enable-waf-check in server args")
	commandOverride := flags.String("command", "", "Override executable path written to client config")
	dryRun := flags.Bool("dry-run", false, "Preview changes without modifying any files")
	force := flags.Bool("force", false, "Overwrite an existing non-swazz entry with the same --name")
	jsonOut := flags.Bool("json", false, "Output result as JSON")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}

	cmdPath, warn, err := mcpserver.ResolveCommandPath(*commandOverride)
	if err != nil {
		return err
	}
	if warn != "" {
		fmt.Fprintln(stderr, warn)
	}

	env, err := mcpserver.DefaultEnv()
	if err != nil {
		return err
	}

	results, runErr := mcpserver.Install(env, mcpserver.InstallOptions{
		Client:          *client,
		Scope:           mcpserver.Scope(*scope),
		Name:            *name,
		AllowPrivateIPs: *allowPrivateIPs,
		DBPath:          *dbPath,
		EnableWAFCheck:  *enableWAFCheck,
		Command:         cmdPath,
		DryRun:          *dryRun,
		Force:           *force,
	})
	if len(results) > 0 {
		if err := renderMCPActionResults(stdout, "install", *name, *dryRun, *jsonOut, results); err != nil {
			return err
		}
	}
	return runErr
}

func runMCPUninstall(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("mcp uninstall", flag.ContinueOnError)
	flags.SetOutput(stderr)
	client := flags.String("client", "auto", "Target client (auto, claude-code, claude-desktop, cursor, antigravity, windsurf, vscode, codex)")
	scope := flags.String("scope", "user", "Config scope: user or project")
	name := flags.String("name", "swazz", "Server entry name (^[a-zA-Z0-9_-]{1,64}$)")
	dryRun := flags.Bool("dry-run", false, "Preview changes without modifying any files")
	force := flags.Bool("force", false, "Remove an existing non-swazz entry with the same --name")
	jsonOut := flags.Bool("json", false, "Output result as JSON")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}

	env, err := mcpserver.DefaultEnv()
	if err != nil {
		return err
	}

	results, runErr := mcpserver.Uninstall(env, mcpserver.UninstallOptions{
		Client: *client,
		Scope:  mcpserver.Scope(*scope),
		Name:   *name,
		DryRun: *dryRun,
		Force:  *force,
	})
	if err := renderMCPActionResults(stdout, "uninstall", *name, *dryRun, *jsonOut, results); err != nil {
		return err
	}
	return runErr
}

func runMCPStatus(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("mcp status", flag.ContinueOnError)
	flags.SetOutput(stderr)
	client := flags.String("client", "all", "Target client (all, auto, claude-code, claude-desktop, cursor, antigravity, windsurf, vscode, codex)")
	scope := flags.String("scope", "all", "Config scope: user, project, or all")
	name := flags.String("name", "swazz", "Server entry name (^[a-zA-Z0-9_-]{1,64}$)")
	jsonOut := flags.Bool("json", false, "Output result as JSON")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}

	env, err := mcpserver.DefaultEnv()
	if err != nil {
		return err
	}

	results, runErr := mcpserver.Status(env, mcpserver.StatusOptions{
		Client: *client,
		Scope:  mcpserver.Scope(*scope),
		Name:   *name,
	})
	if len(results) > 0 {
		if err := renderMCPActionResults(stdout, "status", *name, false, *jsonOut, results); err != nil {
			return err
		}
	}
	return runErr
}

type mcpActionOutput struct {
	Action     string                         `json:"action"`
	ServerName string                         `json:"server_name"`
	DryRun     bool                           `json:"dry_run,omitempty"`
	Results    []mcpserver.ClientActionResult `json:"results"`
}

func renderMCPActionResults(w io.Writer, action, name string, dryRun, jsonOut bool, results []mcpserver.ClientActionResult) error {
	if jsonOut {
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return enc.Encode(mcpActionOutput{
			Action:     action,
			ServerName: name,
			DryRun:     dryRun,
			Results:    results,
		})
	}
	if len(results) == 0 {
		fmt.Fprintf(w, "No matching %s targets for %q.\n", action, name)
		return nil
	}
	for _, r := range results {
		fmt.Fprintf(w, "[%s] %s (%s) -> %s", r.Status, r.Client, r.Scope, r.ConfigPath)
		if r.Entry != nil {
			fmt.Fprintf(w, " | %s %s", r.Entry.Command, strings.Join(r.Entry.Args, " "))
		}
		if r.Error != "" {
			fmt.Fprintf(w, " | error: %s", r.Error)
		}
		fmt.Fprintln(w)
	}
	return nil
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
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments for 'mcp': %s", strings.Join(flags.Args(), " "))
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
