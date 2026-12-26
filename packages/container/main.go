// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package main

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof" // #nosec G108 -- served only on a dedicated loopback mux behind --pprof-addr
	"os"
	"strings"
	"swazz-engine/internal/agent"
	"time"

	"swazz-engine/internal/license"
	"swazz-engine/internal/wizard"

	"github.com/google/uuid"
)

//go:embed LICENSE
var embeddedLicense string

var Version = "dev"

func printBSLBanner() {
	fmt.Println("\033[1;33m[BSL 1.1 Notice]\033[0m Free for non-commercial use & businesses under $1M revenue.")
	fmt.Println("\033[90mFor enterprise licensing & commercial terms, visit: https://github.com/SecH0us3/swazz\033[0m")
	fmt.Println()
}

func validatePprofAddr(addr string) (string, error) {
	if addr == "" {
		return "", nil
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "6060"
	}

	if host == "" {
		host = "127.0.0.1"
	}

	host = strings.Trim(host, "[]")

	if host == "localhost" {
		return net.JoinHostPort(host, port), nil
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return "", fmt.Errorf("invalid host format in pprof address: %q", addr)
	}

	if !ip.IsLoopback() {
		return "", fmt.Errorf("pprof server must only bind to a loopback address (e.g., 127.0.0.1 or [::1]). Specified address %q is unsafe", addr)
	}

	return net.JoinHostPort(host, port), nil
}

func parsePprofAddr(args []string, getenv func(string) string) (string, []string, error) {
	addr := getenv("SWAZZ_PPROF_ADDR")
	newArgs := make([]string, 0, len(args))
	found := false

	for i := 0; i < len(args); i++ {
		if args[i] == "--pprof-addr" {
			if i+1 < len(args) {
				addr = args[i+1]
				i++ // skip next arg
				found = true
			} else {
				return "", nil, fmt.Errorf("error: --pprof-addr requires an address value")
			}
		} else if strings.HasPrefix(args[i], "--pprof-addr=") {
			addr = strings.TrimPrefix(args[i], "--pprof-addr=")
			found = true
		} else {
			newArgs = append(newArgs, args[i])
		}
	}

	if found {
		return addr, newArgs, nil
	}
	return addr, args, nil
}

func startPprof(addr string) {
	validatedAddr, err := validatePprofAddr(addr)
	if err != nil {
		fmt.Printf("Security Error: %v\n", err)
		os.Exit(1)
	}
	if validatedAddr == "" {
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)

	server := &http.Server{
		Addr:              validatedAddr,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Start HTTP server for pprof
	go func() {
		fmt.Printf("Starting pprof server on http://%s/debug/pprof/\n", validatedAddr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Printf("pprof server error: %v\n", err)
		}
	}()
}

func extractPprofAddr() string {
	addr, newArgs, err := parsePprofAddr(os.Args, os.Getenv)
	if err != nil {
		fmt.Println(err.Error())
		os.Exit(1)
	}
	os.Args = newArgs
	return addr
}

func main() {
	// Before any goroutine starts: uuid.New() then draws from a buffered pool instead of
	// reading crypto/rand for every finding ID and OOB token.
	uuid.EnableRandPool()

	pprofAddr := extractPprofAddr()
	if pprofAddr != "" {
		startPprof(pprofAddr)
	}

	if len(os.Args) < 2 {
		printHelp()
		os.Exit(1)
	}

	command := os.Args[1]

	switch command {
	case "run-agent":
		printBSLBanner()
		runAgent(os.Args[2:])
	case "start":
		printBSLBanner()
		runCLI(os.Args[2:])
	case "mcp":
		runMCPServer(os.Args[2:])
	case "spider":
		runSpiderCLI(os.Args[2:])
	case "wizard":
		wizard.RunWizard(runCLI)
	case "generate-keys":
		runGenerateKeys()
	case "discover":
		runDiscover(os.Args[2:])
	case "license":
		runLicenseCommand()
	case "version", "--version", "-v":
		fmt.Printf("swazz-engine %s\n", Version)
	default:
		fmt.Printf("Unknown command: %s\n", command)
		printHelp()
		os.Exit(1)
	}
}

func runLicenseCommand() {
	fmt.Println("\033[1;33m[BSL 1.1 Notice]\033[0m Free for non-commercial use & businesses under $1M revenue.")
	fmt.Println("\033[90mFor enterprise licensing & commercial terms, visit: https://github.com/SecH0us3/swazz\033[0m")
	fmt.Println()

	keyStr := os.Getenv("SWAZZ_LICENSE_KEY")
	if keyStr == "" {
		fmt.Println("License Status: \033[1;36mCommunity (Free)\033[0m")
		fmt.Println("No enterprise license key found (set SWAZZ_LICENSE_KEY to activate).")
		return
	}

	lic, err := license.LoadAndVerify(keyStr)
	if err != nil {
		fmt.Printf("License Status: \033[1;31mInvalid\033[0m (%v)\n", err)
		return
	}

	daysLeft := lic.DaysRemaining()

	fmt.Printf("License Status: \033[1;32m%s Active ✓\033[0m\n", lic.TierLabel())
	fmt.Printf("  Kind:        %s\n", lic.KindOrDefault())
	fmt.Printf("  Company:     %s\n", lic.Company)
	fmt.Printf("  Expires At:  %s (%d days remaining)\n", lic.ExpiresAt.Format("2006-01-02"), daysLeft)
	if lic.IsExpiringSoon(3) {
		fmt.Printf("  \033[1;33m⚠️  Warning: License expires soon (in %d day(s))!\033[0m\n", daysLeft)
	}
	fmt.Printf("  Features:    %s\n", strings.Join(lic.Features, ", "))
	if lic.MaxUsers > 0 {
		fmt.Printf("  Max Users:   %d\n", lic.MaxUsers)
	} else {
		fmt.Printf("  Max Users:   unlimited\n")
	}
	if lic.MaxConcurrency > 0 {
		fmt.Printf("  Max Concurrency: %d\n", lic.MaxConcurrency)
	} else if lic.HasFeature("unlimited_scans") {
		fmt.Printf("  Max Concurrency: unlimited\n")
	} else {
		fmt.Printf("  Max Concurrency: free default (5)\n")
	}
}

func printHelp() {
	fmt.Println("\033[1;34m⚡ SWAZZ ENGINE\033[0m - Smart API Fuzzer")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  swazz-engine run-agent [options]  Start headless runner connected to Cloudflare Coordinator")
	fmt.Println("  swazz-engine start [options]      Start a CLI fuzzing run using config (Local offline mode)")
	fmt.Println("  swazz-engine mcp [options]        Start local stdio MCP server with SQLite run storage (Free)")
	fmt.Println("  swazz-engine mcp install [opts]   Register swazz in AI client MCP configs (Claude, Cursor, VS Code, Codex, ...)")
	fmt.Println("  swazz-engine mcp uninstall [opts] Remove swazz from AI client MCP configs")
	fmt.Println("  swazz-engine mcp status [opts]    Show swazz MCP registration status across supported clients")
	fmt.Println("  swazz-engine spider <url> [opts]  Headless browser crawler & CDP interception sniffer")
	fmt.Println("  swazz-engine wizard               Interactive setup to generate swazz.config.json")
	fmt.Println("  swazz-engine discover [options]   Discover API services running in a Kubernetes cluster")
	fmt.Println("  swazz-engine generate-keys        Generate asymmetric keypair for runner signing authentication")
	fmt.Println("  swazz-engine license              Show license status (Community or SWAZZ_LICENSE_KEY tier, expiry, features)")
	fmt.Println("  swazz-engine version              Print the engine version (also --version, -v)")
	fmt.Println()
	fmt.Println("Options for 'run-agent':")
	fmt.Println("  --coordinator <ws-url>       WebSocket URL of the Swazz Coordinator (e.g. wss://swazz.secmy.app/api/runners/connect, or env SWAZZ_COORDINATOR)")
	fmt.Println("  --token <secret>             Runner authentication token (or env SWAZZ_TOKEN / SWAZZ_RUNNER_TOKEN)")
	fmt.Println("  --token-file <path>          Path to file containing runner authentication token (or env SWAZZ_TOKEN_FILE)")
	fmt.Println("  --key <file-or-hex>          Private key file path or hex string (default: ./swazz_runner.key)")
	fmt.Println("  --name <name>                (Optional) Name to identify this runner")
	fmt.Println("  --dangerous-no-container     Allow running directly on the host machine without Docker")
	fmt.Println("  --allow-private-networks     Let every job reach private/loopback addresses (only if you are the runner's only user)")
	fmt.Println("  --trusted-proxy <ip:port>    Let jobs use this private proxy (e.g. Burp on 127.0.0.1:8080) from their proxy list; their")
	fmt.Println("                               targets are still checked. Repeatable or comma-separated (only if you are the runner's only user)")
	fmt.Println("  --log-level <level>          Log level: debug, info, warn, error (default: info)")
	fmt.Println("  --log-filter <substring>     Only output log lines containing the substring (case-insensitive)")
	fmt.Println("  --disable-telemetry          Disable reporting anonymous global scan count telemetry")
	fmt.Println("  --recycle-when-idle          Exit once no scan runs and all results were delivered, for a restart policy")
	fmt.Println("                               (e.g. docker --restart unless-stopped) to start a clean process (or env SWAZZ_RECYCLE_WHEN_IDLE=true)")
	fmt.Println()
	fmt.Println("Options for 'start':")
	fmt.Println("  --config <path>              Path to config file (default: swazz.config.json)")
	fmt.Println("  --sarif <path>               Export findings in SARIF format")
	fmt.Println("  --json <path>                Export findings in JSON format")
	fmt.Println("  --html <path>                Generate a standalone HTML report")
	fmt.Println("  --junit <path>               Export findings in JUnit XML format (for CI runners)")
	fmt.Println("  --markdown <path>            Export findings in Markdown format")
	fmt.Println("  --fail-on-severity <level>   Exit with code 2 if findings meet severity threshold")
	fmt.Println("                               Levels: error, warning, note, none (default: none)")
	fmt.Println("  --waf-patch <vendor>         Generate WAF virtual patch rules (e.g. cloudflare, aws, all)")
	fmt.Println("  --waf-patch-output <path>    File to save generated WAF virtual patch rules")
	fmt.Println("  --ignore-config <path>       Path to ignore rules file (default: swazz.ignore.json)")
	fmt.Println("  --allow-private-ips          Allow requests to private IP addresses (default: false)")
	fmt.Println("  --trusted-proxy <ip:port>    Allow this private proxy from settings.proxy_list (e.g. 127.0.0.1:8080); targets are still checked")
	fmt.Println("  --log-level <level>          Log level: debug, info, warn, error (default: info)")
	fmt.Println("  --quiet, -q                  Silence all progress output (only show errors)")
	fmt.Println("  --progress-on-change         Only print progress when the active endpoint changes")
	fmt.Println("  --debug                      Enable debug logging for all HTTP interactions")
	fmt.Println("  --disable-telemetry          Disable reporting anonymous global scan count telemetry")
	fmt.Println("  --no-auto-chain              Disable automatic request chaining DAG and live ID pooling")
	fmt.Println()
	fmt.Println("Options for 'mcp':")
	fmt.Println("  --db <path>                  SQLite database path (default: ~/.swazz/mcp-runs.db, or :memory:)")
	fmt.Println("  --allow-private-ips          Allow scanning private/loopback IP addresses (default: false)")
	fmt.Println("  --enable-waf-check           Enable external pre-scan WAF fingerprinting (default: false)")
	fmt.Println("  --max-concurrent-scans <n>   Maximum concurrent scans (default: 2, max: 4)")
	fmt.Println("  --max-body-bytes <n>         Maximum stored/returned body bytes per item (default: 16384, max: 65536)")
	fmt.Println("  --max-stored-runs <n>        Maximum finished runs retained in SQLite (default: 100, max: 10000)")
	fmt.Println("  --log-level <level>          Log level: debug, info, warn, error (default: info)")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  swazz-engine wizard")
	fmt.Println("  swazz-engine run-agent --coordinator wss://swazz.secmy.app/api/runners/connect --token xxx")
	fmt.Println("  swazz-engine run-agent --coordinator wss://swazz.secmy.app/api/runners/connect --key ./swazz_runner.key")
	fmt.Println("  swazz-engine generate-keys")
	fmt.Println("  swazz-engine start --config production.json --html report.html")
}

// ─── AGENT MODE ───────────────────────────────────────────

func runAgent(args []string) {
	// Implementation will go to agent package
	agent.StartAgent(args)
}

func runGenerateKeys() {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		fmt.Printf("Error generating keys: %v\n", err)
		os.Exit(1)
	}

	privHex := hex.EncodeToString(priv)
	pubHex := hex.EncodeToString(pub)

	keyFile := "./swazz_runner.key"
	pubFile := "./swazz_runner.pub"

	err = os.WriteFile(keyFile, []byte(privHex+"\n"), 0600)
	if err != nil {
		fmt.Printf("Error writing private key file: %v\n", err)
		os.Exit(1)
	}

	err = os.WriteFile(pubFile, []byte(pubHex+"\n"), 0644) // #nosec G306
	if err != nil {
		fmt.Printf("Error writing public key file: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\033[1;32m✓ Keys generated successfully!\033[0m\n")
	fmt.Printf("  Private key saved to: %s (permissions: 0600)\n", keyFile)
	fmt.Printf("  Public key saved to:  %s (permissions: 0644)\n\n", pubFile)
	fmt.Printf("Your Public Key (hex):\n\033[1;36m%s\033[0m\n\n", pubHex)
	fmt.Printf("Please register this Public Key in the Web settings page before starting the agent.\n")
}

// ─── CLI MODE ─────────────────────────────────────────────

// ─── CLI Console Output ────────────────────────────────────

var numLinesPrinted int
