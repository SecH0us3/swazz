// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const (
	maxConfigBytes    = 10 << 20 // 10 MiB
	maxWriteAttempts  = 3
	redactedArgMarker = "<redacted>"
)

var validServerNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// Scope represents where an MCP server configuration is stored.
type Scope string

const (
	ScopeUser    Scope = "user"
	ScopeProject Scope = "project"
	ScopeAll     Scope = "all"
)

// ConfigFormat represents the configuration file format of an MCP client.
type ConfigFormat string

const (
	FormatJSON ConfigFormat = "json"
	FormatTOML ConfigFormat = "toml"
)

// Env holds injectable OS/environment dependencies for testing.
type Env struct {
	HomeDir         string
	AppDataDir      string
	XDGConfigHome   string
	CodexHome       string
	ClaudeConfigDir string
	WorkDir         string
	GOOS            string
	LookPath        func(string) (string, error)
}

// DefaultEnv returns an Env populated from the current process environment.
func DefaultEnv() (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, fmt.Errorf("resolve home directory: %w", err)
	}
	wd, err := os.Getwd()
	if err != nil {
		wd = ""
	}
	return Env{
		HomeDir:         home,
		AppDataDir:      os.Getenv("APPDATA"),
		XDGConfigHome:   os.Getenv("XDG_CONFIG_HOME"),
		CodexHome:       os.Getenv("CODEX_HOME"),
		ClaudeConfigDir: os.Getenv("CLAUDE_CONFIG_DIR"),
		WorkDir:         wd,
		GOOS:            runtime.GOOS,
		LookPath:        exec.LookPath,
	}, nil
}

// ClientSpec describes a supported MCP client and how its config is located and formatted.
type ClientSpec struct {
	ID               string
	DisplayName      string
	Format           ConfigFormat
	JSONRootKey      string // "mcpServers" or "servers"
	IncludeTypeStdio bool
	SupportsProject  bool
	UserPath         func(Env) (string, error)
	ProjectPath      func(Env) (string, error)
	DetectUser       func(Env) bool
}

// ClientRegistry returns all supported MCP clients in deterministic order.
func ClientRegistry() []ClientSpec {
	return []ClientSpec{
		{
			ID:               "claude-code",
			DisplayName:      "Claude Code",
			Format:           FormatJSON,
			JSONRootKey:      "mcpServers",
			IncludeTypeStdio: true,
			SupportsProject:  true,
			UserPath: func(e Env) (string, error) {
				if e.ClaudeConfigDir != "" {
					return filepath.Join(e.ClaudeConfigDir, ".claude.json"), nil
				}
				if e.HomeDir == "" {
					return "", errors.New("home directory is empty")
				}
				return filepath.Join(e.HomeDir, ".claude.json"), nil
			},
			ProjectPath: func(e Env) (string, error) {
				if e.WorkDir == "" {
					return "", errors.New("working directory is empty")
				}
				return filepath.Join(e.WorkDir, ".mcp.json"), nil
			},
			DetectUser: func(e Env) bool {
				if e.ClaudeConfigDir != "" {
					if pathExists(filepath.Join(e.ClaudeConfigDir, ".claude.json")) || dirExists(e.ClaudeConfigDir) {
						return true
					}
				}
				if e.HomeDir != "" {
					if pathExists(filepath.Join(e.HomeDir, ".claude.json")) || dirExists(filepath.Join(e.HomeDir, ".claude")) {
						return true
					}
				}
				return e.LookPath != nil && lookPathExists(e.LookPath, "claude")
			},
		},
		{
			ID:          "claude-desktop",
			DisplayName: "Claude Desktop",
			Format:      FormatJSON,
			JSONRootKey: "mcpServers",
			UserPath: func(e Env) (string, error) {
				base, err := appConfigBase(e)
				if err != nil {
					return "", err
				}
				return filepath.Join(base, "Claude", "claude_desktop_config.json"), nil
			},
			DetectUser: func(e Env) bool {
				base, err := appConfigBase(e)
				if err != nil {
					return false
				}
				return dirExists(filepath.Join(base, "Claude"))
			},
		},
		{
			ID:              "cursor",
			DisplayName:     "Cursor",
			Format:          FormatJSON,
			JSONRootKey:     "mcpServers",
			SupportsProject: true,
			UserPath: func(e Env) (string, error) {
				if e.HomeDir == "" {
					return "", errors.New("home directory is empty")
				}
				return filepath.Join(e.HomeDir, ".cursor", "mcp.json"), nil
			},
			ProjectPath: func(e Env) (string, error) {
				if e.WorkDir == "" {
					return "", errors.New("working directory is empty")
				}
				return filepath.Join(e.WorkDir, ".cursor", "mcp.json"), nil
			},
			DetectUser: func(e Env) bool {
				return e.HomeDir != "" && dirExists(filepath.Join(e.HomeDir, ".cursor"))
			},
		},
		{
			ID:              "antigravity",
			DisplayName:     "Antigravity",
			Format:          FormatJSON,
			JSONRootKey:     "mcpServers",
			SupportsProject: true,
			UserPath: func(e Env) (string, error) {
				if e.HomeDir == "" {
					return "", errors.New("home directory is empty")
				}
				return filepath.Join(e.HomeDir, ".gemini", "config", "mcp_config.json"), nil
			},
			ProjectPath: func(e Env) (string, error) {
				if e.WorkDir == "" {
					return "", errors.New("working directory is empty")
				}
				return filepath.Join(e.WorkDir, ".agents", "mcp_config.json"), nil
			},
			DetectUser: func(e Env) bool {
				if e.HomeDir == "" {
					return false
				}
				return dirExists(filepath.Join(e.HomeDir, ".gemini", "config")) || dirExists(filepath.Join(e.HomeDir, ".gemini"))
			},
		},
		{
			ID:          "windsurf",
			DisplayName: "Windsurf",
			Format:      FormatJSON,
			JSONRootKey: "mcpServers",
			UserPath: func(e Env) (string, error) {
				if e.HomeDir == "" {
					return "", errors.New("home directory is empty")
				}
				return filepath.Join(e.HomeDir, ".codeium", "windsurf", "mcp_config.json"), nil
			},
			DetectUser: func(e Env) bool {
				return e.HomeDir != "" && dirExists(filepath.Join(e.HomeDir, ".codeium", "windsurf"))
			},
		},
		{
			ID:               "vscode",
			DisplayName:      "VS Code",
			Format:           FormatJSON,
			JSONRootKey:      "servers",
			IncludeTypeStdio: true,
			SupportsProject:  true,
			UserPath: func(e Env) (string, error) {
				base, err := appConfigBase(e)
				if err != nil {
					return "", err
				}
				return filepath.Join(base, "Code", "User", "mcp.json"), nil
			},
			ProjectPath: func(e Env) (string, error) {
				if e.WorkDir == "" {
					return "", errors.New("working directory is empty")
				}
				return filepath.Join(e.WorkDir, ".vscode", "mcp.json"), nil
			},
			DetectUser: func(e Env) bool {
				base, err := appConfigBase(e)
				if err != nil {
					return false
				}
				return dirExists(filepath.Join(base, "Code", "User"))
			},
		},
		{
			ID:          "codex",
			DisplayName: "Codex",
			Format:      FormatTOML,
			UserPath: func(e Env) (string, error) {
				if e.CodexHome != "" {
					return filepath.Join(e.CodexHome, "config.toml"), nil
				}
				if e.HomeDir == "" {
					return "", errors.New("home directory is empty")
				}
				return filepath.Join(e.HomeDir, ".codex", "config.toml"), nil
			},
			DetectUser: func(e Env) bool {
				if e.CodexHome != "" && dirExists(e.CodexHome) {
					return true
				}
				if e.HomeDir != "" && dirExists(filepath.Join(e.HomeDir, ".codex")) {
					return true
				}
				return e.LookPath != nil && lookPathExists(e.LookPath, "codex")
			},
		},
	}
}

func findClientSpec(id string) (ClientSpec, bool) {
	for _, c := range ClientRegistry() {
		if c.ID == id {
			return c, true
		}
	}
	return ClientSpec{}, false
}

func appConfigBase(e Env) (string, error) {
	goos := e.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	switch goos {
	case "darwin":
		if e.HomeDir == "" {
			return "", errors.New("home directory is empty")
		}
		return filepath.Join(e.HomeDir, "Library", "Application Support"), nil
	case "windows":
		if e.AppDataDir != "" {
			return e.AppDataDir, nil
		}
		if e.HomeDir == "" {
			return "", errors.New("APPDATA and home directory are empty")
		}
		return filepath.Join(e.HomeDir, "AppData", "Roaming"), nil
	default:
		if e.XDGConfigHome != "" {
			return e.XDGConfigHome, nil
		}
		if e.HomeDir == "" {
			return "", errors.New("XDG_CONFIG_HOME and home directory are empty")
		}
		return filepath.Join(e.HomeDir, ".config"), nil
	}
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func lookPathExists(lookPath func(string) (string, error), bin string) bool {
	_, err := lookPath(bin)
	return err == nil
}

// ValidateServerName checks that name matches ^[a-zA-Z0-9_-]{1,64}$.
func ValidateServerName(name string) error {
	if !validServerNameRe.MatchString(name) {
		return fmt.Errorf("invalid server name %q: must match ^[a-zA-Z0-9_-]{1,64}$", name)
	}
	return nil
}

// ValidateSingleLineValue rejects ASCII control characters (< 0x20 or 0x7f) in CLI path/command arguments.
func ValidateSingleLineValue(flagName, val string) error {
	for i := 0; i < len(val); i++ {
		if val[i] < 0x20 || val[i] == 0x7f {
			return fmt.Errorf("invalid %s: must not contain control characters", flagName)
		}
	}
	return nil
}

func isAbsAnyOS(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	// Recognize Windows drive-letter paths (e.g. C:\...) even when running on POSIX.
	if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func normalizeRelativePathIfNeeded(p string) (string, error) {
	if p == "" {
		return "", nil
	}
	if isAbsAnyOS(p) {
		return p, nil
	}
	// Keep bare command names (no path separator and not "."/"..") for PATH lookup.
	if !strings.ContainsAny(p, `/\`) && p != "." && p != ".." {
		return p, nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}
	return filepath.Clean(abs), nil
}

// ResolveCommandPath resolves the swazz-engine executable path without EvalSymlinks
// (preserving Homebrew/shim paths) and warns if it points to a temporary build.
func ResolveCommandPath(override string) (cmdPath string, warning string, err error) {
	if override != "" {
		if err := ValidateSingleLineValue("--command", override); err != nil {
			return "", "", err
		}
		norm, err := normalizeRelativePathIfNeeded(override)
		if err != nil {
			return "", "", err
		}
		return norm, "", nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", "", fmt.Errorf("resolve executable path: %w", err)
	}
	abs, err := filepath.Abs(exe)
	if err != nil {
		return "", "", fmt.Errorf("resolve absolute executable path: %w", err)
	}
	clean := filepath.Clean(abs)
	if err := ValidateSingleLineValue("executable", clean); err != nil {
		return "", "", err
	}
	tmpDir := filepath.Clean(os.TempDir())
	if strings.HasPrefix(clean, tmpDir+string(filepath.Separator)) || strings.Contains(clean, "go-build") {
		warning = fmt.Sprintf("warning: resolved binary path %q appears to be a temporary build; pass --command to specify a permanent binary path", clean)
	}
	return clean, warning, nil
}

// BuildServerArgs builds the argument list for the swazz-engine mcp server entry.
func BuildServerArgs(allowPrivateIPs bool, dbPath string, enableWAFCheck bool) ([]string, error) {
	args := []string{"mcp"}
	if allowPrivateIPs {
		args = append(args, "--allow-private-ips")
	}
	if dbPath != "" {
		if err := ValidateSingleLineValue("--db", dbPath); err != nil {
			return nil, err
		}
		normDB := dbPath
		if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") && !isAbsAnyOS(dbPath) {
			abs, err := filepath.Abs(dbPath)
			if err != nil {
				return nil, fmt.Errorf("resolve --db path: %w", err)
			}
			normDB = filepath.Clean(abs)
		}
		args = append(args, "--db", normDB)
	}
	if enableWAFCheck {
		args = append(args, "--enable-waf-check")
	}
	return args, nil
}

// ServerEntry represents the swazz MCP server configuration entry for a single client.
// It never contains entries belonging to other MCP servers.
type ServerEntry struct {
	Type    string   `json:"type,omitempty"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

// ClientActionResult describes the outcome of install, uninstall, or status for one client target.
type ClientActionResult struct {
	Client       string       `json:"client"`
	Scope        Scope        `json:"scope"`
	ConfigPath   string       `json:"config_path"`
	Format       ConfigFormat `json:"format"`
	Status       string       `json:"status"` // installed, updated, unchanged, uninstalled, not_found, dry_run, present, absent
	Detected     bool         `json:"detected,omitempty"`
	Foreign      bool         `json:"foreign,omitempty"`
	ArgsRedacted bool         `json:"args_redacted,omitempty"`
	Entry        *ServerEntry `json:"entry,omitempty"`
	Error        string       `json:"error,omitempty"`
}

// InstallOptions configures Install.
type InstallOptions struct {
	Client          string
	Scope           Scope
	Name            string
	AllowPrivateIPs bool
	DBPath          string
	EnableWAFCheck  bool
	Command         string
	DryRun          bool
	Force           bool
}

// UninstallOptions configures Uninstall.
type UninstallOptions struct {
	Client string
	Scope  Scope
	Name   string
	DryRun bool
	Force  bool
}

// StatusOptions configures Status.
type StatusOptions struct {
	Client string
	Scope  Scope
	Name   string
}

type targetClient struct {
	spec     ClientSpec
	scope    Scope
	path     string
	detected bool
}

func baseNameAnyOS(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i != -1 {
		return p[i+1:]
	}
	return p
}

func isSwazzEntry(entry ServerEntry, expectedCmd string) bool {
	if len(entry.Args) == 0 || entry.Args[0] != "mcp" {
		return false
	}
	base := baseNameAnyOS(entry.Command)
	if strings.HasPrefix(strings.ToLower(base), "swazz") {
		return true
	}
	if expectedCmd != "" && (entry.Command == expectedCmd || strings.EqualFold(base, baseNameAnyOS(expectedCmd))) {
		return true
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if entry.Command == exe || strings.EqualFold(base, baseNameAnyOS(exe)) {
			return true
		}
	}
	return false
}

func resolveInstallTargets(env Env, client string, scope Scope) ([]targetClient, error) {
	if scope != ScopeUser && scope != ScopeProject {
		return nil, fmt.Errorf("invalid --scope %q: must be 'user' or 'project'", scope)
	}
	if client == "all" {
		var targets []targetClient
		for _, spec := range ClientRegistry() {
			if scope == ScopeProject {
				if !spec.SupportsProject || spec.ProjectPath == nil {
					continue
				}
				p, err := spec.ProjectPath(env)
				if err != nil {
					return nil, err
				}
				targets = append(targets, targetClient{spec: spec, scope: ScopeProject, path: p, detected: true})
			} else {
				p, err := spec.UserPath(env)
				if err != nil {
					return nil, err
				}
				det := spec.DetectUser != nil && spec.DetectUser(env)
				targets = append(targets, targetClient{spec: spec, scope: ScopeUser, path: p, detected: det})
			}
		}
		return targets, nil
	}
	if client == "" || client == "auto" {
		if scope == ScopeProject {
			client = "claude-code"
		} else {
			var targets []targetClient
			for _, spec := range ClientRegistry() {
				if spec.DetectUser != nil && spec.DetectUser(env) {
					p, err := spec.UserPath(env)
					if err != nil {
						return nil, err
					}
					targets = append(targets, targetClient{spec: spec, scope: ScopeUser, path: p, detected: true})
				}
			}
			if len(targets) == 0 {
				return nil, errors.New("no supported MCP clients detected; pass --client <name> to target a specific client")
			}
			return targets, nil
		}
	}
	spec, ok := findClientSpec(client)
	if !ok {
		return nil, fmt.Errorf("unknown --client %q", client)
	}
	if scope == ScopeProject {
		if !spec.SupportsProject || spec.ProjectPath == nil {
			return nil, fmt.Errorf("client %q does not support --scope project", client)
		}
		p, err := spec.ProjectPath(env)
		if err != nil {
			return nil, err
		}
		return []targetClient{{spec: spec, scope: ScopeProject, path: p, detected: true}}, nil
	}
	p, err := spec.UserPath(env)
	if err != nil {
		return nil, err
	}
	detected := spec.DetectUser != nil && spec.DetectUser(env)
	return []targetClient{{spec: spec, scope: ScopeUser, path: p, detected: detected}}, nil
}

func resolveUninstallTargets(env Env, client string, scope Scope) ([]targetClient, error) {
	if scope != ScopeUser && scope != ScopeProject {
		return nil, fmt.Errorf("invalid --scope %q: must be 'user' or 'project'", scope)
	}
	if client == "" || client == "auto" || client == "all" {
		var targets []targetClient
		for _, spec := range ClientRegistry() {
			if scope == ScopeProject {
				if !spec.SupportsProject || spec.ProjectPath == nil {
					continue
				}
				p, err := spec.ProjectPath(env)
				if err != nil {
					continue
				}
				if _, err := os.Lstat(p); err == nil {
					targets = append(targets, targetClient{spec: spec, scope: ScopeProject, path: p, detected: true})
				}
			} else {
				p, err := spec.UserPath(env)
				if err != nil {
					continue
				}
				if _, err := os.Lstat(p); err == nil {
					targets = append(targets, targetClient{spec: spec, scope: ScopeUser, path: p, detected: true})
				}
			}
		}
		return targets, nil
	}
	spec, ok := findClientSpec(client)
	if !ok {
		return nil, fmt.Errorf("unknown --client %q", client)
	}
	if scope == ScopeProject {
		if !spec.SupportsProject || spec.ProjectPath == nil {
			return nil, fmt.Errorf("client %q does not support --scope project", client)
		}
		p, err := spec.ProjectPath(env)
		if err != nil {
			return nil, err
		}
		return []targetClient{{spec: spec, scope: ScopeProject, path: p, detected: true}}, nil
	}
	p, err := spec.UserPath(env)
	if err != nil {
		return nil, err
	}
	return []targetClient{{spec: spec, scope: ScopeUser, path: p, detected: true}}, nil
}

func resolveStatusTargets(env Env, client string, scope Scope) ([]targetClient, error) {
	if scope != "" && scope != ScopeUser && scope != ScopeProject && scope != ScopeAll {
		return nil, fmt.Errorf("invalid --scope %q: must be 'user', 'project', or 'all'", scope)
	}
	var specs []ClientSpec
	if client == "" || client == "all" {
		specs = ClientRegistry()
	} else if client == "auto" {
		for _, spec := range ClientRegistry() {
			if spec.DetectUser != nil && spec.DetectUser(env) {
				specs = append(specs, spec)
			}
		}
	} else {
		spec, ok := findClientSpec(client)
		if !ok {
			return nil, fmt.Errorf("unknown --client %q", client)
		}
		specs = []ClientSpec{spec}
	}

	var targets []targetClient
	for _, spec := range specs {
		if scope == "" || scope == ScopeUser || scope == ScopeAll {
			if p, err := spec.UserPath(env); err == nil {
				det := spec.DetectUser != nil && spec.DetectUser(env)
				targets = append(targets, targetClient{spec: spec, scope: ScopeUser, path: p, detected: det})
			}
		}
		if (scope == ScopeProject || scope == ScopeAll) && spec.SupportsProject && spec.ProjectPath != nil {
			if p, err := spec.ProjectPath(env); err == nil {
				targets = append(targets, targetClient{spec: spec, scope: ScopeProject, path: p, detected: true})
			}
		}
	}
	return targets, nil
}

// Install registers the swazz MCP server in the targeted client configuration(s).
func Install(env Env, opts InstallOptions) ([]ClientActionResult, error) {
	if opts.Name == "" {
		opts.Name = "swazz"
	}
	if err := ValidateServerName(opts.Name); err != nil {
		return nil, err
	}
	if opts.Scope == "" {
		opts.Scope = ScopeUser
	}
	if opts.Command == "" {
		return nil, errors.New("command path is required")
	}
	if err := ValidateSingleLineValue("--command", opts.Command); err != nil {
		return nil, err
	}
	normCmd, err := normalizeRelativePathIfNeeded(opts.Command)
	if err != nil {
		return nil, err
	}
	opts.Command = normCmd

	args, err := BuildServerArgs(opts.AllowPrivateIPs, opts.DBPath, opts.EnableWAFCheck)
	if err != nil {
		return nil, err
	}

	targets, err := resolveInstallTargets(env, opts.Client, opts.Scope)
	if err != nil {
		return nil, err
	}

	results := make([]ClientActionResult, 0, len(targets))
	var firstErr error
	for _, t := range targets {
		entry := ServerEntry{
			Command: opts.Command,
			Args:    args,
		}
		if t.spec.IncludeTypeStdio {
			entry.Type = "stdio"
		}
		res := ClientActionResult{
			Client:     t.spec.ID,
			Scope:      t.scope,
			ConfigPath: t.path,
			Format:     t.spec.Format,
			Detected:   t.detected,
			Entry:      &entry,
		}

		status, err := applyInstallTarget(t.spec, t.path, opts.Name, entry, opts.DryRun, opts.Force)
		if err != nil {
			res.Status = "error"
			res.Error = err.Error()
			if firstErr == nil {
				firstErr = fmt.Errorf("%s (%s): %w", t.spec.ID, t.path, err)
			}
		} else {
			res.Status = status
		}
		results = append(results, res)
	}
	return results, firstErr
}

// Uninstall removes the swazz MCP server entry from the targeted client configuration(s).
func Uninstall(env Env, opts UninstallOptions) ([]ClientActionResult, error) {
	if opts.Name == "" {
		opts.Name = "swazz"
	}
	if err := ValidateServerName(opts.Name); err != nil {
		return nil, err
	}
	if opts.Scope == "" {
		opts.Scope = ScopeUser
	}

	targets, err := resolveUninstallTargets(env, opts.Client, opts.Scope)
	if err != nil {
		return nil, err
	}

	results := make([]ClientActionResult, 0, len(targets))
	var firstErr error
	for _, t := range targets {
		res := ClientActionResult{
			Client:     t.spec.ID,
			Scope:      t.scope,
			ConfigPath: t.path,
			Format:     t.spec.Format,
			Detected:   t.detected,
		}
		status, err := applyUninstallTarget(t.spec, t.path, opts.Name, opts.DryRun, opts.Force)
		if err != nil {
			res.Status = "error"
			res.Error = err.Error()
			if firstErr == nil {
				firstErr = fmt.Errorf("%s (%s): %w", t.spec.ID, t.path, err)
			}
		} else {
			res.Status = status
		}
		results = append(results, res)
	}
	return results, firstErr
}

// Status inspects the targeted client configurations for the swazz MCP server entry.
// It never returns or prints entries belonging to other MCP servers.
func Status(env Env, opts StatusOptions) ([]ClientActionResult, error) {
	if opts.Name == "" {
		opts.Name = "swazz"
	}
	if err := ValidateServerName(opts.Name); err != nil {
		return nil, err
	}

	targets, err := resolveStatusTargets(env, opts.Client, opts.Scope)
	if err != nil {
		return nil, err
	}

	results := make([]ClientActionResult, 0, len(targets))
	var firstErr error
	for _, t := range targets {
		res := ClientActionResult{
			Client:     t.spec.ID,
			Scope:      t.scope,
			ConfigPath: t.path,
			Format:     t.spec.Format,
			Detected:   t.detected,
		}
		entry, present, err := readTargetEntry(t.spec, t.path, opts.Name)
		if err != nil {
			res.Status = "error"
			res.Error = err.Error()
			if firstErr == nil {
				firstErr = fmt.Errorf("%s (%s): %w", t.spec.ID, t.path, err)
			}
		} else if present {
			res.Status = "present"
			if !isSwazzEntry(entry, "") {
				res.Foreign = true
				res.ArgsRedacted = true
				entry.Args = []string{redactedArgMarker}
			}
			res.Entry = &entry
		} else {
			res.Status = "absent"
		}
		results = append(results, res)
	}
	return results, firstErr
}

func applyInstallTarget(spec ClientSpec, path, name string, entry ServerEntry, dryRun, force bool) (string, error) {
	for attempt := 0; attempt < maxWriteAttempts; attempt++ {
		data, writeTarget, perm, exists, err := readRegularConfig(path)
		if err != nil {
			return "", err
		}

		var newData []byte
		var changed bool
		var hadEntry bool
		switch spec.Format {
		case FormatJSON:
			newData, changed, hadEntry, err = upsertJSONConfig(data, exists, spec.JSONRootKey, name, entry, force)
		case FormatTOML:
			newData, changed, hadEntry, err = upsertTOMLConfig(data, exists, name, entry, force)
		default:
			return "", fmt.Errorf("unsupported format %q", spec.Format)
		}
		if err != nil {
			return "", err
		}

		if dryRun {
			if !changed {
				return "unchanged", nil
			}
			return "dry_run", nil
		}
		if !changed {
			return "unchanged", nil
		}

		err = writeAtomicFileCAS(path, writeTarget, data, exists, newData, perm)
		if errors.Is(err, errConcurrentModification) {
			continue
		}
		if err != nil {
			return "", err
		}
		if hadEntry {
			return "updated", nil
		}
		return "installed", nil
	}
	return "", errors.New("concurrent modification detected while writing config; please retry")
}

func applyUninstallTarget(spec ClientSpec, path, name string, dryRun, force bool) (string, error) {
	for attempt := 0; attempt < maxWriteAttempts; attempt++ {
		data, writeTarget, perm, exists, err := readRegularConfig(path)
		if err != nil {
			return "", err
		}
		if !exists {
			return "not_found", nil
		}

		var newData []byte
		var removed bool
		switch spec.Format {
		case FormatJSON:
			newData, removed, err = deleteJSONConfig(data, spec.JSONRootKey, name, force)
		case FormatTOML:
			newData, removed, err = deleteTOMLConfig(data, name, force)
		default:
			return "", fmt.Errorf("unsupported format %q", spec.Format)
		}
		if err != nil {
			return "", err
		}
		if !removed {
			return "not_found", nil
		}
		if dryRun {
			return "dry_run", nil
		}
		err = writeAtomicFileCAS(path, writeTarget, data, exists, newData, perm)
		if errors.Is(err, errConcurrentModification) {
			continue
		}
		if err != nil {
			return "", err
		}
		return "uninstalled", nil
	}
	return "", errors.New("concurrent modification detected while updating config; please retry")
}

func readTargetEntry(spec ClientSpec, path, name string) (ServerEntry, bool, error) {
	data, _, _, exists, err := readRegularConfig(path)
	if err != nil {
		return ServerEntry{}, false, err
	}
	if !exists {
		return ServerEntry{}, false, nil
	}
	switch spec.Format {
	case FormatJSON:
		return readJSONEntry(data, spec.JSONRootKey, name)
	case FormatTOML:
		return readTOMLEntry(data, name)
	default:
		return ServerEntry{}, false, fmt.Errorf("unsupported format %q", spec.Format)
	}
}

var errConcurrentModification = errors.New("config file changed concurrently")

// readRegularConfig safely checks and reads a config file, resolving symlinks (for dotfiles)
// while rejecting broken symlinks, directories, FIFOs, and oversized files (> 10 MiB).
func readRegularConfig(path string) (data []byte, writeTarget string, perm os.FileMode, exists bool, err error) {
	writeTarget = path
	perm = 0600

	linfo, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, writeTarget, perm, false, nil
		}
		return nil, "", 0, false, fmt.Errorf("stat %s: %w", path, err)
	}

	target := path
	info := linfo
	if linfo.Mode()&os.ModeSymlink != 0 {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, "", 0, false, fmt.Errorf("resolve symlink %s: %w", path, err)
		}
		sinfo, err := os.Stat(resolved)
		if err != nil {
			return nil, "", 0, false, fmt.Errorf("stat symlink target %s: %w", resolved, err)
		}
		target = resolved
		writeTarget = resolved
		info = sinfo
	}

	if !info.Mode().IsRegular() {
		return nil, "", 0, false, fmt.Errorf("refusing non-regular file %s (mode %s)", target, info.Mode().Type())
	}
	perm = info.Mode().Perm()

	f, err := os.Open(target) // #nosec G304 -- validated regular file path
	if err != nil {
		return nil, "", 0, false, fmt.Errorf("open %s: %w", target, err)
	}
	defer func() { _ = f.Close() }()

	lr := io.LimitReader(f, maxConfigBytes+1)
	raw, err := io.ReadAll(lr)
	if err != nil {
		return nil, "", 0, false, fmt.Errorf("read %s: %w", target, err)
	}
	if len(raw) > maxConfigBytes {
		return nil, "", 0, false, fmt.Errorf("config file %s exceeds %d bytes limit", target, maxConfigBytes)
	}
	return raw, writeTarget, perm, true, nil
}

func writeAtomicFileCAS(origPath, writeTarget string, expectedData []byte, expectedExists bool, newData []byte, perm os.FileMode) error {
	dir := filepath.Dir(writeTarget)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".swazz-mcp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(newData); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	// Re-verify the target did not change between read and rename.
	curData, _, _, curExists, err := readRegularConfig(origPath)
	if err != nil {
		return err
	}
	if curExists != expectedExists || (curExists && !bytes.Equal(curData, expectedData)) {
		return errConcurrentModification
	}

	if err := os.Rename(tmpName, writeTarget); err != nil { // #nosec G703 -- target is validated user/project config path
		return fmt.Errorf("rename %s -> %s: %w", tmpName, writeTarget, err)
	}
	cleanup = false
	return nil
}

func marshalJSONPretty(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func marshalJSONRawNoEscape(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

func parseJSONRootAndServers(data []byte, rootKey string) (map[string]json.RawMessage, map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return make(map[string]json.RawMessage), make(map[string]json.RawMessage), nil
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, nil, errors.New("invalid JSON config: syntax error")
	}
	if root == nil {
		return nil, nil, errors.New("invalid JSON config: top-level value must be a JSON object")
	}

	var servers map[string]json.RawMessage
	if rawServers, ok := root[rootKey]; ok {
		if err := json.Unmarshal(rawServers, &servers); err != nil || servers == nil {
			return nil, nil, fmt.Errorf("invalid JSON config: %q must be a JSON object", rootKey)
		}
	} else {
		servers = make(map[string]json.RawMessage)
	}
	return root, servers, nil
}

func upsertJSONConfig(data []byte, exists bool, rootKey, name string, entry ServerEntry, force bool) ([]byte, bool, bool, error) {
	var root map[string]json.RawMessage
	var servers map[string]json.RawMessage
	var hadEntry bool
	var entryObj map[string]json.RawMessage

	if exists {
		var err error
		root, servers, err = parseJSONRootAndServers(data, rootKey)
		if err != nil {
			return nil, false, false, err
		}
		if existingRaw, ok := servers[name]; ok {
			hadEntry = true
			if err := json.Unmarshal(existingRaw, &entryObj); err != nil || entryObj == nil {
				return nil, false, true, fmt.Errorf("invalid JSON config: %q.%s must be a JSON object", rootKey, name)
			}
			var existing ServerEntry
			if err := json.Unmarshal(existingRaw, &existing); err == nil {
				if !isSwazzEntry(existing, entry.Command) {
					if !force {
						return nil, false, true, fmt.Errorf("existing entry %q does not appear to be swazz-engine; pass --force to overwrite", name)
					}
					// Foreign entry with --force: write from scratch instead of mixing url/headers/env.
					entryObj = nil
				} else if entriesEqual(existing, entry) {
					return nil, false, true, nil
				}
			} else {
				if !force {
					return nil, false, true, fmt.Errorf("existing entry %q has unexpected format; pass --force to overwrite", name)
				}
				entryObj = nil
			}
		}
	} else {
		root = make(map[string]json.RawMessage)
		servers = make(map[string]json.RawMessage)
	}

	if entryObj == nil {
		entryObj = make(map[string]json.RawMessage)
	}
	if entry.Type != "" {
		b, err := marshalJSONRawNoEscape(entry.Type)
		if err != nil {
			return nil, false, hadEntry, err
		}
		entryObj["type"] = b
	}
	cmdBytes, err := marshalJSONRawNoEscape(entry.Command)
	if err != nil {
		return nil, false, hadEntry, err
	}
	entryObj["command"] = cmdBytes
	argsBytes, err := marshalJSONRawNoEscape(entry.Args)
	if err != nil {
		return nil, false, hadEntry, err
	}
	entryObj["args"] = argsBytes

	mergedEntryBytes, err := marshalJSONRawNoEscape(entryObj)
	if err != nil {
		return nil, false, hadEntry, err
	}
	servers[name] = mergedEntryBytes

	serversBytes, err := marshalJSONRawNoEscape(servers)
	if err != nil {
		return nil, false, hadEntry, err
	}
	root[rootKey] = serversBytes

	out, err := marshalJSONPretty(root)
	if err != nil {
		return nil, false, hadEntry, err
	}
	return out, true, hadEntry, nil
}

func deleteJSONConfig(data []byte, rootKey, name string, force bool) ([]byte, bool, error) {
	root, servers, err := parseJSONRootAndServers(data, rootKey)
	if err != nil {
		return nil, false, err
	}
	existingRaw, ok := servers[name]
	if !ok {
		return nil, false, nil
	}
	if !force {
		var existing ServerEntry
		if err := json.Unmarshal(existingRaw, &existing); err != nil || !isSwazzEntry(existing, "") {
			return nil, false, fmt.Errorf("existing entry %q does not appear to be swazz-engine; pass --force to remove", name)
		}
	}
	delete(servers, name)

	serversBytes, err := marshalJSONRawNoEscape(servers)
	if err != nil {
		return nil, false, err
	}
	root[rootKey] = serversBytes

	out, err := marshalJSONPretty(root)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func readJSONEntry(data []byte, rootKey, name string) (ServerEntry, bool, error) {
	_, servers, err := parseJSONRootAndServers(data, rootKey)
	if err != nil {
		return ServerEntry{}, false, err
	}
	raw, ok := servers[name]
	if !ok {
		return ServerEntry{}, false, nil
	}
	var entry ServerEntry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return ServerEntry{}, true, fmt.Errorf("invalid JSON entry for %q", name)
	}
	return entry, true, nil
}

func entriesEqual(a, b ServerEntry) bool {
	if a.Type != b.Type || a.Command != b.Command || len(a.Args) != len(b.Args) {
		return false
	}
	for i := range a.Args {
		if a.Args[i] != b.Args[i] {
			return false
		}
	}
	return true
}

// --- Section-aware Codex TOML editor backed by pelletier/go-toml/v2 ---

func parseTOMLSafe(data []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]any{}, nil
	}
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		var decErr *toml.DecodeError
		if errors.As(err, &decErr) {
			row, col := decErr.Position()
			return nil, fmt.Errorf("invalid TOML config at line %d, column %d", row, col)
		}
		return nil, errors.New("invalid TOML config: syntax error")
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

func cloneMapWithoutMCPServer(doc map[string]any, name string) map[string]any {
	out := make(map[string]any, len(doc))
	for k, v := range doc {
		if k != "mcp_servers" {
			out[k] = v
			continue
		}
		m, ok := v.(map[string]any)
		if !ok {
			out[k] = v
			continue
		}
		sub := make(map[string]any, len(m))
		for sk, sv := range m {
			if sk != name {
				sub[sk] = sv
			}
		}
		if len(sub) > 0 {
			out[k] = sub
		}
	}
	return out
}

func verifyTOMLStructuralPreservation(beforeDoc, afterData []byte, name string) error {
	beforeMap, err := parseTOMLSafe(beforeDoc)
	if err != nil {
		return err
	}
	afterMap, err := parseTOMLSafe(afterData)
	if err != nil {
		return fmt.Errorf("internal TOML verification failed: %w", err)
	}
	bNorm := cloneMapWithoutMCPServer(beforeMap, name)
	aNorm := cloneMapWithoutMCPServer(afterMap, name)
	if !reflect.DeepEqual(bNorm, aNorm) {
		return errors.New("refusing TOML update: structural verification detected unintended changes outside target server")
	}
	return nil
}

func extractTOMLServerEntry(doc map[string]any, name string) (ServerEntry, bool, error) {
	rawMCP, ok := doc["mcp_servers"]
	if !ok {
		return ServerEntry{}, false, nil
	}
	mcpMap, ok := rawMCP.(map[string]any)
	if !ok {
		return ServerEntry{}, false, errors.New("invalid TOML config: mcp_servers must be a table")
	}
	rawSrv, ok := mcpMap[name]
	if !ok {
		return ServerEntry{}, false, nil
	}
	srvMap, ok := rawSrv.(map[string]any)
	if !ok {
		return ServerEntry{}, true, fmt.Errorf("invalid TOML entry for %q: expected a table", name)
	}
	var entry ServerEntry
	if cmdRaw, exists := srvMap["command"]; exists {
		cmdStr, ok := cmdRaw.(string)
		if !ok {
			return ServerEntry{}, true, fmt.Errorf("invalid TOML entry for %q: command must be a string", name)
		}
		entry.Command = cmdStr
	}
	if argsRaw, exists := srvMap["args"]; exists {
		argsSlice, ok := argsRaw.([]any)
		if !ok {
			return ServerEntry{}, true, fmt.Errorf("invalid TOML entry for %q: args must be an array", name)
		}
		args := make([]string, 0, len(argsSlice))
		for _, item := range argsSlice {
			s, ok := item.(string)
			if !ok {
				return ServerEntry{}, true, fmt.Errorf("invalid TOML entry for %q: args elements must be strings", name)
			}
			args = append(args, s)
		}
		entry.Args = args
	}
	return entry, true, nil
}

func tomlQuoteString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\t':
			b.WriteString(`\t`)
		case '\r':
			b.WriteString(`\r`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatTOMLArgsLine(args []string) string {
	quotedArgs := make([]string, len(args))
	for i, a := range args {
		quotedArgs[i] = tomlQuoteString(a)
	}
	return fmt.Sprintf("args = [%s]", strings.Join(quotedArgs, ", "))
}

func renderTOMLSection(name string, entry ServerEntry) []string {
	return []string{
		fmt.Sprintf("[mcp_servers.%s]", name),
		fmt.Sprintf("command = %s", tomlQuoteString(entry.Command)),
		formatTOMLArgsLine(entry.Args),
	}
}

type tomlHeader struct {
	parts []string
	valid bool
}

// scanTOMLHeaders scans lines while tracking multiline string literals ("""...""" and ”'...”')
// so lines inside multiline strings are never mistaken for [table] or [[array]] headers.
func scanTOMLHeaders(lines []string) []tomlHeader {
	headers := make([]tomlHeader, len(lines))
	var mlDelim string // `"""` or `'''` when inside a multiline string
	for i, line := range lines {
		if mlDelim == "" {
			if parts, ok := parseTOMLHeaderLine(line); ok {
				headers[i] = tomlHeader{parts: parts, valid: true}
				continue
			}
		}
		mlDelim = advanceTOMLMultilineState(line, mlDelim)
	}
	return headers
}

func advanceTOMLMultilineState(line, mlDelim string) string {
	inBasic := false
	inLiteral := false
	escaped := false
	for i := 0; i < len(line); i++ {
		if mlDelim == `"""` {
			if escaped {
				escaped = false
				continue
			}
			if line[i] == '\\' {
				escaped = true
				continue
			}
			if strings.HasPrefix(line[i:], `"""`) {
				mlDelim = ""
				i += 2
			}
			continue
		}
		if mlDelim == `'''` {
			if strings.HasPrefix(line[i:], `'''`) {
				mlDelim = ""
				i += 2
			}
			continue
		}
		if inBasic {
			if escaped {
				escaped = false
				continue
			}
			if line[i] == '\\' {
				escaped = true
				continue
			}
			if line[i] == '"' {
				inBasic = false
			}
			continue
		}
		if inLiteral {
			if line[i] == '\'' {
				inLiteral = false
			}
			continue
		}
		if line[i] == '#' {
			break
		}
		if strings.HasPrefix(line[i:], `"""`) {
			mlDelim = `"""`
			i += 2
			continue
		}
		if strings.HasPrefix(line[i:], `'''`) {
			mlDelim = `'''`
			i += 2
			continue
		}
		if line[i] == '"' {
			inBasic = true
		} else if line[i] == '\'' {
			inLiteral = true
		}
	}
	return mlDelim
}

func parseTOMLHeaderLine(line string) ([]string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "[") {
		return nil, false
	}
	isArray := strings.HasPrefix(trimmed, "[[")
	startOffset := 1
	closeSeq := "]"
	if isArray {
		startOffset = 2
		closeSeq = "]]"
	}

	inDouble := false
	inSingle := false
	escaped := false
	endIdx := -1
	for i := startOffset; i < len(trimmed); i++ {
		c := trimmed[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case ']':
			if isArray {
				if i+1 < len(trimmed) && trimmed[i+1] == ']' {
					endIdx = i
				}
			} else {
				endIdx = i
			}
		}
		if endIdx != -1 {
			break
		}
	}
	if endIdx == -1 {
		return nil, false
	}
	rest := strings.TrimSpace(trimmed[endIdx+len(closeSeq):])
	if rest != "" && !strings.HasPrefix(rest, "#") {
		return nil, false
	}
	inner := strings.TrimSpace(trimmed[startOffset:endIdx])
	return splitTOMLDottedKey(inner), true
}

func matchMCPServersExact(parts []string, targetName string) bool {
	return len(parts) == 2 && parts[0] == "mcp_servers" && parts[1] == targetName
}

func matchMCPServersPrefix(parts []string, targetName string) bool {
	return len(parts) >= 2 && parts[0] == "mcp_servers" && parts[1] == targetName
}

func splitTOMLDottedKey(s string) []string {
	var parts []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		switch s[i] {
		case '"':
			i++
			var b strings.Builder
			escaped := false
			for i < len(s) {
				c := s[i]
				i++
				if escaped {
					switch c {
					case '\\', '"':
						b.WriteByte(c)
					case 't':
						b.WriteByte('\t')
					case 'n':
						b.WriteByte('\n')
					case 'r':
						b.WriteByte('\r')
					default:
						b.WriteByte(c)
					}
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == '"' {
					break
				}
				b.WriteByte(c)
			}
			parts = append(parts, b.String())
		case '\'':
			i++
			start := i
			for i < len(s) && s[i] != '\'' {
				i++
			}
			parts = append(parts, s[start:i])
			if i < len(s) {
				i++
			}
		default:
			start := i
			for i < len(s) && s[i] != '.' && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			parts = append(parts, s[start:i])
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i < len(s) && s[i] == '.' {
			i++
		}
	}
	return parts
}

func splitLinesPreserve(data []byte) ([]string, string) {
	if len(data) == 0 {
		return nil, "\n"
	}
	lineEnding := "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		lineEnding = "\r\n"
	}
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n"), lineEnding
}

func findTOMLSectionBounds(lines []string, headers []tomlHeader, name string) (start, end int, found bool) {
	start = -1
	for i := range lines {
		if !headers[i].valid {
			continue
		}
		if start == -1 {
			if matchMCPServersExact(headers[i].parts, name) {
				start = i
			}
		} else {
			return start, i, true
		}
	}
	if start != -1 {
		return start, len(lines), true
	}
	return -1, -1, false
}

// updateTOMLSectionLines updates only `command` and `args` inside [mcp_servers.<name>],
// preserving other keys (env, startup_timeout_sec, enabled, comments) and handling multiline args.
func updateTOMLSectionLines(sectionBody []string, entry ServerEntry) []string {
	cmdLine := fmt.Sprintf("command = %s", tomlQuoteString(entry.Command))
	argsLine := formatTOMLArgsLine(entry.Args)

	var out []string
	replacedCmd := false
	replacedArgs := false
	bracketDepth := 0
	skippingArgs := false

	for _, line := range sectionBody {
		if skippingArgs {
			bracketDepth += countBracketsOutsideStrings(line)
			if bracketDepth <= 0 {
				skippingArgs = false
				bracketDepth = 0
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		if eq := strings.IndexByte(trimmed, '='); eq != -1 {
			key := strings.TrimSpace(trimmed[:eq])
			val := strings.TrimSpace(trimmed[eq+1:])
			if key == "command" {
				if !replacedCmd {
					out = append(out, cmdLine)
					replacedCmd = true
				}
				continue
			}
			if key == "args" {
				if !replacedArgs {
					out = append(out, argsLine)
					replacedArgs = true
				}
				d := countBracketsOutsideStrings(val)
				if d > 0 {
					skippingArgs = true
					bracketDepth = d
				}
				continue
			}
		}
		out = append(out, line)
	}

	// Insert missing command/args before trailing blank/comment lines of the section.
	insertAt := len(out)
	for insertAt > 0 {
		t := strings.TrimSpace(out[insertAt-1])
		if t == "" || strings.HasPrefix(t, "#") {
			insertAt--
		} else {
			break
		}
	}
	var toInsert []string
	if !replacedCmd {
		toInsert = append(toInsert, cmdLine)
	}
	if !replacedArgs {
		toInsert = append(toInsert, argsLine)
	}
	if len(toInsert) > 0 {
		result := make([]string, 0, len(out)+len(toInsert))
		result = append(result, out[:insertAt]...)
		result = append(result, toInsert...)
		result = append(result, out[insertAt:]...)
		return result
	}
	return out
}

func countBracketsOutsideStrings(s string) int {
	depth := 0
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '#':
			return depth
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '[':
			depth++
		case ']':
			depth--
		}
	}
	return depth
}

func hasTopLevelInlineMCPServers(lines []string, headers []tomlHeader) bool {
	inAnySection := false
	for i, line := range lines {
		if headers[i].valid {
			inAnySection = true
			if len(headers[i].parts) == 1 && headers[i].parts[0] == "mcp_servers" {
				// [mcp_servers] table itself can hold inline `swazz = {...}`
				continue
			}
			continue
		}
		if !inAnySection {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if eq := strings.IndexByte(trimmed, '='); eq != -1 {
				parts := splitTOMLDottedKey(strings.TrimSpace(trimmed[:eq]))
				if len(parts) > 0 && parts[0] == "mcp_servers" {
					return true
				}
			}
		}
	}
	return false
}

func upsertTOMLConfig(data []byte, exists bool, name string, entry ServerEntry, force bool) ([]byte, bool, bool, error) {
	newSection := renderTOMLSection(name, entry)
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		out := strings.Join(newSection, "\n") + "\n"
		if err := verifyTOMLStructuralPreservation(nil, []byte(out), name); err != nil {
			return nil, false, false, err
		}
		return []byte(out), true, false, nil
	}

	beforeDoc, err := parseTOMLSafe(data)
	if err != nil {
		return nil, false, false, err
	}
	existingEntry, hadEntry, err := extractTOMLServerEntry(beforeDoc, name)
	if err != nil {
		return nil, false, hadEntry, err
	}
	isForeign := false
	if hadEntry {
		isForeign = !isSwazzEntry(existingEntry, entry.Command)
		if isForeign {
			if !force {
				return nil, false, true, fmt.Errorf("existing entry %q does not appear to be swazz-engine; pass --force to overwrite", name)
			}
		} else if entriesEqual(existingEntry, entry) {
			return nil, false, true, nil
		}
	}

	lines, lineEnding := splitLinesPreserve(data)
	headers := scanTOMLHeaders(lines)
	start, end, found := findTOMLSectionBounds(lines, headers, name)

	if hadEntry && !found {
		return nil, false, true, fmt.Errorf("mcp_servers.%s is defined via an inline table or dotted key; please convert it to a [mcp_servers.%s] table", name, name)
	}
	if !found && hasTopLevelInlineMCPServers(lines, headers) {
		return nil, false, hadEntry, errors.New("mcp_servers is defined via a top-level inline table or dotted key; cannot safely append [mcp_servers] section")
	}

	var outLines []string
	if found && isForeign {
		// Foreign entry with --force: remove old section + subtables and write a fresh swazz section.
		stripped := removeTOMLSectionSpans(lines, headers, name)
		outLines = append(outLines, stripped...)
		if len(outLines) > 0 && strings.TrimSpace(outLines[len(outLines)-1]) != "" {
			outLines = append(outLines, "")
		}
		outLines = append(outLines, newSection...)
	} else if found {
		outLines = append(outLines, lines[:start+1]...)
		updatedBody := updateTOMLSectionLines(lines[start+1:end], entry)
		outLines = append(outLines, updatedBody...)
		if end < len(lines) {
			// Ensure a blank line before the next section if the section body doesn't end with one.
			if len(outLines) > 0 && strings.TrimSpace(outLines[len(outLines)-1]) != "" {
				outLines = append(outLines, "")
			}
			outLines = append(outLines, lines[end:]...)
		}
	} else {
		outLines = append(outLines, lines...)
		if len(outLines) > 0 && strings.TrimSpace(outLines[len(outLines)-1]) != "" {
			outLines = append(outLines, "")
		}
		outLines = append(outLines, newSection...)
	}

	out := []byte(strings.Join(outLines, lineEnding) + lineEnding)
	if err := verifyTOMLStructuralPreservation(data, out, name); err != nil {
		return nil, false, hadEntry, err
	}
	return out, true, hadEntry, nil
}

func removeTOMLSectionSpans(lines []string, headers []tomlHeader, name string) []string {
	type span struct{ start, end int }
	var spans []span
	i := 0
	for i < len(lines) {
		if headers[i].valid && matchMCPServersPrefix(headers[i].parts, name) {
			s := i
			j := i + 1
			for j < len(lines) && !headers[j].valid {
				j++
			}
			// Preserve comments & blank lines immediately preceding the next section header
			// (e.g. "# my notes\n[tui]") because those belong to the next section.
			trimEnd := j
			if j < len(lines) {
				for trimEnd > s+1 {
					t := strings.TrimSpace(lines[trimEnd-1])
					if t == "" || strings.HasPrefix(t, "#") {
						trimEnd--
					} else {
						break
					}
				}
			}
			spans = append(spans, span{start: s, end: trimEnd})
			i = j
			continue
		}
		i++
	}
	if len(spans) == 0 {
		return nil
	}
	var outLines []string
	cursor := 0
	for _, sp := range spans {
		outLines = append(outLines, lines[cursor:sp.start]...)
		cursor = sp.end
	}
	outLines = append(outLines, lines[cursor:]...)
	for len(outLines) > 0 && strings.TrimSpace(outLines[len(outLines)-1]) == "" {
		outLines = outLines[:len(outLines)-1]
	}
	return outLines
}

func deleteTOMLConfig(data []byte, name string, force bool) ([]byte, bool, error) {
	beforeDoc, err := parseTOMLSafe(data)
	if err != nil {
		return nil, false, err
	}
	existingEntry, hadEntry, err := extractTOMLServerEntry(beforeDoc, name)
	if err != nil {
		return nil, false, err
	}
	if !hadEntry {
		return nil, false, nil
	}
	if !force && !isSwazzEntry(existingEntry, "") {
		return nil, false, fmt.Errorf("existing entry %q does not appear to be swazz-engine; pass --force to remove", name)
	}

	lines, lineEnding := splitLinesPreserve(data)
	headers := scanTOMLHeaders(lines)
	outLines := removeTOMLSectionSpans(lines, headers, name)
	if outLines == nil && len(lines) > 0 {
		// Check if any header matched at all (if all lines were removed, outLines can be empty slice, not nil,
		// unless no header matched).
		matched := false
		for _, h := range headers {
			if h.valid && matchMCPServersPrefix(h.parts, name) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, false, fmt.Errorf("mcp_servers.%s is defined via an inline table or dotted key; please remove it manually", name)
		}
	}

	var out []byte
	if len(outLines) == 0 {
		out = []byte("")
	} else {
		out = []byte(strings.Join(outLines, lineEnding) + lineEnding)
	}

	if err := verifyTOMLStructuralPreservation(data, out, name); err != nil {
		return nil, false, err
	}
	return out, true, nil
}

func readTOMLEntry(data []byte, name string) (ServerEntry, bool, error) {
	doc, err := parseTOMLSafe(data)
	if err != nil {
		return ServerEntry{}, false, err
	}
	return extractTOMLServerEntry(doc, name)
}
