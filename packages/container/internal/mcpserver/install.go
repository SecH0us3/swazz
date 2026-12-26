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
	"regexp"
	"runtime"
	"strings"
)

const maxConfigBytes = 10 << 20 // 10 MiB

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
	HomeDir       string
	AppDataDir    string
	XDGConfigHome string
	WorkDir       string
	GOOS          string
	LookPath      func(string) (string, error)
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
		HomeDir:       home,
		AppDataDir:    os.Getenv("APPDATA"),
		XDGConfigHome: os.Getenv("XDG_CONFIG_HOME"),
		WorkDir:       wd,
		GOOS:          runtime.GOOS,
		LookPath:      exec.LookPath,
	}, nil
}

// ClientSpec describes a supported MCP client and how its config is located and formatted.
type ClientSpec struct {
	ID              string
	DisplayName     string
	Format          ConfigFormat
	JSONRootKey     string // "mcpServers" or "servers"
	IncludeTypeStdio bool
	SupportsProject bool
	UserPath        func(Env) (string, error)
	ProjectPath     func(Env) (string, error)
	DetectUser      func(Env) bool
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
				if e.HomeDir == "" {
					return "", errors.New("home directory is empty")
				}
				return filepath.Join(e.HomeDir, ".codex", "config.toml"), nil
			},
			DetectUser: func(e Env) bool {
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

// ValidateSingleLineValue rejects NUL bytes, CR, and LF in CLI path/command arguments.
func ValidateSingleLineValue(flagName, val string) error {
	if strings.ContainsAny(val, "\x00\r\n") {
		return fmt.Errorf("invalid %s: must not contain NUL, CR, or LF characters", flagName)
	}
	return nil
}

// ResolveCommandPath resolves the swazz-engine executable path without EvalSymlinks
// (preserving Homebrew/shim paths) and warns if it points to a temporary build.
func ResolveCommandPath(override string) (cmdPath string, warning string, err error) {
	if override != "" {
		if err := ValidateSingleLineValue("--command", override); err != nil {
			return "", "", err
		}
		return override, "", nil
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
		args = append(args, "--db", dbPath)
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
	Client     string       `json:"client"`
	Scope      Scope        `json:"scope"`
	ConfigPath string       `json:"config_path"`
	Format     ConfigFormat `json:"format"`
	Status     string       `json:"status"` // installed, updated, unchanged, uninstalled, not_found, dry_run, present, absent
	Detected   bool         `json:"detected,omitempty"`
	Entry      *ServerEntry `json:"entry,omitempty"`
	Error      string       `json:"error,omitempty"`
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
}

// UninstallOptions configures Uninstall.
type UninstallOptions struct {
	Client string
	Scope  Scope
	Name   string
	DryRun bool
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

func resolveInstallTargets(env Env, client string, scope Scope) ([]targetClient, error) {
	if scope != ScopeUser && scope != ScopeProject {
		return nil, fmt.Errorf("invalid --scope %q: must be 'user' or 'project'", scope)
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

		status, err := applyInstallTarget(t.spec, t.path, opts.Name, entry, opts.DryRun)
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
		status, err := applyUninstallTarget(t.spec, t.path, opts.Name, opts.DryRun)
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
			res.Entry = &entry
		} else {
			res.Status = "absent"
		}
		results = append(results, res)
	}
	return results, firstErr
}

func applyInstallTarget(spec ClientSpec, path, name string, entry ServerEntry, dryRun bool) (string, error) {
	data, writeTarget, perm, exists, err := readRegularConfig(path)
	if err != nil {
		return "", err
	}

	var newData []byte
	var changed bool
	switch spec.Format {
	case FormatJSON:
		newData, changed, err = upsertJSONConfig(data, exists, spec.JSONRootKey, name, entry)
	case FormatTOML:
		newData, changed, err = upsertTOMLConfig(data, exists, name, entry)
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

	if err := writeAtomicFile(writeTarget, newData, perm); err != nil {
		return "", err
	}
	if exists {
		return "updated", nil
	}
	return "installed", nil
}

func applyUninstallTarget(spec ClientSpec, path, name string, dryRun bool) (string, error) {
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
		newData, removed, err = deleteJSONConfig(data, spec.JSONRootKey, name)
	case FormatTOML:
		newData, removed, err = deleteTOMLConfig(data, name)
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
	if err := writeAtomicFile(writeTarget, newData, perm); err != nil {
		return "", err
	}
	return "uninstalled", nil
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

func writeAtomicFile(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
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
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Rename(tmpName, target); err != nil { // #nosec G703 -- target is validated user/project config path
		return fmt.Errorf("rename %s -> %s: %w", tmpName, target, err)
	}
	cleanup = false
	return nil
}

func parseJSONRootAndServers(data []byte, rootKey string) (map[string]json.RawMessage, map[string]json.RawMessage, error) {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON config: %w", err)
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

func upsertJSONConfig(data []byte, exists bool, rootKey, name string, entry ServerEntry) ([]byte, bool, error) {
	var root map[string]json.RawMessage
	var servers map[string]json.RawMessage
	if exists {
		var err error
		root, servers, err = parseJSONRootAndServers(data, rootKey)
		if err != nil {
			return nil, false, err
		}
		if existingRaw, ok := servers[name]; ok {
			var existing ServerEntry
			if err := json.Unmarshal(existingRaw, &existing); err == nil && entriesEqual(existing, entry) {
				return nil, false, nil
			}
		}
	} else {
		root = make(map[string]json.RawMessage)
		servers = make(map[string]json.RawMessage)
	}

	entryBytes, err := json.Marshal(entry)
	if err != nil {
		return nil, false, err
	}
	servers[name] = json.RawMessage(entryBytes)

	serversBytes, err := json.Marshal(servers)
	if err != nil {
		return nil, false, err
	}
	root[rootKey] = json.RawMessage(serversBytes)

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, false, err
	}
	out = append(out, '\n')
	return out, true, nil
}

func deleteJSONConfig(data []byte, rootKey, name string) ([]byte, bool, error) {
	root, servers, err := parseJSONRootAndServers(data, rootKey)
	if err != nil {
		return nil, false, err
	}
	if _, ok := servers[name]; !ok {
		return nil, false, nil
	}
	delete(servers, name)

	serversBytes, err := json.Marshal(servers)
	if err != nil {
		return nil, false, err
	}
	root[rootKey] = json.RawMessage(serversBytes)

	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, false, err
	}
	out = append(out, '\n')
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
		return ServerEntry{}, true, fmt.Errorf("invalid entry for %q: %w", name, err)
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

// --- Section-aware Codex TOML editor ---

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

func renderTOMLSection(name string, entry ServerEntry) []string {
	quotedArgs := make([]string, len(entry.Args))
	for i, a := range entry.Args {
		quotedArgs[i] = tomlQuoteString(a)
	}
	return []string{
		fmt.Sprintf("[mcp_servers.%s]", name),
		fmt.Sprintf("command = %s", tomlQuoteString(entry.Command)),
		fmt.Sprintf("args = [%s]", strings.Join(quotedArgs, ", ")),
	}
}

func isTOMLTableHeader(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "[") {
		return "", false
	}
	// Find matching ']' outside quotes.
	inDouble := false
	inSingle := false
	escaped := false
	endIdx := -1
	for i := 1; i < len(trimmed); i++ {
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
			endIdx = i
		}
		if endIdx != -1 {
			break
		}
	}
	if endIdx == -1 {
		return "", false
	}
	rest := strings.TrimSpace(trimmed[endIdx+1:])
	if rest != "" && !strings.HasPrefix(rest, "#") {
		return "", false
	}
	inner := strings.TrimSpace(trimmed[1:endIdx])
	// Handle [[array_of_tables]] by stripping outer brackets if present.
	if strings.HasPrefix(inner, "[") && strings.HasSuffix(rest, "]") {
		return "", true
	}
	return inner, true
}

func matchMCPServersSection(headerInner, targetName string) bool {
	parts := splitTOMLDottedKey(headerInner)
	if len(parts) != 2 {
		return false
	}
	return parts[0] == "mcp_servers" && parts[1] == targetName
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

func splitLinesPreserve(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

func findTOMLSectionBounds(lines []string, name string) (start, end int, found bool) {
	start = -1
	for i, line := range lines {
		inner, isHeader := isTOMLTableHeader(line)
		if !isHeader {
			continue
		}
		if start == -1 {
			if matchMCPServersSection(inner, name) {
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

func upsertTOMLConfig(data []byte, exists bool, name string, entry ServerEntry) ([]byte, bool, error) {
	newSection := renderTOMLSection(name, entry)
	if !exists || len(bytes.TrimSpace(data)) == 0 {
		out := strings.Join(newSection, "\n") + "\n"
		return []byte(out), true, nil
	}

	if existingEntry, present, err := readTOMLEntry(data, name); err == nil && present && entriesEqual(existingEntry, entry) {
		return nil, false, nil
	}

	lines := splitLinesPreserve(data)
	start, end, found := findTOMLSectionBounds(lines, name)

	var outLines []string
	if found {
		outLines = append(outLines, lines[:start]...)
		outLines = append(outLines, newSection...)
		// Preserve a blank line before the next section if the original had one.
		if end < len(lines) {
			outLines = append(outLines, "")
			outLines = append(outLines, lines[end:]...)
		}
	} else {
		outLines = append(outLines, lines...)
		if len(outLines) > 0 && strings.TrimSpace(outLines[len(outLines)-1]) != "" {
			outLines = append(outLines, "")
		}
		outLines = append(outLines, newSection...)
	}

	out := strings.Join(outLines, "\n") + "\n"
	return []byte(out), true, nil
}

func deleteTOMLConfig(data []byte, name string) ([]byte, bool, error) {
	lines := splitLinesPreserve(data)
	start, end, found := findTOMLSectionBounds(lines, name)
	if !found {
		return nil, false, nil
	}

	var outLines []string
	outLines = append(outLines, lines[:start]...)
	// Trim trailing blank lines right before the removed section if we're at EOF
	// or if the next section starts immediately.
	for len(outLines) > 0 && strings.TrimSpace(outLines[len(outLines)-1]) == "" {
		if end >= len(lines) {
			outLines = outLines[:len(outLines)-1]
		} else {
			break
		}
	}
	if end < len(lines) {
		outLines = append(outLines, lines[end:]...)
	}

	if len(outLines) == 0 {
		return []byte(""), true, nil
	}
	out := strings.Join(outLines, "\n") + "\n"
	return []byte(out), true, nil
}

func readTOMLEntry(data []byte, name string) (ServerEntry, bool, error) {
	lines := splitLinesPreserve(data)
	start, end, found := findTOMLSectionBounds(lines, name)
	if !found {
		return ServerEntry{}, false, nil
	}
	var entry ServerEntry
	for _, line := range lines[start+1 : end] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq == -1 {
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		val := strings.TrimSpace(trimmed[eq+1:])
		switch key {
		case "command":
			s, _, err := parseTOMLString(val)
			if err != nil {
				return ServerEntry{}, true, fmt.Errorf("parse TOML command: %w", err)
			}
			entry.Command = s
		case "args":
			arr, err := parseTOMLStringArray(val)
			if err != nil {
				return ServerEntry{}, true, fmt.Errorf("parse TOML args: %w", err)
			}
			entry.Args = arr
		}
	}
	return entry, true, nil
}

func parseTOMLString(s string) (string, string, error) {
	s = strings.TrimSpace(s)
	if len(s) == 0 {
		return "", "", errors.New("empty string")
	}
	switch s[0] {
	case '"':
		var b strings.Builder
		escaped := false
		for i := 1; i < len(s); i++ {
			c := s[i]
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
				return b.String(), s[i+1:], nil
			}
			b.WriteByte(c)
		}
		return "", "", errors.New("unterminated double-quoted TOML string")
	case '\'':
		end := strings.IndexByte(s[1:], '\'')
		if end == -1 {
			return "", "", errors.New("unterminated single-quoted TOML string")
		}
		return s[1 : 1+end], s[2+end:], nil
	default:
		return "", "", fmt.Errorf("expected quoted TOML string, got %q", s)
	}
}

func parseTOMLStringArray(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") {
		return nil, fmt.Errorf("expected '[' for TOML array, got %q", s)
	}
	rest := strings.TrimSpace(s[1:])
	var result []string
	for len(rest) > 0 {
		if strings.HasPrefix(rest, "]") {
			return result, nil
		}
		item, after, err := parseTOMLString(rest)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
		rest = strings.TrimSpace(after)
		if strings.HasPrefix(rest, ",") {
			rest = strings.TrimSpace(rest[1:])
		} else if !strings.HasPrefix(rest, "]") {
			return nil, fmt.Errorf("expected ',' or ']' in TOML array, got %q", rest)
		}
	}
	return nil, errors.New("unterminated TOML array")
}
