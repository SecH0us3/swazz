// Copyright (c) 2026 Swazz Authors
// This file is part of Swazz
// Swazz is licensed under the Business Source License 1.1 (BSL 1.1)
// See the LICENSE file in the project root or visit https://github.com/SecH0us3/swazz for more details

package mcpserver

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testEnv(t *testing.T, goos string) (Env, string, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	work := filepath.Join(root, "work")
	appData := filepath.Join(root, "appdata")
	xdg := filepath.Join(root, "xdg")
	require.NoError(t, os.MkdirAll(home, 0700))
	require.NoError(t, os.MkdirAll(work, 0700))
	require.NoError(t, os.MkdirAll(appData, 0700))
	require.NoError(t, os.MkdirAll(xdg, 0700))
	return Env{
		HomeDir:       home,
		AppDataDir:    appData,
		XDGConfigHome: xdg,
		WorkDir:       work,
		GOOS:          goos,
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
	}, home, work
}

func TestInstallAllSevenClientsAndIdempotency(t *testing.T) {
	clients := []struct {
		id        string
		goos      string
		rootKey   string
		wantType  string
		format    ConfigFormat
		relPathFn func(env Env) string
	}{
		{
			id:       "claude-code",
			goos:     "darwin",
			rootKey:  "mcpServers",
			wantType: "stdio",
			format:   FormatJSON,
			relPathFn: func(env Env) string {
				return filepath.Join(env.HomeDir, ".claude.json")
			},
		},
		{
			id:      "claude-desktop",
			goos:    "darwin",
			rootKey: "mcpServers",
			format:  FormatJSON,
			relPathFn: func(env Env) string {
				return filepath.Join(env.HomeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json")
			},
		},
		{
			id:      "cursor",
			goos:    "linux",
			rootKey: "mcpServers",
			format:  FormatJSON,
			relPathFn: func(env Env) string {
				return filepath.Join(env.HomeDir, ".cursor", "mcp.json")
			},
		},
		{
			id:      "antigravity",
			goos:    "linux",
			rootKey: "mcpServers",
			format:  FormatJSON,
			relPathFn: func(env Env) string {
				return filepath.Join(env.HomeDir, ".gemini", "config", "mcp_config.json")
			},
		},
		{
			id:      "windsurf",
			goos:    "linux",
			rootKey: "mcpServers",
			format:  FormatJSON,
			relPathFn: func(env Env) string {
				return filepath.Join(env.HomeDir, ".codeium", "windsurf", "mcp_config.json")
			},
		},
		{
			id:       "vscode",
			goos:     "linux",
			rootKey:  "servers",
			wantType: "stdio",
			format:   FormatJSON,
			relPathFn: func(env Env) string {
				return filepath.Join(env.XDGConfigHome, "Code", "User", "mcp.json")
			},
		},
		{
			id:     "codex",
			goos:   "linux",
			format: FormatTOML,
			relPathFn: func(env Env) string {
				return filepath.Join(env.HomeDir, ".codex", "config.toml")
			},
		},
	}

	for _, tc := range clients {
		t.Run(tc.id, func(t *testing.T) {
			env, _, _ := testEnv(t, tc.goos)
			expectedPath := tc.relPathFn(env)

			opts := InstallOptions{
				Client:          tc.id,
				Scope:           ScopeUser,
				Name:            "swazz",
				AllowPrivateIPs: true,
				Command:         "/opt/homebrew/bin/swazz-engine",
			}

			res1, err := Install(env, opts)
			require.NoError(t, err)
			require.Len(t, res1, 1)
			assert.Equal(t, "installed", res1[0].Status)
			assert.Equal(t, expectedPath, res1[0].ConfigPath)
			assert.Equal(t, tc.format, res1[0].Format)

			// Verify 0600 permissions on newly created file (POSIX).
			if runtime.GOOS != "windows" {
				info, err := os.Stat(expectedPath)
				require.NoError(t, err)
				assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
			}

			// Verify idempotency on second install.
			res2, err := Install(env, opts)
			require.NoError(t, err)
			require.Len(t, res2, 1)
			assert.Equal(t, "unchanged", res2[0].Status)

			// Verify status reports present with exact entry.
			st, err := Status(env, StatusOptions{Client: tc.id, Scope: ScopeUser, Name: "swazz"})
			require.NoError(t, err)
			require.Len(t, st, 1)
			assert.Equal(t, "present", st[0].Status)
			require.NotNil(t, st[0].Entry)
			assert.Equal(t, tc.wantType, st[0].Entry.Type)
			assert.Equal(t, "/opt/homebrew/bin/swazz-engine", st[0].Entry.Command)
			assert.Equal(t, []string{"mcp", "--allow-private-ips"}, st[0].Entry.Args)

			// Verify JSON root key for JSON clients.
			if tc.format == FormatJSON {
				raw, err := os.ReadFile(expectedPath)
				require.NoError(t, err)
				var doc map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(raw, &doc))
				_, hasKey := doc[tc.rootKey]
				assert.True(t, hasKey, "expected JSON root key %q", tc.rootKey)
			}

			// Verify uninstall removes only swazz entry.
			unres, err := Uninstall(env, UninstallOptions{Client: tc.id, Scope: ScopeUser, Name: "swazz"})
			require.NoError(t, err)
			require.Len(t, unres, 1)
			assert.Equal(t, "uninstalled", unres[0].Status)

			stAfter, err := Status(env, StatusOptions{Client: tc.id, Scope: ScopeUser, Name: "swazz"})
			require.NoError(t, err)
			assert.Equal(t, "absent", stAfter[0].Status)
		})
	}
}

func TestProjectScopeAndAutoDefault(t *testing.T) {
	env, _, work := testEnv(t, "darwin")

	// Default --scope project with --client auto targets claude-code -> ./.mcp.json
	res, err := Install(env, InstallOptions{
		Client:  "auto",
		Scope:   ScopeProject,
		Name:    "swazz",
		Command: "/usr/local/bin/swazz-engine",
	})
	require.NoError(t, err)
	require.Len(t, res, 1)
	assert.Equal(t, "claude-code", res[0].Client)
	assert.Equal(t, ScopeProject, res[0].Scope)
	assert.Equal(t, filepath.Join(work, ".mcp.json"), res[0].ConfigPath)

	// Project-unsupported client returns error.
	_, err = Install(env, InstallOptions{
		Client:  "codex",
		Scope:   ScopeProject,
		Name:    "swazz",
		Command: "/usr/local/bin/swazz-engine",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not support --scope project")
}

func TestPreservesOtherServersWithoutSecretLeakage(t *testing.T) {
	env, home, _ := testEnv(t, "darwin")
	cfgPath := filepath.Join(home, ".claude.json")

	secretToken := "super_secret_bearer_token_do_not_leak"
	initial := `{
  "numStartups": 42,
  "mcpServers": {
    "other-service": {
      "type": "stdio",
      "command": "node",
      "args": ["server.js"],
      "env": {
        "API_TOKEN": "` + secretToken + `"
      }
    }
  }
}
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(initial), 0644))

	// Dry run must not touch file and must not leak secretToken in returned results.
	dryRes, err := Install(env, InstallOptions{
		Client:  "claude-code",
		Scope:   ScopeUser,
		Name:    "swazz",
		Command: "/usr/local/bin/swazz-engine",
		DryRun:  true,
	})
	require.NoError(t, err)
	assert.Equal(t, "dry_run", dryRes[0].Status)
	dryJSON, err := json.Marshal(dryRes)
	require.NoError(t, err)
	assert.NotContains(t, string(dryJSON), secretToken)

	// Real install preserves other-service and numStartups.
	res, err := Install(env, InstallOptions{
		Client:  "claude-code",
		Scope:   ScopeUser,
		Name:    "swazz",
		Command: "/usr/local/bin/swazz-engine",
	})
	require.NoError(t, err)
	assert.Equal(t, "installed", res[0].Status)

	// File permissions preserved (0644).
	if runtime.GOOS != "windows" {
		info, err := os.Stat(cfgPath)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0644), info.Mode().Perm())
	}

	updatedRaw, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	assert.Contains(t, string(updatedRaw), secretToken)
	assert.Contains(t, string(updatedRaw), `"numStartups": 42`)

	// Status must NEVER leak other-service or its secret.
	stRes, err := Status(env, StatusOptions{Client: "claude-code", Scope: ScopeUser, Name: "swazz"})
	require.NoError(t, err)
	stJSON, err := json.Marshal(stRes)
	require.NoError(t, err)
	assert.NotContains(t, string(stJSON), secretToken)
	assert.NotContains(t, string(stJSON), "other-service")

	// Uninstall preserves other-service.
	_, err = Uninstall(env, UninstallOptions{Client: "claude-code", Scope: ScopeUser, Name: "swazz"})
	require.NoError(t, err)
	afterUninstall, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	assert.Contains(t, string(afterUninstall), secretToken)
	assert.NotContains(t, string(afterUninstall), `"swazz"`)
}

func TestCodexTOMLSectionAwareAndWindowsPaths(t *testing.T) {
	env, home, _ := testEnv(t, "windows")
	codexDir := filepath.Join(home, ".codex")
	require.NoError(t, os.MkdirAll(codexDir, 0700))
	cfgPath := filepath.Join(codexDir, "config.toml")

	initial := `# Global Codex configuration
model = "gpt-5"

[mcp_servers.other]
command = "npx"
args = ["-y", "other-mcp"]

[mcp_servers . "swazz" ]
command = "/usr/local/bin/swazz-engine"
args = ["mcp"]

[features]
sandbox = true
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(initial), 0600))

	winCmd := `C:\Program Files\Swazz\swazz-engine.exe`
	winDB := `C:\Users\Alice\swazz\mcp.db`
	res, err := Install(env, InstallOptions{
		Client:          "codex",
		Scope:           ScopeUser,
		Name:            "swazz",
		AllowPrivateIPs: true,
		DBPath:          winDB,
		Command:         winCmd,
	})
	require.NoError(t, err)
	assert.Equal(t, "updated", res[0].Status)

	out, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	outStr := string(out)
	assert.Contains(t, outStr, "# Global Codex configuration")
	assert.Contains(t, outStr, "[mcp_servers.other]")
	assert.Contains(t, outStr, "[features]")
	assert.Contains(t, outStr, `command = "C:\\Program Files\\Swazz\\swazz-engine.exe"`)
	assert.Contains(t, outStr, `"C:\\Users\\Alice\\swazz\\mcp.db"`)
	assert.NotContains(t, outStr, "/usr/local/bin/swazz-engine")

	// Status parses back unescaped Windows paths.
	st, err := Status(env, StatusOptions{Client: "codex", Scope: ScopeUser, Name: "swazz"})
	require.NoError(t, err)
	require.Len(t, st, 1)
	assert.Equal(t, "present", st[0].Status)
	require.NotNil(t, st[0].Entry)
	assert.Equal(t, winCmd, st[0].Entry.Command)
	assert.Equal(t, []string{"mcp", "--allow-private-ips", "--db", winDB}, st[0].Entry.Args)

	// Uninstall removes only swazz section.
	_, err = Uninstall(env, UninstallOptions{Client: "codex", Scope: ScopeUser, Name: "swazz"})
	require.NoError(t, err)
	after, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	afterStr := string(after)
	assert.Contains(t, afterStr, "[mcp_servers.other]")
	assert.Contains(t, afterStr, "[features]")
	assert.NotContains(t, afterStr, "swazz-engine.exe")
}

func TestFailClosedOnInvalidJSON(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"syntax_error", `{"mcpServers": {`},
		{"top_level_array", `["not", "an", "object"]`},
		{"top_level_null", `null`},
		{"mcpServers_array", `{"mcpServers": []}`},
		{"mcpServers_null", `{"mcpServers": null}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, home, _ := testEnv(t, "darwin")
			cfgPath := filepath.Join(home, ".claude.json")
			require.NoError(t, os.WriteFile(cfgPath, []byte(tc.content), 0600))

			_, err := Install(env, InstallOptions{
				Client:  "claude-code",
				Scope:   ScopeUser,
				Name:    "swazz",
				Command: "/usr/local/bin/swazz-engine",
			})
			require.Error(t, err)

			// Original file must remain completely untouched.
			got, err := os.ReadFile(cfgPath)
			require.NoError(t, err)
			assert.Equal(t, tc.content, string(got))
		})
	}
}

func TestInputValidation(t *testing.T) {
	env, _, _ := testEnv(t, "darwin")

	badNames := []string{"", "bad name", "bad.name", "bad/name", strings.Repeat("a", 65), "bad$name"}
	for _, n := range badNames {
		err := ValidateServerName(n)
		assert.Error(t, err, "expected error for name %q", n)
	}

	for _, bad := range []string{"/bin/swazz\x00", "/bin/swazz\n", "/bin/swazz\r"} {
		_, err := Install(env, InstallOptions{
			Client:  "claude-code",
			Scope:   ScopeUser,
			Name:    "swazz",
			Command: bad,
		})
		assert.Error(t, err)

		_, err = Install(env, InstallOptions{
			Client:  "claude-code",
			Scope:   ScopeUser,
			Name:    "swazz",
			Command: "/usr/local/bin/swazz-engine",
			DBPath:  bad,
		})
		assert.Error(t, err)
	}
}

func TestSymlinkDotfilesAndRejectNonRegular(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/FIFO test")
	}

	t.Run("valid_dotfile_symlink", func(t *testing.T) {
		env, home, _ := testEnv(t, "darwin")
		dotfilesDir := filepath.Join(t.TempDir(), "dotfiles")
		require.NoError(t, os.MkdirAll(dotfilesDir, 0700))
		realCfg := filepath.Join(dotfilesDir, "claude.json")
		require.NoError(t, os.WriteFile(realCfg, []byte(`{"existing": true}`), 0640))

		linkPath := filepath.Join(home, ".claude.json")
		require.NoError(t, os.Symlink(realCfg, linkPath))

		res, err := Install(env, InstallOptions{
			Client:  "claude-code",
			Scope:   ScopeUser,
			Name:    "swazz",
			Command: "/opt/homebrew/bin/swazz-engine",
		})
		require.NoError(t, err)
		assert.Equal(t, "installed", res[0].Status)

		// Symlink must still be a symlink, and realCfg must contain the new entry.
		linfo, err := os.Lstat(linkPath)
		require.NoError(t, err)
		assert.NotZero(t, linfo.Mode()&os.ModeSymlink)

		raw, err := os.ReadFile(realCfg)
		require.NoError(t, err)
		assert.Contains(t, string(raw), `"swazz"`)
		assert.Contains(t, string(raw), `"existing": true`)
	})

	t.Run("broken_symlink_rejected", func(t *testing.T) {
		env, home, _ := testEnv(t, "darwin")
		linkPath := filepath.Join(home, ".claude.json")
		require.NoError(t, os.Symlink("/nonexistent/target/claude.json", linkPath))

		_, err := Install(env, InstallOptions{
			Client:  "claude-code",
			Scope:   ScopeUser,
			Name:    "swazz",
			Command: "/opt/homebrew/bin/swazz-engine",
		})
		require.Error(t, err)
	})
}

func TestCodexTOMLReviewFixes(t *testing.T) {
	t.Run("array_of_tables_preserved_and_multiline_string_ignored", func(t *testing.T) {
		env, home, _ := testEnv(t, "linux")
		codexDir := filepath.Join(home, ".codex")
		require.NoError(t, os.MkdirAll(codexDir, 0700))
		cfgPath := filepath.Join(codexDir, "config.toml")

		initial := `description = """
[mcp_servers.swazz]
command = "fake-inside-string"
"""

[mcp_servers.swazz]
command = "/usr/local/bin/swazz-engine"
args = [
  "mcp",
  "--allow-private-ips",
]
startup_timeout_sec = 30
enabled = false

[mcp_servers.swazz.env]
CUSTOM_VAR = "keep-me"

[[skills.config]]
name = "audit"
enabled = true

# my notes before tui
[tui]
theme = "dark"
`
		require.NoError(t, os.WriteFile(cfgPath, []byte(initial), 0600))

		// Status reads multiline args accurately.
		st, err := Status(env, StatusOptions{Client: "codex", Scope: ScopeUser, Name: "swazz"})
		require.NoError(t, err)
		require.Len(t, st, 1)
		assert.Equal(t, "present", st[0].Status)
		assert.Equal(t, []string{"mcp", "--allow-private-ips"}, st[0].Entry.Args)

		// Install over existing swazz preserves startup_timeout_sec = 30, enabled = false, and [[skills.config]].
		res, err := Install(env, InstallOptions{
			Client:  "codex",
			Scope:   ScopeUser,
			Name:    "swazz",
			Command: "/opt/homebrew/bin/swazz-engine",
		})
		require.NoError(t, err)
		assert.Equal(t, "updated", res[0].Status)

		afterInstall, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		afterInstallStr := string(afterInstall)
		assert.Contains(t, afterInstallStr, `startup_timeout_sec = 30`)
		assert.Contains(t, afterInstallStr, `enabled = false`)
		assert.Contains(t, afterInstallStr, `[[skills.config]]`)
		assert.Contains(t, afterInstallStr, `command = "fake-inside-string"`)

		// Uninstall removes [mcp_servers.swazz] AND [mcp_servers.swazz.env],
		// while preserving [[skills.config]] and "# my notes before tui" before [tui].
		unres, err := Uninstall(env, UninstallOptions{Client: "codex", Scope: ScopeUser, Name: "swazz"})
		require.NoError(t, err)
		assert.Equal(t, "uninstalled", unres[0].Status)

		afterUninstall, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		afterUnStr := string(afterUninstall)
		assert.NotContains(t, afterUnStr, `/opt/homebrew/bin/swazz-engine`)
		assert.NotContains(t, afterUnStr, `startup_timeout_sec = 30`)
		assert.NotContains(t, afterUnStr, `[mcp_servers.swazz.env]`)
		assert.Contains(t, afterUnStr, `[[skills.config]]`)
		assert.Contains(t, afterUnStr, `# my notes before tui`)
		assert.Contains(t, afterUnStr, `[tui]`)
		assert.Contains(t, afterUnStr, `command = "fake-inside-string"`)
	})

	t.Run("broken_toml_fails_closed_without_secret_leak", func(t *testing.T) {
		env, home, _ := testEnv(t, "linux")
		codexDir := filepath.Join(home, ".codex")
		require.NoError(t, os.MkdirAll(codexDir, 0700))
		cfgPath := filepath.Join(codexDir, "config.toml")

		broken := "secret_token = \"TOP_SECRET_123\" = invalid\n"
		require.NoError(t, os.WriteFile(cfgPath, []byte(broken), 0600))

		for _, dry := range []bool{true, false} {
			_, err := Install(env, InstallOptions{
				Client:  "codex",
				Scope:   ScopeUser,
				Name:    "swazz",
				Command: "/usr/local/bin/swazz-engine",
				DryRun:  dry,
			})
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "TOP_SECRET_123")
		}

		got, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		assert.Equal(t, broken, string(got))
	})

	t.Run("inline_table_rejected_without_duplication", func(t *testing.T) {
		env, home, _ := testEnv(t, "linux")
		codexDir := filepath.Join(home, ".codex")
		require.NoError(t, os.MkdirAll(codexDir, 0700))
		cfgPath := filepath.Join(codexDir, "config.toml")

		inline := "[mcp_servers]\nswazz = { command = \"/usr/local/bin/swazz-engine\", args = [\"mcp\"] }\n"
		require.NoError(t, os.WriteFile(cfgPath, []byte(inline), 0600))

		_, err := Install(env, InstallOptions{
			Client:  "codex",
			Scope:   ScopeUser,
			Name:    "swazz",
			Command: "/opt/homebrew/bin/swazz-engine",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "inline table")

		got, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		assert.Equal(t, inline, string(got))
	})
}

func TestJSONPreservesFieldsAndZeroByteFileAndForeignName(t *testing.T) {
	t.Run("zero_byte_json_treated_as_empty_object", func(t *testing.T) {
		env, home, _ := testEnv(t, "darwin")
		cfgPath := filepath.Join(home, ".claude.json")
		require.NoError(t, os.WriteFile(cfgPath, []byte(""), 0600))

		res, err := Install(env, InstallOptions{
			Client:  "claude-code",
			Scope:   ScopeUser,
			Name:    "swazz",
			Command: "/usr/local/bin/swazz-engine",
		})
		require.NoError(t, err)
		assert.Equal(t, "installed", res[0].Status)
	})

	t.Run("existing_file_without_swazz_returns_installed_not_updated", func(t *testing.T) {
		env, home, _ := testEnv(t, "darwin")
		cfgPath := filepath.Join(home, ".claude.json")
		require.NoError(t, os.WriteFile(cfgPath, []byte(`{"mcpServers": {"other": {"command": "node", "args": ["a.js"]}}}`), 0600))

		res, err := Install(env, InstallOptions{
			Client:  "claude-code",
			Scope:   ScopeUser,
			Name:    "swazz",
			Command: "/usr/local/bin/swazz-engine",
		})
		require.NoError(t, err)
		assert.Equal(t, "installed", res[0].Status)
	})

	t.Run("preserves_env_and_disabled_on_reinstall", func(t *testing.T) {
		env, home, _ := testEnv(t, "darwin")
		cfgPath := filepath.Join(home, ".claude.json")
		initial := `{
  "mcpServers": {
    "swazz": {
      "type": "stdio",
      "command": "/usr/local/bin/swazz-engine",
      "args": ["mcp"],
      "env": {"FOO": "bar"},
      "disabled": true
    }
  }
}`
		require.NoError(t, os.WriteFile(cfgPath, []byte(initial), 0600))

		res, err := Install(env, InstallOptions{
			Client:          "claude-code",
			Scope:           ScopeUser,
			Name:            "swazz",
			AllowPrivateIPs: true,
			Command:         "/opt/homebrew/bin/swazz-engine",
		})
		require.NoError(t, err)
		assert.Equal(t, "updated", res[0].Status)

		raw, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		assert.Contains(t, string(raw), `"FOO": "bar"`)
		assert.Contains(t, string(raw), `"disabled": true`)
	})

	t.Run("foreign_name_redacted_in_status_and_protected_unless_force", func(t *testing.T) {
		env, home, _ := testEnv(t, "darwin")
		cfgPath := filepath.Join(home, ".claude.json")
		initial := `{
  "mcpServers": {
    "custom": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "other-mcp", "--token", "MARK_SECRET"]
    }
  }
}`
		require.NoError(t, os.WriteFile(cfgPath, []byte(initial), 0600))

		st, err := Status(env, StatusOptions{Client: "claude-code", Scope: ScopeUser, Name: "custom"})
		require.NoError(t, err)
		require.Len(t, st, 1)
		assert.Equal(t, "present", st[0].Status)
		assert.True(t, st[0].Foreign)
		assert.True(t, st[0].ArgsRedacted)
		assert.Equal(t, []string{"<redacted>"}, st[0].Entry.Args)
		stJSON, err := json.Marshal(st)
		require.NoError(t, err)
		assert.NotContains(t, string(stJSON), "MARK_SECRET")

		// Uninstall without --force must refuse foreign entry.
		_, err = Uninstall(env, UninstallOptions{
			Client: "claude-code",
			Scope:  ScopeUser,
			Name:   "custom",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--force")
		assert.NotContains(t, err.Error(), "MARK_SECRET")

		_, err = Install(env, InstallOptions{
			Client:  "claude-code",
			Scope:   ScopeUser,
			Name:    "custom",
			Command: "/usr/local/bin/swazz-engine",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--force")
		assert.NotContains(t, err.Error(), "MARK_SECRET")

		res, err := Install(env, InstallOptions{
			Client:  "claude-code",
			Scope:   ScopeUser,
			Name:    "custom",
			Command: "/usr/local/bin/swazz-engine",
			Force:   true,
		})
		require.NoError(t, err)
		assert.Equal(t, "updated", res[0].Status)
	})
}

func TestEnvOverridesAndRelativePaths(t *testing.T) {
	env, _, work := testEnv(t, "linux")
	env.CodexHome = filepath.Join(work, "custom-codex")
	env.ClaudeConfigDir = filepath.Join(work, "custom-claude")
	require.NoError(t, os.MkdirAll(env.CodexHome, 0700))
	require.NoError(t, os.MkdirAll(env.ClaudeConfigDir, 0700))

	res, err := Install(env, InstallOptions{
		Client:  "auto",
		Scope:   ScopeUser,
		Name:    "swazz",
		Command: "swazz-engine",
		DBPath:  filepath.Join("rel", "mcp.db"),
	})
	require.NoError(t, err)
	require.Len(t, res, 2)
	assert.Equal(t, filepath.Join(env.ClaudeConfigDir, ".claude.json"), res[0].ConfigPath)
	assert.Equal(t, filepath.Join(env.CodexHome, "config.toml"), res[1].ConfigPath)
	// Bare binary name stays bare; relative --db becomes absolute.
	assert.Equal(t, "swazz-engine", res[0].Entry.Command)
	assert.True(t, filepath.IsAbs(res[0].Entry.Args[2]))

	// Relative --command with path separator becomes absolute.
	resRel, err := Install(env, InstallOptions{
		Client:  "claude-code",
		Scope:   ScopeUser,
		Name:    "swazz",
		Command: filepath.Join(".", "bin", "swazz-engine"),
	})
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(resRel[0].Entry.Command))
}

func TestWorthFixingRound2Cases(t *testing.T) {
	t.Run("W1_force_overwrite_foreign_url_server_json_does_not_mix_fields", func(t *testing.T) {
		env, home, _ := testEnv(t, "darwin")
		cfgPath := filepath.Join(home, ".claude.json")
		initial := `{
  "mcpServers": {
    "gh": {
      "url": "https://example.com/mcp?a=1&b=2",
      "headers": {"Authorization": "Bearer secret"},
      "env": {"KEEP_NOT": "should_be_removed"}
    },
    "other": {
      "url": "https://other.example.com/mcp?x=1&y=<tag>"
    }
  }
}`
		require.NoError(t, os.WriteFile(cfgPath, []byte(initial), 0600))

		res, err := Install(env, InstallOptions{
			Client:  "claude-code",
			Scope:   ScopeUser,
			Name:    "gh",
			Command: "/usr/local/bin/swazz-engine",
			Force:   true,
		})
		require.NoError(t, err)
		assert.Equal(t, "updated", res[0].Status)

		raw, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		rawStr := string(raw)
		assert.NotContains(t, rawStr, "https://example.com/mcp")
		assert.NotContains(t, rawStr, "Authorization")
		assert.NotContains(t, rawStr, "KEEP_NOT")
		// NIT: & and < in other servers must not be HTML-escaped.
		assert.Contains(t, rawStr, "https://other.example.com/mcp?x=1&y=<tag>")
	})

	t.Run("W1_force_overwrite_foreign_url_server_toml_removes_subtables", func(t *testing.T) {
		env, home, _ := testEnv(t, "linux")
		codexDir := filepath.Join(home, ".codex")
		require.NoError(t, os.MkdirAll(codexDir, 0700))
		cfgPath := filepath.Join(codexDir, "config.toml")

		initial := `[mcp_servers.gh]
url = "https://example.com/mcp"
bearer_token_env_var = "GH_TOKEN"

[mcp_servers.gh.http_headers]
X-Custom = "1"

[features]
sandbox = true
`
		require.NoError(t, os.WriteFile(cfgPath, []byte(initial), 0600))

		res, err := Install(env, InstallOptions{
			Client:  "codex",
			Scope:   ScopeUser,
			Name:    "gh",
			Command: "/usr/local/bin/swazz-engine",
			Force:   true,
		})
		require.NoError(t, err)
		assert.Equal(t, "updated", res[0].Status)

		raw, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		rawStr := string(raw)
		assert.NotContains(t, rawStr, "https://example.com/mcp")
		assert.NotContains(t, rawStr, "GH_TOKEN")
		assert.NotContains(t, rawStr, "mcp_servers.gh.http_headers")
		assert.Contains(t, rawStr, `[features]`)
		assert.Contains(t, rawStr, `command = "/usr/local/bin/swazz-engine"`)
	})

	t.Run("W2_crlf_toml_with_multiline_string_preserved", func(t *testing.T) {
		env, home, _ := testEnv(t, "windows")
		codexDir := filepath.Join(home, ".codex")
		require.NoError(t, os.MkdirAll(codexDir, 0700))
		cfgPath := filepath.Join(codexDir, "config.toml")

		initial := "prompt = \"\"\"\r\nline1\r\nline2\r\n\"\"\"\r\n\r\n[tui]\r\ntheme = \"dark\"\r\n"
		require.NoError(t, os.WriteFile(cfgPath, []byte(initial), 0600))

		res, err := Install(env, InstallOptions{
			Client:  "codex",
			Scope:   ScopeUser,
			Name:    "swazz",
			Command: `C:\Program Files\Swazz\swazz-engine.exe`,
		})
		require.NoError(t, err)
		assert.Equal(t, "installed", res[0].Status)

		raw, err := os.ReadFile(cfgPath)
		require.NoError(t, err)
		assert.Contains(t, string(raw), "\r\n")
		assert.NotContains(t, strings.ReplaceAll(string(raw), "\r\n", ""), "\n")
	})

	t.Run("W3_isSwazzEntry_recognizes_swazz_prefix_case_insensitively", func(t *testing.T) {
		assert.True(t, isSwazzEntry(ServerEntry{Command: "/opt/bin/swazz", Args: []string{"mcp"}}, ""))
		assert.True(t, isSwazzEntry(ServerEntry{Command: `C:\bin\SWAZZ-Custom.exe`, Args: []string{"mcp", "--allow-private-ips"}}, ""))
		assert.False(t, isSwazzEntry(ServerEntry{Command: "/opt/bin/swazz", Args: []string{"start"}}, ""))
		assert.False(t, isSwazzEntry(ServerEntry{Command: "npx", Args: []string{"mcp"}}, ""))
	})
}
