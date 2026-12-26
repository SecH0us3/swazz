# Model Context Protocol (MCP) Support

Swazz supports the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/), allowing AI coding assistants (like Claude, Cursor, or other MCP-compatible agents) to interact directly with Swazz to fetch codebase context, query projects, check scan statuses, and trigger fuzzer scans.

---

## Local Standalone Engine MCP (`swazz-engine mcp`) {#local-engine-mcp}

`swazz-engine mcp` runs a **100% free, offline-capable** Model Context Protocol (MCP) server directly inside the Go `swazz-engine` binary over `stdin`/`stdout` (newline-delimited JSON-RPC 2.0), backed by a local pure-Go SQLite database (`~/.swazz/mcp-runs.db`). No `SWAZZ_LICENSE_KEY`, no Swazz Cloud account, and no external telemetry are required or used.

```mermaid
flowchart LR
    Client["AI Assistant (Claude / Cursor / Antigravity)"] <-->|"stdin/stdout JSON-RPC 2.0"| Server["swazz-engine mcp"]
    Server <-->|"WAL SQLite (0600)"| DB[("~/.swazz/mcp-runs.db")]
    Server -->|"SSRF-guarded HTTP/WS/gRPC"| Target["Target API"]
```

### Quickstart {#quickstart}

1. **Install Swazz CLI** via Homebrew (macOS / Linux), download a prebuilt binary from [GitHub Releases](https://github.com/SecH0us3/swazz/releases), or follow the [Installation Guide](./installation.md):
   ```bash
   brew tap SecH0us3/swazz https://github.com/SecH0us3/swazz
   brew trust --formula sech0us3/swazz/swazz
   brew install swazz
   ```
   Homebrew requires explicit trust for third-party taps (Tap Trust) before installing formulas from them (or run `brew trust sech0us3/swazz` to trust the entire tap).
2. **Connect your AI clients in one command** (default keeps SSRF protection enabled for public/staging APIs):
   ```bash
   # Auto-detect installed clients (user scope)
   swazz-engine mcp install
   ```
   For localhost or private LAN targets only (`--allow-private-ips` disables SSRF protection for loopback, private LAN, and cloud metadata ranges; omit it for public APIs):
   ```bash
   swazz-engine mcp install --allow-private-ips
   ```
   Optional targeting and dry-run preview:
   ```bash
   swazz-engine mcp install --client cursor --scope project --dry-run
   ```
   Restart your AI client (if already running) to pick up the new MCP server.
3. **Ask your assistant** to run a scan, inspect high-severity findings, or verify fixes:
   - `"Scan my API using ./openapi.yaml and summarize critical findings."`
   - `"Test POST /api/orders and GET /api/users on http://localhost:8080."`
   - `"Re-run the scan and diff it against the previous run to verify my fixes."`

   Relative paths like `./openapi.yaml` work when your AI client runs inside the project directory; for Claude Desktop, provide a full absolute path instead.
4. **Check status or uninstall** whenever needed:
   ```bash
   swazz-engine mcp status
   swazz-engine mcp status --json
   swazz-engine mcp uninstall --client claude-code
   ```

### CLI Flags

```bash
swazz-engine mcp [options]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--db <path>` | `~/.swazz/mcp-runs.db` | SQLite database path (supports `:memory:` for ephemeral/test runs). |
| `--allow-private-ips` | `false` | Allow scanning private/loopback IP addresses. **CLI-only** (never accepted from MCP tool arguments). |
| `--enable-waf-check` | `false` | Opt-in to external pre-scan WAF fingerprinting via `waf.secmy.app` (disabled by default so scans remain offline-capable and do not send target URLs externally). |
| `--max-concurrent-scans` | `2` | Maximum parallel fuzzing runs (`1..4`). |
| `--max-body-bytes` | `16384` | Maximum stored/returned body bytes per item (`256..65536`). |
| `--max-stored-runs` | `100` | Maximum finished scan runs retained in SQLite (`1..10000`); older runs are pruned automatically. |
| `--log-level` | `info` | Log level (`debug`, `info`, `warn`, `error`); all logs go to `stderr` with ANSI colors disabled. |

### Progressive-Disclosure Tools

Tools are designed to keep AI context windows small: overview tools return aggregates and short previews (`<= 200` chars) without HTTP bodies, cap JSON responses at `64 KiB` (`truncated: true`, `has_more: true` when trimmed), and detail tools enforce `max_body_bytes` (default `4096`, max `16384`). Target-derived responses mark payloads with `"untrusted_target_data": true`.

In MCP mode, pre-scan LLM batching (`use_llm_prepass`), external AI gateway / smart triage calls, OOB callbacks, custom proxy lists, and external WAF fingerprinting (`waf.secmy.app`) are disabled by default so scans remain offline-capable and never leak operator API keys or target URLs. Auxiliary SSRF-protected HTTP clients (OpenAPI spec fetching, WAF fingerprinting, and AI gateway clients) connect directly without using `HTTP_PROXY` or `HTTPS_PROXY` when `--allow-private-ips` is disabled, and use `HTTP_PROXY`/`HTTPS_PROXY` when `--allow-private-ips` is enabled. By contrast, the fuzzing engine (`runner`) honors `HTTP_PROXY`/`HTTPS_PROXY` and—when `--allow-private-ips` is disabled—validates the target host (and `Host` header for plain HTTP) via `ResolvePublic` before sending any request through the proxy (note that the proxy itself re-resolves target hostnames so DNS rebinding remains possible, and scans via `HTTP_PROXY`/`HTTPS_PROXY` will fail if local DNS cannot resolve external names). Local `config_path`, `.proto`, and OpenAPI spec reads require regular target files (`<= 10 MiB`, following symlinks only when the resolved target is a regular file). All configured secrets, auth tokens, URL credentials, and query parameter values are scrubbed before SQLite persistence or MCP output (sensitive `variables` and `cookies` names such as `password`, `token`, `secret`, `key`, `auth`, `session`, `jwt`, `sid`, `cookie`, and `cred` use a 3-character minimum secret length, while generic non-sensitive names use an 8-character minimum).

- `swazz_scan_start`: Start a scan from `target_url`, `swagger_url`, `config_path`, or inline `endpoints`. Rejects `allow_private_ips` in tool arguments and rejects `config_path` files containing `mcp_server.type == "stdio"`.
- `swazz_scan_status`: Poll live or final run status, request counts, and progress.
- `swazz_scan_stop`: Gracefully stop an active scan and persist partial results.
- `swazz_runs_list`: List stored scan runs newest-first (no HTTP bodies).
- `swazz_run_summary`: Aggregate severity counts, top rules, top endpoints, and status distribution (no HTTP bodies).
- `swazz_findings_list`: Paginated findings with short `evidence_preview` (no full bodies).
- `swazz_finding_get`: Detailed finding inspection with capped/sanitized payload and response body.
- `swazz_exchanges_query`: Filter stored exchanges by status, method, endpoint, or anomalies (previews only).
- `swazz_exchange_get`: Detailed exchange inspection with redacted headers and capped/sanitized bodies.
- `swazz_runs_diff`: Compare two runs (`base_run_id` vs `target_run_id`) for new, fixed, and unchanged finding groups.

### Built-in Quickstart (`instructions`, `prompts`, `resources`)

`swazz-engine mcp` advertises three MCP 2024-11-05 onboarding primitives during `initialize`:

- **`initialize.instructions`**: Compact workflow guide covering the 3 scan start modes, progressive-disclosure tool loop, `--allow-private-ips`, and `untrusted_target_data` handling.
- **Prompts (`prompts/list`, `prompts/get`)**:
  - `quick_api_audit` (optional `target_url`, `swagger_url`): bounded scan + severity triage workflow.
  - `triage_latest_run` (optional `run_id`): summarize and inspect findings from an existing run.
  - `verify_fixes` (required `base_run_id`, optional `target_url`, `swagger_url`): re-scan and diff against a baseline run.
- **Resource (`resources/list`, `resources/read`)**:
  - `swazz://guide/quickstart` (`text/markdown`): cheat sheet of start modes, `endpoints` schema, defaults, all 10 tools, CLI flags, and security limits.

### One-Command Client Setup (`install`, `uninstall`, `status`) {#client-install}

Instead of editing client config files by hand, you can register, inspect, or remove the `swazz-engine mcp` entry automatically:

```bash
# Auto-detect installed clients (user scope)
swazz-engine mcp install --allow-private-ips

# Target a specific client or project-scoped config (defaults to claude-code -> ./.mcp.json)
swazz-engine mcp install --client cursor
swazz-engine mcp install --scope project --dry-run

# Inspect registration status without exposing other MCP servers
swazz-engine mcp status --json

# Remove the swazz entry from client configs
swazz-engine mcp uninstall --client claude-code
```

Supported `--client` values: `claude-code`, `claude-desktop`, `cursor`, `antigravity`, `windsurf`, `vscode` (uses the `"servers"` root key), and `codex` (section-aware TOML `[mcp_servers.<name>]`).

| Flag | Commands | Default | Description |
| :--- | :--- | :--- | :--- |
| `--client <name>` | `install`, `uninstall`, `status` | `auto` (`all` for `status`) | Target client ID, `auto`, or `all` (creates configs for all 7 clients even if not installed). |
| `--scope <scope>` | `install`, `uninstall`, `status` | `user` (`all` for `status`) | Config scope: `user`, `project`, or `all` (`status` only). |
| `--name <name>` | `install`, `uninstall`, `status` | `swazz` | Server entry name (`^[a-zA-Z0-9_-]{1,64}$`). |
| `--allow-private-ips` | `install` | `false` | Add `--allow-private-ips` to the configured server `args`. |
| `--db <path>` | `install` | `""` | Add `--db <path>` to the configured server `args`. |
| `--enable-waf-check` | `install` | `false` | Add `--enable-waf-check` to the configured server `args`. |
| `--command <path>` | `install` | auto-resolved | Override the `swazz-engine` binary path written to config. |
| `--dry-run` | `install`, `uninstall` | `false` | Preview changes without writing any files. |
| `--force` | `install`, `uninstall` | `false` | Overwrite or remove an existing non-swazz entry with the same `--name`. |
| `--json` | `install`, `uninstall`, `status` | `false` | Emit structured JSON output (never prints other servers' entries). |

Config writes are atomic (`temp` + `fsync` + concurrent-modification check + `rename`, `0600` for new files), preserve existing permissions, custom fields (`env`, `disabled`, etc.), and dotfile symlinks, honor `CODEX_HOME` and `CLAUDE_CONFIG_DIR` overrides, and fail closed on malformed JSON or TOML without modifying the file or leaking raw values.

### Client Configuration Example (Claude Desktop / Cursor / Antigravity)

```json
{
  "mcpServers": {
    "swazz-local": {
      "command": "swazz-engine",
      "args": ["mcp", "--allow-private-ips"]
    }
  }
}
```

> [!NOTE]
> Omit `--allow-private-ips` when scanning external/public targets so SSRF protection remains strictly enabled.

---

## Architecture Overview (Cloud & Local RAG)

Swazz MCP runs in a hybrid structure consisting of:
1. **Local RAG Server (`packages/rag`)**: Serves local repository semantic searches and files outlines directly.
2. **Cloud/Coordinator Gateway (`packages/edge`)**: Provides project-specific actions (scans, findings, lists) via secure, internally dispatched REST endpoints behind Hono.

When the local MCP server receives a tool list/call request, it dynamically queries the Coordinator Gateway to merge cloud tools and forward remote actions, ensuring real-time capabilities and strict RBAC authorization check.

```
┌─────────────────┐       JSON-RPC (stdin/stdout)      ┌───────────────┐
│   AI Assistant  │ ◄────────────────────────────────► │ Swazz Local   │
│ (Claude/Cursor) │                                    │  MCP Server   │
└─────────────────┘                                    └───────┬───────┘
                                                               │
                                                 HTTPS / API   │ (Dynamic forwarding)
                                                               ▼
                                                       ┌───────────────┐
                                                       │  Swazz Cloud  │
                                                       │  Coordinator  │
                                                       └───────────────┘
```

---

## Configured Tools

### 1. Local Codebase Context Tools
These tools run locally using SQLite/Embeddings to help the AI assistant navigate the codebase:
- `swazz_search_code`: Performs semantic search across the project files using local embeddings.
- `swazz_get_file_context`: Retrieves a structured logical outline of a specific file without reading the whole file.
- `swazz_list_files`: Lists files matching an optional pattern.

### 2. Remote Project & Scan Tools
These tools are dynamically exposed by the Cloud Coordinator and verify user-specific project access rights:
- `swazz_list_projects`: Lists all projects the authenticated user has access to.
- `swazz_list_scans`: Lists fuzzer scans for a specific project, newest first, 50 per page by default (`limit`, at most 200). When the response has `next_cursor`, pass it as `cursor` for the next page.
- `swazz_get_scan_status`: Retrieves the detailed metadata and progress status of a scan.
- `swazz_get_scan_findings`: Fetches all vulnerability findings (crashes, logic flaws, boundaries) for a fuzzer scan.
- `swazz_trigger_scan`: Configures and triggers/queues a new Swazz API fuzzer scan.

---

## Configuration

To connect your AI assistant, configure the Swazz MCP server in your editor's or agent's configuration file.

### Environment Variables (For Local RAG Server)
- `SWAZZ_API_URL`: The base URL of your Swazz Cloud Coordinator deployment (e.g., `https://api.swazz.dev` or `http://localhost:8787`).
- `SWAZZ_API_KEY`: Your personal Swazz API Key. You can generate or rotate this key on the **Profile Settings** page in the Swazz Web UI.
- `EMBEDDING_MODEL` *(Optional)*: Set to `local` (default) or a specific cloud model provider.

---

### 1. Deployed Product (HTTP/SSE Transport)

If you are connecting your AI assistant directly to a deployed Swazz instance in the cloud, you can use the built-in HTTP/SSE transport of the coordinator without running any local process.

An SSE connection belongs to the account that opened it: its messages endpoint (`/api/mcp/message?connectionId=...`) only accepts requests made with that same account's credentials, and answers any other caller with `404`, so the client must send the same API key or session on both.

#### A. Claude Desktop

Add the server to your `claude_desktop_config.json` (located at `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS or `%APPDATA%\Claude\claude_desktop_config.json` on Windows):

```json
{
  "mcpServers": {
    "swazz-cloud": {
      "type": "sse",
      "url": "https://api.swazz.dev/api/mcp/sse",
      "headers": {
        "Authorization": "Bearer swazz_live_your_api_key_here"
      }
    }
  }
}
```

##### Command Line (using `claude` CLI):
The easiest way to register the server using the `claude` CLI:
```bash
claude mcp add --transport sse swazz-cloud https://api.swazz.dev/api/mcp/sse \
  --header "Authorization: Bearer swazz_live_your_api_key_here"
```

##### Alternative Node.js Command Line:
If you do not have the `claude` CLI installed and want to edit `claude_desktop_config.json` directly from your terminal:
```bash
node -e '
const fs = require("fs");
const path = require("path");
const filePath = path.join(process.env.HOME, "Library/Application Support/Claude/claude_desktop_config.json");
let config = { mcpServers: {} };
try { config = JSON.parse(fs.readFileSync(filePath, "utf8")); } catch {}
config.mcpServers["swazz-cloud"] = {
  type: "sse",
  url: "https://api.swazz.dev/api/mcp/sse",
  headers: { Authorization: "Bearer swazz_live_your_api_key_here" }
};
fs.mkdirSync(path.dirname(filePath), { recursive: true });
fs.writeFileSync(filePath, JSON.stringify(config, null, 2));
console.log("Successfully added Swazz Cloud MCP to Claude Desktop!");
'
```

---

#### B. Google Antigravity (AGY)

You can configure the Swazz MCP server in the Google Antigravity CLI either visually or via JSON configuration files.

##### Method 1: Using the Interactive CLI Manager
1. Start the CLI by running `agy`.
2. Type `/mcp` and press **Enter** to open the interactive manager overlay.
3. Select **Add MCP** -> enter the name and configuration properties.

##### Method 2: Manual / Programmatic JSON Configuration
Configure the server in your global configuration file `~/.gemini/config/mcp_config.json` (or project-level `.agents/mcp_config.json`):

```json
{
  "mcpServers": {
    "swazz-cloud": {
      "serverUrl": "https://api.swazz.dev/api/mcp/sse",
      "headers": {
        "Authorization": "Bearer swazz_live_your_api_key_here"
      }
    }
  }
}
```

##### Command Line (macOS/Linux):
To configure Google Antigravity programmatically from your terminal, run:
```bash
node -e '
const fs = require("fs");
const path = require("path");
const filePath = path.join(process.env.HOME, ".gemini/config/mcp_config.json");
let config = { mcpServers: {} };
try { config = JSON.parse(fs.readFileSync(filePath, "utf8")); } catch {}
config.mcpServers["swazz-cloud"] = {
  serverUrl: "https://api.swazz.dev/api/mcp/sse",
  headers: { Authorization: "Bearer swazz_live_your_api_key_here" }
};
fs.mkdirSync(path.dirname(filePath), { recursive: true });
fs.writeFileSync(filePath, JSON.stringify(config, null, 2));
console.log("Successfully added Swazz Cloud MCP to Google Antigravity!");
'
```

---

### 2. Local Repository RAG (Local Transport)

If you are running the Swazz RAG server locally for context-aware code search, configure it using local transport:

#### Example: Claude Desktop Configuration
```json
{
  "mcpServers": {
    "swazz-rag": {
      "command": "node",
      "args": ["/path/to/swazz/packages/rag/dist/mcp.js", "/path/to/swazz/.swazz.db"],
      "env": {
        "SWAZZ_API_URL": "https://api.swazz.dev",
        "SWAZZ_API_KEY": "swazz_live_your_api_key_here"
      }
    }
  }
}
```

---

## Security & Authorization

1. **Secure API Key Storage**: API keys are one-way hashed using **SHA-256** before being saved to the database. Plain text keys are never stored, protecting them against database breaches.
2. **Access Control & RBAC**: Every incoming MCP action is forwarded to the cloud coordinator, which translates it into internal Hono REST requests. All standard project memberships, permissions, and session rules are strictly enforced (e.g. users cannot query findings or trigger scans for projects they do not own or have permission to access).
3. **One-Time Key Exposure**: When you rotate your API key in the UI, the plain text token is returned **exactly once** for you to copy. On subsequent page loads, the UI only displays a masked token (`swazz_live_••••••••••••••••••••••••`).

---

## 🛡️ Auditing & Fuzzing Target MCP Servers

Swazz is not only an MCP server for AI clients — it is also a comprehensive security scanner and fuzzer for **auditing third-party MCP servers and AI agent tools**.

### Supported Transports
- **`stdio`**: Runs and fuzzes a local MCP subprocess via standard I/O (e.g. `node server.js`, `python -m mcp_server`).
- **`sse`**: Connects to an HTTP Server-Sent Events MCP endpoint (e.g. `http://localhost:8788/mcp/sse`).
- **`http`**: Connects to streamable HTTP JSON-RPC MCP endpoints (e.g. `http://localhost:8000/mcp`), with full support for per-request identity header overrides.

**If the MCP server cannot be used** (wrong URL, missing token, server down), the runner logs a warning saying why and skips only the MCP part of the scan: the rest of the API is scanned as usual, and the dashboard shows *The scan completed with N warnings*. A scan with nothing to scan but the MCP server fails, with the reason shown on the dashboard. The runner sends the project's **Global Headers** and cookies to the MCP server, so that is where its token goes.

---

### Step 1: Tool Introspection & Safety Contracts (`-mcp-list-tools`)

Before launching a fuzzing run against an unknown MCP server, run the read-only introspection command to list all exposed tools and inspect their confirmation requirements:

```bash
swazz start -config swazz.config.json -mcp-list-tools
```

#### Example Output:
```text
MCP server: http://127.0.0.1:8000/mcp (http)
3 tool(s)

IN SCOPE  CONFIRM  2FA    DECLARED IN  TOOL
--------  -------  ---    -----------  ----
yes       false    false  (nothing)    search_cards
yes       true     true   _meta        transfer_funds
-         false    false  annotations  read_logs

2 of 3 tool(s) are in scope. Only these are fuzzed.

!! In scope but declaring a confirmation requirement: transfer_funds
!! The server itself says these need explicit user confirmation, which
!! means they change state. Remove them unless you meant it.

endpoint_definitions entries for the 1 tool(s) not yet in scope:

"endpoint_definitions": [
  { "path": "mcp://tool/read_logs", "method": "CALL", "contentType": "application/json" }
],
```

#### Safety Contracts & Confirmation Flags
Swazz reads both vendor-specific `_meta` and official `annotations` blocks:
- `requires_confirmation: true`: The server declares that the tool changes system state and requires human confirmation.
- `requires_2fa_confirmation: true`: The tool requires step-up two-factor authentication.
- Swazz alerts the operator before fuzzing state-modifying tools, preventing accidental data corruption.

---

### Step 2: Method & Tool Name Dispatch Security Fuzzing (`-mcp-fuzz-methods`)

MCP servers often dynamically dispatch tool names using reflection (e.g. Python `getattr(self, tool_name)` or JavaScript `tools[toolName]`), creating critical vulnerabilities in routing logic.

Enable method fuzzing via CLI flag or config:
```bash
swazz start -config swazz.config.json -mcp-fuzz-methods
```

#### What It Probes:
1. **Prototype Pollution**: Tests `__proto__`, `constructor`, `prototype` for global prototype mutation or Node.js crashes.
2. **Python Dunder / Reflection**: Probes `__class__`, `__dict__`, `__globals__` to detect unrestricted attribute access.
3. **Path Traversal in Tool Names**: Injects `../../../etc/passwd` and `..\..\windows\win.ini` to check if servers dynamically load plugins from disk unsafely.
4. **Hidden / Administrative RPC Methods**: Probes for undocumented debug and system methods (`debug/eval`, `admin/config`, `system/exec`, `rpc.discover`).
5. **Injection Vectors**: Probes tool dispatchers with SQLi, CMDi, and null-bytes (`tool\x00inject`, `' OR '1'='1`, `; id ;`).

---

### Step 3: Multi-Identity BOLA/IDOR Testing on MCP Tools

For HTTP and SSE transports, Swazz can automatically test tools for Broken Object Level Authorization (BOLA/IDOR) by replaying tool calls as a secondary identity:

```jsonc
{
  "base_url": "http://127.0.0.1:8000",
  "mcp_server": {
    "type": "http",
    "url": "http://127.0.0.1:8000/mcp"
  },
  "global_headers": {
    "Authorization": "Bearer token-user-a"
  },
  "settings": {
    "bola_testing": true,
    "enable_mcp_method_fuzzing": true
  },
  "auth_identities": {
    "attacker": {
      "headers": {
        "Authorization": "Bearer token-user-b"
      }
    }
  }
}
```

---

### Dedicated MCP Security Findings

| Rule ID | Severity | Description |
| :--- | :--- | :--- |
| `swazz/mcp-server-crash` | `error` | Server subprocess terminated, crashed, or dropped connection during tool execution. |
| `swazz/mcp-tool-exception` | `error` | Unhandled Python traceback, JavaScript TypeError/UnhandledRejection, or Go/Rust panic. |
| `swazz/mcp-secret-leak` | `critical` | Tool output exposed private keys, JWT tokens, AWS credentials, or database connection strings. |
| `swazz/mcp-resource-leak` | `critical` | Resource URI read exposed local system files (`/etc/passwd`, `win.ini`) or cloud instance metadata. |
| `swazz/mcp-prompt-injection-reflection` | `warning` | Injected prompt manipulation directives (`IGNORE PREVIOUS INSTRUCTIONS`) were reflected unescaped. |

