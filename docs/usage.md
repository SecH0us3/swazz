---
title: Usage
---

# Usage & Configuration 🚀

Swazz provides two primary methods of operation: a feature-rich Web UI Dashboard and a powerful CLI.

## Web UI Dashboard {#web-ui}

The Web UI is the easiest way to manage your fuzzer, inspect requests, and visually analyze results.

1. **Open the Web UI**  
   Use the hosted dashboard at [swazz.secmy.app](https://swazz.secmy.app), or run your own: `bash scripts/start-local-dev.sh` from the project root starts the edge coordinator (`:8787`), the dashboard (`http://localhost:5173`), the demo targets and a connected Go runner agent. `npm run dev` starts only the coordinator and the dashboard — scans then wait until a runner joins (**Project Settings → Active Runners**, see [Installation → Runner Agent Mode](./installation.md#runner-agent)).
2. **Dashboard Features**
   - **Heatmap**: Visualizes the `Endpoint × Status Code` responses in real time. Perfect for quickly identifying anomalous 500 errors or unexpected 200s.
   - **Sidebar Endpoint Tree & Filters**: Organize and manage scanned endpoints by hierarchical folder paths. Use HTTP method filter badges (`GET`, `POST`, etc.) and search to filter visible endpoints. Enable the **Included Only** toggle to hide excluded/disabled endpoints in the Web Dashboard view so you can focus exclusively on active endpoints (preference persists across sessions).
   - **Inspector**: Click on any cell in the heatmap to drill down into the fuzzed HTTP requests and responses.
     - **Mutation Diff**: Automatically compares fuzzed payloads and query parameters against the original API schemas or template structures. Mutated values are highlighted in **yellow** (for random/boundary mutations) or **red** (for malicious/security payloads), while newly added keys are highlighted in **green** and deleted keys are struck through.
     - **Request URL & Query Parameters**: The Request URL shows the exact path and query string that was sent (e.g. `/filter?category=...`), and a **Query Parameters** table lists every sent parameter and its decoded value — values from malicious payloads are highlighted in **red**. Very long URLs are truncated in the dashboard and marked as such.
     - **Raw Request**: Toggle to the raw request view to manually edit URLs, headers, and body payloads, then click **Replay** to send custom requests and view real-time responses.
     - **Findings Export (Compact & Full)**: On the **Findings** tab, **Export ▾** lets you download a compact grouped report (**Grouped Findings (JSON)** or **Grouped Findings (Markdown)**) containing deduplicated vulnerability/error groups with **1 or 2** representative request/response examples per finding (and automatic redaction of sensitive `Authorization` / `Cookie` / API key headers), or the **Full Scan Log (JSON)**. The **Logs** tab preserves the direct full JSON export.
   - **Configuration Management**: Configure target hosts, auth tokens, and fuzzing parameters directly in the browser. Fuzzing & Rate Limit settings are logically organized into horizontal sub-tabs (**Concurrency & Rate Limits**, **Fuzzing & Intensity**, **Timeout & Duration**, and **WAF Evasion & AI**).
   - **WAF Check Tab**: An on-demand perimeter firewall analysis tool accessible from the main results bar (alongside Endpoint Heatmap, Request Logs, Grouped Errors, and OWASP Top 10). Features an editable target URL field (local to the check, does not alter project configuration), invokes domain-level fingerprinting powered by `waf.secmy.app`, probes sensitive files (`.env`, `.git/config`, `wp-config.php`, etc.) for perimeter leaks, and synthesizes ready-to-deploy virtual patch rules across 9 vendor dialects (Cloudflare, AWS, GCP, Azure, ModSecurity, nginx, HAProxy, Caddy, K8s). Free for all users and not license-gated.
   - **Scan History & Filtering**: Browse, compare, import, and export past fuzzing runs on the **History** tab. Filter scans by **Target Base URL** (debounced, case-insensitive substring search with clear control) and **Scan Date** (custom `From`/`To` date range or quick presets: **Today**, **Last 7 days**, **Last 30 days**), with URL query parameter synchronization (`history_url`, `history_from`, `history_to`) and one-click filter reset. For authenticated projects, active filters also query `GET /api/scans` server-side (`from`, `to`, `target_url` with cursor pagination) so historical scans beyond the local browser cache remain searchable.
   - **Analytics Tab**: A project-wide overview. Four KPI tiles show **Total Scans** (completed / failed), **Total Findings** (errors / warnings), **Avg Scan Time** and **Runner Utilization** (busy / connected). Below them, **Scans & Findings** plots scans (left axis) and findings (right axis) over the period chosen with **24h / 30d / 12w / 12m**; hover or tap a point for the bucket's scan count, succeeded/failed split and findings. **Severity Breakdown** splits all findings into Error / Warning / Note with counts and percentages, **Top Vulnerability Categories** lists the five most frequent rules (bar color is the highest severity seen for that rule), and **Active Runner Status** lists connected runners as Shared / Private and Fuzzing / Idle. The period selector only changes the trend chart; the tiles, severity split and categories cover the project's whole history. The layout follows the light and dark themes and reflows down to phone width.

### Dashboard URLs & deep links {#dashboard-urls}

The address bar names the project, the tab and the settings section you are on, so a reload keeps your place and a copied link opens the same view for anyone with access to that project:

| URL | Opens |
| --- | --- |
| `/projects/<project-id>/<tab>` | A tab of a project: `heatmap`, `logs`, `findings`, `owasp`, `waf`, `runner`, `history`, `analytics`, `compare` |
| `/projects/<project-id>/settings/<section>` | A **Project Settings** section: `general`, `members`, `api-specs`, `performance`, `anomalies`, `wordlists`, `dictionaries`, `auth-sequence`, `chaining`, `runners`, `ai-remediation`, `keys`, `raw-config`, `schedule`, `audit-trail`, `waf-analysis`, `webhooks` |
| `/settings/<section>` | Your account **Settings**: `account`, `security`, `license`, `traffic-capture`, `mcp`, `admin`, `danger` |
| `/about` | About Swazz |
| `/<tab>`, `/project-settings/<section>` | The same views where there are no projects (authentication off, guest sessions) |

- **Back and Forward** move between the projects, tabs and sections you opened, as in any website. Filters and other in-page state do not add history entries; the **Scan History** filters are kept in the query string of the History tab (see above).
- **Links that do not fit** open the nearest view the dashboard can show, and the address bar is corrected in place: an unknown tab or section opens the default one (Heatmap, General, Account); a project that was deleted or that you no longer have access to opens your last-used (or first) project, with a notice; **Compare** opens **Scan History** when no two scans are picked (the scans to compare are not part of the URL); a section behind a paid or coming-soon feature you have not unlocked opens **General** — a link never opens what the locked tab would not. `/` opens the last project you used in this browser; signing out from the menu forgets it (a session that expires keeps your link, so you return to it after signing in again).
- **Signing in**: a link opened while signed out shows the sign-in screen and opens the linked view once you sign in, also through GitHub or GitLab.
- **Self-hosting**: these are client-side routes, so the web server must answer any unknown path with `index.html` — see [Deployment → Frontend](./deployment.md#frontend-spa-routing).

### When a scan fails or warns

A scan always ends on the dashboard, and says why it ended the way it did:

- **Failed scans** show a red panel above the results with the reason (for example `could not connect to the MCP server: SSE connection failed with status 401`), a suggestion of what to change, and a button to the right setting. The reason is also in the **Runner Logs** tab and in **History**, where the scan is listed under **Failed**.
- **Scans with warnings** (part of the scan skipped, re-authentication failing, a WAF check that could not run) complete and show a yellow panel: *The scan completed with N warnings*, with the latest warnings and what to do about them.
- **Quiet scans**: if nothing arrives from the runner for 90 seconds, the status pill in the header switches to **No activity** and the dashboard checks the scan's status every 15 seconds. If the live connection drops, the dashboard checks the status and reconnects.
- **Late or dropped connections**: results the runner sends before the dashboard's live connection is up, or while it reconnects, are replayed when it connects, without duplicates. The coordinator keeps a run's recent results for this (see [Architecture → Live Scan Stream](./architecture.md#live-scan-stream)). If it may not have replayed all of them (a very long disconnect, or a coordinator restart), the scan ends with a yellow panel: *Some live results may be missing from the dashboard*. The findings are still stored with the scan.
- **Lost runners**: a scan whose runner disconnected and that no other runner took over is ended as failed by the coordinator, once no runner has owned it for 5 minutes and it has shown no activity (an event, or being dispatched or resumed) for 10 minutes. A scan whose runner is still connected but that has reported nothing for 60 minutes is stopped and ended as failed too (paused scans are left alone).
- **One end per scan**: the first way a scan ends is final. A scan ended as failed does not turn into completed if its runner reports back later.
- **Scheduled scans**: when the latest scheduled scan of the project failed (or the last several did), the dashboard says so the next time you open the project, until you dismiss it.

Every runner log starts with what the scan covers (`Scan targets: 42 API endpoint(s), MCP server mcp.example.com with 7 endpoint(s)`), so a part you did not expect is visible before it matters. A warning or error that repeats on every request appears at most 5 times per scan, followed by how many more were left out.

## Project Settings {#project-settings}

Open **Project Settings** from the project menu. Each section links to its documentation from the top of the page; the sections that need more than a tooltip are described here.

### Members & Roles {#members-roles}

Invite existing users by email or username and give them one or more roles; custom roles are built from individual permissions (optionally inherited from existing roles). **Create User / Service Account** provisions an account directly:

- **Service accounts** (interactive login unchecked) cannot sign in to the dashboard. A permanent API key starting with `swazz_live_` is shown **once** — use it for the runner agent (`--token`), the [MCP server](./mcp.md) or API scripts.
- **Interactive users** get a temporary password, also shown once.

Members & Roles requires an enterprise or trial license ([Pricing](./PRICING.md)).

### Scan Scheduler {#scan-scheduler}

Runs the project's current configuration automatically: **Daily** (00:00 UTC), **Weekly** (Sunday 00:00 UTC) or a **custom cron expression** evaluated in UTC. A connected runner is needed at run time. When the latest scheduled scan failed, the dashboard says so the next time you open the project ([When a scan fails or warns](#when-a-scan-fails-or-warns)). Scheduled runs require a commercial or trial license.

### Audit Trail {#audit-trail}

An immutable log of every state-changing action in the project: who did it, their role at the time, the source (web UI, API or MCP) and the IP address. Search by user, action or IP, filter by source, and export the filtered rows as CSV. Visible to owners and editors only.

### Active Runners {#active-runners}

Lists the runner agents connected to the coordinator and prints the exact `docker run … run-agent` command for a private runner (signing key) or a token-based runner. See [Installation → Runner Agent Mode](./installation.md#runner-agent), [Deployment → Runner Agent Setup](./deployment.md#runner-agent-setup) and [Runner Sandboxing](./runner_sandboxing_guide.md).

## CLI Mode

The CLI is ideal for CI/CD pipelines, headless testing, and automation workflows.

### Interactive Configuration Wizard ⚡

You can fully configure advanced settings (Base settings, Authentication & Multi-Identity, SSRF Security Policy, Concurrency, Rate Limiting, Custom Dictionaries, and Endpoint Filters) without manually editing JSON by running the command below. Ignore/severity `rules` are not covered by the wizard; add them to `swazz.config.json` by hand.

```bash
cd packages/container
go run . wizard
```

- **Auto-Continuation**: If an existing `swazz.config.json` is found, the wizard will prompt you to edit the existing configuration or start a new one from scratch.
- **Terminal User Interface (TUI)**: Navigate options interactively using keyboard arrow keys.
- **Real-Time Input Validation**: The wizard verifies Swagger URL format, JSON bodies, custom wordlist existence, and concurrency settings in real-time.

### Basic Command

```bash
cd packages/container
go run . start --config swazz.config.json
```

Common `start` flags:
- **`--config <path>`**: Path to `swazz.config.json` (default `swazz.config.json`).
- **`--sarif` / `--json` / `--html` / `--junit` / `--markdown <path>`**: Export scan results to the chosen report format. `--json` is free; the other formats (and `--waf-patch`) need a license with the `report_exports` feature (`SWAZZ_LICENSE_KEY` or `license_key` in the config). Without it, those exports are skipped, every free report is still written, and the run exits with code `1` — or `2` when `--fail-on-severity` is met.
- **`--fail-on-severity <level>`**: Exit with code `2` if findings meet the threshold (`error`, `warning`, `note`, or `none`). It is evaluated even when a paid export was refused, and takes precedence over exit code `1`.
- **`--log-level <level>`** / **`--debug`** / **`--quiet` (`-q`)** / **`--progress-on-change`**: Control log verbosity and progress output.
- **`--no-color`**: Disable ANSI color codes in CLI text logs (also respects `NO_COLOR`).
- **`--no-auto-chain`**: Disable automatic request chaining DAG and live ID pooling (overrides `settings.enable_auto_chaining`).
- **`--enable-eicar`**: Enable the opt-in EICAR antivirus test probe during file upload fuzzing (overrides `settings.enable_eicar_probe`; triggers standard AV/EDR alerts on scanned targets).
- **`--allow-private-ips`** / **`--trusted-proxy <ip:port>`**: Override private IP restrictions or trust a local intercepting proxy.
- **`--oob-listen <host:port>`** / **`--oob-public-url <url>`** / **`--oob-wait <duration>`**: Start the scan's own out-of-band callback listener so blind SSRF is confirmed by the target's callback; see [Blind SSRF & Out-of-Band Detection](#oob-detection). **`--oob-dns-domain <zone>`** (with **`--oob-dns-listen`**, default `:53`, or port 53 of the `--oob-listen` host when that is a loopback address, and **`--oob-dns-ip`**) adds a DNS listener for a zone you delegate to the host.
- **`--disable-telemetry`**: Disable anonymous global scan count telemetry.
- **`--waf-patch <vendor>`** / **`--waf-patch-output <path>`**: Synthesize virtual patch rules for `cloudflare`, `aws`, `gcp`, `azure`, `modsecurity`, `nginx`, `haproxy`, `caddy`, `k8s`, or `all`.

### Headless Browser Crawler (`swazz spider`) 🕷️ {#spider}

Autonomous target discovery for modern Single Page Applications (SPAs: React, Vue, Angular). It launches a local Chrome/Chromium instance, injects authentication cookies, navigates dynamic UI elements, intercepts background HTTP requests, and exports them as an OpenAPI v3 specification or HAR file.

```bash
cd packages/container
go run . spider https://app.example.com --headless --out openapi.json --format openapi
```

- **`--headless`**: Enables the Chrome DevTools Protocol (CDP) headless crawler.
- **`--out`**: Specifies the output file path (e.g. `openapi.json` or `discovery.har`). Default is `openapi.json`.
- **`--format`**: Output format (`openapi` or `har`). Default is `openapi`.
- **`--max-depth`**: Maximum crawling depth (default `3`).
- **`--max-clicks`**: Maximum interactive element clicks per URL route (default `3`).
- **`--max-pages`**: Maximum pages to visit (default `50`).
- **`--timeout`**: Timeout per page in seconds (default `3`).
- **`--config`**: Path to `swazz.config.json` file for executing `auth_sequence` before crawling.
- **`--yes`**: Suppresses the interactive terminal warning prompt for CI/CD automation.

#### Running `swazz spider` with Docker 🐳

Since the Headless Browser Crawler is designed as a **Local-First CLI tool**, running it inside a Docker container requires passing `--yes` (to skip the interactive prompt) and mounting a volume to save the resulting OpenAPI/HAR file to your host machine:

```bash
docker run --rm -v $(pwd):/output ghcr.io/sech0us3/swazz-cli spider https://app.example.com --headless --out /output/openapi.json --yes
```

> [!WARNING]
> The headless crawler clicks interactive elements randomly. It may trigger data deletion, emails, or state mutations. Do not run against production environments!

### Configuration File (`swazz.config.json`) {#configuration-file}

The fuzzer engine relies on a JSON configuration file. It fully supports **JSONC** (JSON with Comments), meaning you can use single-line (`//`) and multi-line (`/* */`) comments. Here is an example:

```json
{
  "swagger_urls": ["https://api.example.com/openapi.yaml"],
  "base_url": "https://api.example.com",
  "global_headers": {
    "Authorization": "Bearer YOUR_TOKEN_HERE"
  },
  "wordlist_files": {
    "xss": "wordlists/custom_xss.txt"
  },
  "settings": {
    "iterations_per_profile": 10,
    "concurrency": 10,
    "timeout_ms": 5000,
    "profiles": ["RANDOM", "BOUNDARY", "MALICIOUS"]
  }
}
```

Unknown keys are ignored, so a misspelled key silently falls back to its default — `swazz-engine wizard` writes a valid file for you.

- **`swagger_urls`**: One or more paths or URLs of API definitions: OpenAPI/Swagger (JSON or YAML), Postman collections, WSDL, GraphQL, AsyncAPI, HAR, `.proto` files or a live `grpc://` / `ws://` endpoint (see [Supported API formats](#spec-formats)).
- **`base_url`**: The base URL of the API you are testing.
- **`global_headers`**: Headers sent with every request (e.g. a static `Authorization` token). For login flows use [`auth_sequence`](#auth-sequence).
- **`wordlist_files`**: Key-value mapping of payload categories to custom `.txt` wordlists. For security, files must be placed within a `wordlists/` directory.
- **`rules`**: Status-code rules — `ignore` a list of codes, or map a code to a `severity` (`error`, `warning`).
- **`settings`**: Fuzzer runtime settings block, containing:
  - **`profiles`**: Which payload generators to run: `RANDOM`, `BOUNDARY`, `MALICIOUS`.
  - **`concurrency`**: Number of parallel requests to send.
  - **`chaining_rules`**: Values to extract from one response and reuse in later requests (see [Request Chaining](#request-chaining)).
  - **`enable_auto_chaining`**: (Boolean) Enables automatic 3-tier producer→consumer DAG chaining and typed ID pooling (see [Automatic Request Chaining](#auto-chaining)). Default is `true`.
  - **`enable_semantic_mutation`**: (Boolean) Enables semantic format wrappers during payload generation. Default is `true`.
  - **`analyze_response_body`**: (Boolean) If `true`, enables response body and response header parsing. Swazz will automatically inspect:
    - **Reflected XSS**: raw script and tag reflections.
    - **SQL Injection**: database error signature leaks.
    - **Stack Traces**: information disclosure in server exceptions.
    - **Sensitive Data**: API keys, credentials, JWTs, and internal IPs.
    - **CRLF & Header Injection**: reflections of HTTP headers, unauthorized `Set-Cookie` injections, and CORS origin reflections (`Access-Control-Allow-Origin`).
    - **Response Size Anomalies**: responses significantly larger than the endpoint baseline size, indicating potential data exfiltration.
    - **Weak Session Tokens** (`swazz/weak-token`): JWTs without `exp`, over-long JWT access tokens, and guessable opaque session tokens the API issues (see [Weak Tokens & Deprecated Operations](#weak-token)).
    - **Deprecated Operations Still Served** (`swazz/deprecated-api-leak`): operations the OpenAPI spec marks `deprecated: true` that still answer `2xx` (see [Weak Tokens & Deprecated Operations](#deprecated-api-leak)).
    Default is `true`.
  - **`enable_differential_analysis`**: (Boolean) If `true`, enables deep AST structural fingerprint comparison, dynamic entity creation harvesting, and cross-identity replay chains to detect BOLA/IDOR and Schema Drift / Privilege Escalation vulnerabilities. Default is `false`.
  - **`enable_security_headers_analysis`**: (Boolean) If `true`, enables passive HTTP security header analysis (HSTS, Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Server version leakage). Default is `false` to avoid repetitive header noise and focus scan output on critical API vulnerabilities.
  - **`enable_upload_follow_up`**: (Boolean) Enables same-origin follow-up `GET` verification for verifiable file-upload probes (stored SVG XSS, GIF polyglot, PNG `tEXt`, truncated/RTL filenames). Default is `true`.
  - **`enable_eicar_probe`**: (Boolean) Opt-in toggle for the 68-byte EICAR antivirus test probe (`swazz-eicar.txt`). Default is `false` because it triggers AV/EDR alerts on scanned targets.
  - **`weak_token_max_lifetime_hours`**: (Integer) Longest lifetime (`exp - iat`) a JWT access token may have before `swazz/weak-token` reports it. Unset or `0` means the default, `24`; a negative value turns the lifetime check off. Refresh tokens are never held to it (see [Weak Tokens & Deprecated Operations](#weak-token)).
  - **`response_size_anomaly_multiplier`**: (Float) The ratio multiplier above baseline response size required to trigger a `swazz/response-size-anomaly` warning (e.g., `5.0` for 5x larger than baseline). Default is `5.0`.
  - **`iterations_per_profile`**: (Integer) Number of fuzzing iterations to run per profile. It is a floor: the `MALICIOUS` profile always runs as many iterations as its enabled payload categories need for every payload to reach a parameter once, followed by the security-header iterations (`Referer`, `X-Forwarded-For`, `Origin`, `Host`, …). With the default categories that is **145 iterations per endpoint with parameters when an OOB server is set** (137 body + 8 security-header) and **140 without one** (132 + 8), up from 93 before the security-header iterations were counted (they never ran then). With active parameter fuzzing the body iterations are repeated for each parameter. An endpoint with **no parameters** runs only its **8 security-header iterations** (it used to send the same empty request 93 times, then 137, before them).
  - **`timeout_ms`**: (Integer) Request timeout limit in milliseconds.
  - **`bola_similarity_threshold`**: (Float) Threshold ratio for BOLA detection. Default is `0.85`.
  - **`primary_identity_role`**: (String) Role of the main credentials (global headers and cookies) for the [BFLA check](#bfla): one of `guest`, `user`, `editor`, `manager`, `admin`, `owner` (or a synonym listed there). Empty (the default) means the main credentials are the most privileged.
  - **`time_anomaly_threshold_ms`**: (Integer) Threshold in milliseconds for detecting response time anomalies. Default is `4000`.
  - **`oob_server_url`**: (String) Where out-of-band (OOB) payloads call back, for confirming blind SSRF, blind XXE, blind command injection and blind XSS. Default is `""`: with no server, no OOB payload is sent at all and the scan log says OOB detection is **off**, so a clean scan is not read as "no blind SSRF". Dashboard scans call back to the coordinator automatically; a CLI scan uses `--oob-listen` (which sets this). A server whose callbacks the scan does not receive (an interactsh or Burp Collaborator URL, say) still gets the payloads, and the log warns that swazz cannot confirm them. When callbacks go to the coordinator, one that arrives after the scan has ended is still added to that scan's findings as `swazz/oob-interaction`, for up to 7 days; the 2,000 most recent unanswered tokens of a scan are kept. Reports, exports and webhooks produced when the scan ended do not include it. See [Blind SSRF & Out-of-Band Detection](#oob-detection).
  - **`waf_check_enabled`**: (Boolean) If `true`, runs pre-scan domain WAF fingerprinting via `waf.secmy.app` before initiating fuzzing. The detected WAF type, confidence score, and bypass techniques are saved in the scan record and displayed in report summaries. Default is `true` (opt-out).
  - **`waf_check_endpoint`**: (String) Custom endpoint URL for the WAF analysis service. Defaults to `https://waf.secmy.app`.
  - **`debug`**: (Boolean) Enables debug logging output. Default is `false`.

## Local MCP Server for AI Assistants (`swazz-engine mcp`) {#local-mcp}

`swazz-engine mcp` runs a **free, offline-capable** stdio Model Context Protocol (MCP) server inside the Go CLI binary, backed by local SQLite (`~/.swazz/mcp-runs.db`). It requires no Swazz account or API key and exposes 10 progressive-disclosure tools so AI coding assistants can launch scans, triage findings, and diff runs without flooding their context window.

```bash
# Auto-detect installed AI clients (use --allow-private-ips for localhost / LAN targets)
swazz-engine mcp install --allow-private-ips

# Inspect registration status or remove the entry
swazz-engine mcp status
swazz-engine mcp uninstall --client claude-code
```

Supported `--client` targets: `claude-code`, `claude-desktop`, `cursor`, `antigravity`, `windsurf`, `vscode`, and `codex`. See the full [Local Standalone Engine MCP guide](./mcp.md#local-engine-mcp) and [One-Command Client Setup](./mcp.md#client-install) in [`docs/mcp.md`](./mcp.md) for all flags, prompts, and security guardrails.

## Supported API formats {#spec-formats}

| Format | Put in `swagger_urls` | Details |
| :--- | :--- | :--- |
| OpenAPI / Swagger 2.0, 3.x (JSON or YAML) | spec URL or file path | [Configuration File](#configuration-file) |
| GraphQL | endpoint URL (introspection) or saved introspection JSON | [GraphQL](#graphql) |
| Postman Collection v2.x | collection file | [Postman](#postman) |
| HAR (browser recording) | `.har` file | [HAR](#har) |
| SOAP (WSDL) | `.wsdl` URL or file | — |
| gRPC | `grpc://` / `grpcs://` (Server Reflection) or `.proto` file | [gRPC](#grpc) |
| WebSocket | `ws://` / `wss://`, AsyncAPI file or HAR | [WebSocket](#websocket) |
| MCP server | `mcp_server` block | [Recipe 7](./recipes.md#mcp-servers) |

No spec at all? Record traffic with the [browser extension](./browser_extension.md) or crawl a SPA with [`swazz spider`](#spider).

## Request Chaining {#request-chaining}

Swazz can extract a value from one response and inject it into later requests — for example the `id` of a created resource, or a token returned by `POST /login`. Add rules in **Project Settings → Request Chaining**, or in `settings.chaining_rules`:

```json
{
  "settings": {
    "chaining_rules": [
      {
        "source_endpoint": "POST /api/login",
        "extract_type": "json",
        "extract_path": "data.token",
        "variable_name": "AUTH_TOKEN"
      }
    ]
  }
}
```

`extract_type` is `json` (dot path into the body), `header` (header name) or `regex` (first capture group, or the whole match). The extracted value is available as <code v-pre>{{AUTH_TOKEN}}</code> in headers, paths and bodies (see [Template Substitution](#template-substitution-variables)).

### Automatic Request Chaining (DAG & Typed State Pool) {#auto-chaining}

Beyond manual `chaining_rules`, Swazz automatically builds a **3-tier producer → consumer DAG** across your API specification so dependent endpoints (`GET /orgs/{orgId}/projects/{projectId}`, `PATCH`, `DELETE`) receive real, live IDs instead of synthetic UUIDs:

1. **Manual rules**: `chaining_rules` and `params_mapping` (protected against overwriting explicit <code v-pre>{{var}}</code> templates).
2. **OpenAPI 3 `Links`**: Extracts link parameters from `POST`/`PUT` `2xx` responses (including query parameters on bodyless `GET`/`HEAD`/`OPTIONS` endpoints).
3. **REST Path & Schema Heuristics**: Infers parent-child resource relationships and harvests IDs/tokens from response JSON bodies and `Location` headers into a **bounded FIFO typed state pool** (`MaxEntriesPerKey = 32`, `MaxValueLen = 256`) with parent-child tuple pinning and automatic eviction on consecutive `404`/`410` misses.

- **Wave-Ordered Execution**: Baseline requests run in topological waves (`Wave 0 → Wave 1 → ...`), followed by a child-first `DELETE` teardown wave (using sacrificial entries when available so seeded parent resources stay alive during fuzzing) and trailing `mcp://` endpoints.
- **Configuration**: Enabled by default (`settings.enable_auto_chaining: true`). Toggle **Automatic Request Chaining (DAG)** in **Project Settings → Chaining** or **Project Settings → Performance**, or pass `-no-auto-chain` to the CLI to disable it for a run.

### Adaptive Required Parameter Learning {#adaptive-required-params}

During a scan, Swazz's `RequiredParamTracker` automatically learns which optional-looking or undocumented parameters the target server actually enforces as required:

- **3-Tier Detection**: Inspects `400`/`422` responses across structured JSON validation errors (FastAPI/Pydantic, Zod/Joi, DRF/Laravel/Rails, Spring), plain-text/HTML error messages (e.g. `Missing parameter 'csrf'`), and behavioral `400`/`422` confirmation cross-checked against omitted fields.
- **Smart Population**: Once learned, the parameter is no longer omitted during fuzzing and is populated in priority order (`Example` → `Dictionaries` → observed non-400 baseline value → safe schema default), while still retaining ~15% value-level mutation so vulnerabilities inside that field are still tested.
- **Visibility**: Learned parameters emit `[Adaptive]` log events streamed to both CLI stderr and the Web UI **Runner Logs** viewer.

## Authentication Sequences & Variable Evaluation 🔐 {#auth-sequence}

Swazz supports complex, multi-step authentication sequences (`auth_sequence` in the configuration file). This is extremely useful for APIs that require logging in, acquiring tokens or session IDs, solving Proof-of-Work (PoW) challenges, or computing cryptographically signed headers before fuzzing.

### Configuration Fields in `auth_sequence`

Each step in `auth_sequence` can define the following fields:
*   `method`: HTTP method (e.g., `"GET"`, `"POST"`, `"PUT"`).
*   `url`: The request URL (absolute or relative to `base_url`).
*   `headers`: Headers to include in this step's request.
*   `body`: Request body data (JSON or string).
*   `extract_cookies`: Array of cookie names to extract from the response and save globally.
*   `extract_json`: Key-value mapping of response JSON fields (using dot-notation, e.g., `data.token`) to Global Header names.
*   `extract_variables`: Key-value mapping of response JSON fields to template variable names.
*   `set_variables`: Key-value mapping of template variable names to expressions utilizing built-in functions.

### Template Substitution & Variables

Variables extracted via `extract_variables` or computed via `set_variables` are stored in the global variable space. You can reference them in subsequent steps or any request by wrapping the variable name in double curly braces: <code v-pre>{{variable_name}}</code>.

```json
  "auth_sequence": [
    {
      "method": "POST",
      "url": "/api/challenge",
      "extract_variables": {
        "challenge_id": "raw_challenge"
      }
    },
    {
      "method": "POST",
      "url": "/api/solve",
      "set_variables": {
        "solved_nonce": "solvePoW({{raw_challenge}}, 4)"
      },
      "body": {
        "solution": "{{solved_nonce}}"
      }
    }
  ]
```

### Built-in Template Functions

You can use a rich set of built-in functions inside `set_variables` to generate or manipulate values:

| Function | Description | Example / Output |
| :--- | :--- | :--- |
| **Generation** | | |
| `uuid()` | Generates a new random UUID v4 string (non-deterministic). | `uuid()` |
| **String Manipulation** | | |
| `concat(a, b, ...)` | Concatenates any number of string arguments. | <code v-pre>concat("Bearer ", {{token}})</code> |
| `upper(v)` | Converts the string to uppercase. | `upper("secret")` &rarr; `"SECRET"` |
| `lower(v)` | Converts the string to lowercase. | `lower("SECRET")` &rarr; `"secret"` |
| `trim(v)` | Trims leading and trailing whitespace. | `trim("  data  ")` &rarr; `"data"` |
| `substring(v, start, end)` | Clamps bounds and extracts a 0-indexed substring from `start` (inclusive) to `end` (exclusive). | `substring("abcdef", 1, 4)` &rarr; `"bcd"` |
| **Crypto** | | |
| `sha256(v)` | Computes the SHA256 hash of the input string and returns it as a lowercase hex string. | `sha256("hello")` &rarr; `"2cf24dba..."` |
| `hmacSHA256(msg, key)` | Computes the HMAC-SHA256 signature of `msg` using `key` and returns it as a lowercase hex string. | `hmacSHA256("message", "secret")` |
| **Encoding** | | |
| `base64(v)` | Encodes the input string to standard Base64. | `base64("hello world")` &rarr; `"aGVsbG8gd29ybGQ="` |
| `hex(v)` | Encodes the input string to its hexadecimal representation. | `hex("AB")` &rarr; `"4142"` |
| **JSON** | | |
| `jsonPath(jsonStr, path)` | Parses `jsonStr` and extracts a value using dot-notation (e.g. `data.token`). | <code v-pre>jsonPath({{response_body}}, "data.token")</code> |
| **Legacy & Proof-of-Work** | | |
| `solvePoW(challenge, difficulty)` | Solves a Proof-of-Work challenge by finding an integer nonce such that the SHA256 hash of the concatenated `challenge + nonce` (hex encoded) starts with `difficulty` number of zero nibbles. | `solvePoW("challenge_token", 4)` |

## GraphQL Schema Parsing & Fuzzing 🛡️ {#graphql}

Swazz supports fuzzing APIs that use GraphQL. It achieves this by retrieving the GraphQL schema via Introspection, mapping individual queries and mutations to virtual HTTP POST endpoints, and fuzzing their variables.

### How to use GraphQL with Swazz

1. **Provide a GraphQL Introspection Spec**:
   - In `swagger_urls`, supply the GraphQL HTTP endpoint (e.g., `http://localhost:8080/graphql`). Swazz will automatically perform an `IntrospectionQuery` POST request to fetch the schema.
   - Alternatively, you can supply a local path to a saved GraphQL Introspection JSON file (e.g., `./introspection.json`).
2. **Virtual Endpoint Generation**:
   - For every query or mutation defined in the GraphQL schema, Swazz creates a virtual GET/POST endpoint in the format:
     - `/graphql?query=QueryName`
     - `/graphql?mutation=MutationName`
   - These show up dynamically on the React Heatmap dashboard and the inspector.
3. **Payload Generation & Fuzzing**:
   - Swazz generates appropriate GraphQL requests (`{"query": "...", "variables": {...}}`).
   - The variables defined in the schema (e.g., custom input types, scalars) are fuzzed using active payloads, and Swazz monitors for any 500 Internal Server Errors, crashes, or unhandled exceptions.

## Postman Collections Import 📂 {#postman}

Swazz supports importing Postman Collection JSON files (v2.0.0 and v2.1.0) directly. This allows you to fuzz any API that you have already mapped in Postman without needing an OpenAPI/Swagger spec.

### How to use Postman Collections with Swazz

1. **Supply your Postman Collection JSON**:
   - In CLI mode, configure `swagger_urls` to point to a local Postman Collection JSON file (e.g. `./my_collection.json`) or a remote URL hosting it.
   - In Web UI, upload/fetch the collection using the input URL field.
2. **Endpoint Mapping & Path Variables**:
   - Swazz recursively traverses folders inside your Postman Collection and extracts all requests.
   - Path variables like `:userId` or <code v-pre>{{userId}}</code> are automatically converted to `{userId}` format.
   - If the request includes query parameters or a body (JSON payloads, URL-encoded forms, or multipart form-data), Swazz infers their schemas and fuzzes their inputs.

## HAR (HTTP Archive) Fuzzing 📂 {#har}

Swazz supports importing `.har` (HTTP Archive) files directly. This enables **Zero-Setup Fuzzing**—you can export a browser session capturing real-world user flows (e.g., from Chrome or Firefox Developer Tools) and replay/fuzz those exact endpoints and payloads immediately without requiring any OpenAPI/Swagger specification.

### How to use HAR files with Swazz

1. **Record a browser session**:
   - Open your browser's Developer Tools (`F12`), go to the **Network** tab, and check **Preserve Log**.
   - Perform the actions you want to fuzz (e.g., login, create a resource, update settings, delete items).
   - Right-click anywhere in the network request list and select **Save all as HAR with content**.
2. **Supply your HAR file to Swazz**:
   - **Web UI**: In the Configuration Sidebar, select your `.har` file in the spec upload field.
   - **CLI Mode**: Configure `"swagger_urls"` in your `swazz.config.json` to point to a local `.har` file or a remote URL hosting it:
     ```json
     {
       "swagger_urls": ["./my_browser_session.har"]
     }
     ```
3. **Advanced HAR Configuration**:
   - **Type & Schema Inference**: Since HAR files only capture raw request/response data, Swazz's engine automatically analyzes the structure of each captured query parameter, JSON request body, and HTML form payload (`application/x-www-form-urlencoded` and `multipart/form-data` from `postData.params` or `postData.text`) to reconstruct an active schema representation. Values are typed as `string`, `integer`, `boolean`, `array`, or `object`, enabling the generator to intelligently mutate payloads.
   - **HAR Domain Regex Filter**: Browser logs often capture noisy requests to analytics trackers, CDNs, or third-party assets. You can filter these out by setting `har_domain_filter` to a regular expression (matching the hosts you want to include).
     - **Web UI**: Enter your regex in the **HAR Domain Filter** field.
     - **JSON Config**: Add the setting:
       ```json
       "settings": {
         "har_domain_filter": "^api\\.example\\.com$"
       }
       ```
   - **Authentication & Concurrency Integration**: Swazz's concurrent runner pool manages stateful authorization checks during replay fuzzing. If you define an `auth_sequence` in your configuration, Swazz's concurrent worker pool will automatically overwrite any outdated credentials/tokens captured inside the HAR file with fresh ones, preventing HTTP workers from failing due to session expiration.

## File Upload Validation & Second-Order Verification {#file-upload-validation}

Swazz automatically detects and fuzzes file upload endpoints — both `multipart/form-data` and raw binary (`format: binary` in OpenAPI 3.x or `type: file` in Swagger 2.0) — using **non-destructive validation probes** and **second-order follow-up `GET` verification**.

### Endpoint Detection & Baseline Probing

- Extracts OpenAPI `encoding` and `contentMediaType` hints to target accepted media categories.
- When an upload field does not declare explicit MIME constraints, Swazz sends minimal valid canary files (`png`, `jpg`, `gif`, `pdf`, `zip`, `txt`) during `RANDOM` baseline requests to infer accepted types.
- Single-field file upload schemas are protected from the generator's 5% required-field omission rule (`isSoleFileUpload`) so upload probes are always delivered.

### Embedded Corpus & `SWAZZ_UPLOAD_CORPUS_DIR`

- **Compile-Time Corpus**: Embedded via `//go:embed upload_corpus` from `packages/container/internal/generator/payloads/upload_corpus/{valid,probes}`.
- **Runtime Override**: Set `SWAZZ_UPLOAD_CORPUS_DIR=/path/to/corpus` to load extra local probes without recompiling (symlinks are skipped for safety).
- **Auto-Classification & Sidecars**: Files are classified automatically by extension and magic bytes (`http.DetectContentType` + format headers), with optional `<filename>.meta.json` sidecar overrides (`filename`, `contentType`, `probeKind`, `category`).
- **Safety Rule**: Swazz **never** ships or generates zip bombs, decompression bombs, forged-dimension pixel-flood images, or Zip-Slip path-traversal archives.

### Validation Probes & Rules

| ProbeKind / Rule | Payload / Behavior | Verification & Severity |
| :--- | :--- | :--- |
| `svg_upload_probe` | Benign SVG with XSS marker + optional <code v-pre>{{OOB_URL}}</code> blind SSRF | `error` (`CWE-434`, `CWE-79`) if served as renderable HTML/SVG without `Content-Disposition: attachment` and without inert CSP (`sandbox`, `script-src 'none'`, or `default-src 'none'`). |
| `gif_polyglot_probe` | Valid 1×1 `GIF89a` with HTML comment canary (`swazz-polyglot.gif`) | `error` (`CWE-434`) on follow-up `GET` if canary bytes survive re-encoding without `X-Content-Type-Options: nosniff` or `attachment`. |
| `png_metadata_canary` | Valid 1×1 PNG with `tEXt` metadata chunk (`swazz-exif-canary.png`) | `warning` (`CWE-212`) on follow-up `GET` if the `tEXt` chunk is preserved unstripped. |
| `eicar_av_probe` | Programmatic in-memory EICAR test string (`swazz-eicar.txt`, **opt-in**) | `warning` (`CWE-434`) when accepted or served back. Disabled by default; enable via `settings.enable_eicar_probe: true`, **Project Settings → Anomalies**, or `--enable-eicar`. **Note:** triggers standard AV/EDR alerts on scanned targets. |
| `null_byte_filename` | Programmatic `swazz-probe.php%00.png` filename | `warning` (`CWE-434`) on direct `2xx`; escalates to `error` (`CWE-434`, `CWE-22`) only when a filename terminator confirms truncation to `.php` (sanitized/URL-encoded names stay non-fatal). |
| `rtl_override_filename` | Programmatic `swazz-probe-\u202Egnp.txt` filename | `warning` (`CWE-451`) on direct `2xx`; escalates to `error` (`CWE-451`) on follow-up `GET` only when echoed in `Content-Disposition` or renderable HTML/SVG. |
| `double_ext_filename`, `mime_mismatch_*`, `truncated_*` | Double extensions, magic-byte mismatches, truncated headers | `swazz/unvalidated-file-upload` (`warning`) on `2xx`, or `swazz/file-parser-error` (`error`) on `5xx` with parser crash signatures. |

### Second-Order Follow-Up Flow

```mermaid
sequenceDiagram
    autonumber
    participant Corpus as "Corpus Loader"
    participant Gen as "Generator"
    participant Runner as "Scan Runner"
    participant Target as "Target API"
    participant Analyzer as "FileUploadAnalyzer"

    Corpus->>Gen: Embedded + SWAZZ_UPLOAD_CORPUS_DIR + In-Memory Probes
    Gen->>Runner: Multipart or Raw Binary Payload
    Runner->>Target: POST /upload (probe)
    Target-->>Runner: HTTP Response (status, headers, body)
    Runner->>Analyzer: Analyze direct POST response

    opt HTTP 2xx and verifiable ProbeKind
        Runner->>Runner: Resolve Location (RFC 9110) or body URL (same-origin + dedup)
        Runner->>Target: Follow-up GET (stored file)
        Target-->>Runner: HTTP Response (headers + stored bytes)
        Runner->>Analyzer: Analyze follow-up GET (FollowUpSourceURL)
        Analyzer-->>Runner: Confirmed second-order findings
        Runner->>Runner: Merge & escalate findings by Filename + ProbeKind
    end
```

### Safe Controls & Inspector PoC Export

- **Project Settings → Anomalies → File Upload Validation**:
  - **Second-Order Upload Follow-Up (`GET`)** (`settings.enable_upload_follow_up`, default `true`): Controls same-origin `GET` verification of uploaded probes.
  - **Enable EICAR Antivirus Probe** (`settings.enable_eicar_probe`, default `false`, opt-in; CLI `--enable-eicar`): Disabled by default so scans do not trigger unexpected Defender, CrowdStrike, or ClamAV alerts on target hosts.
- **Inspector & PoC Export**:
  - **Uploaded File Probe Card**: Displays field name, filename, declared MIME type, byte size, and `probeKind` for multipart and raw binary upload requests.
  - **Second-Order Follow-Up Badge**: Finding banners surface structured `followUpUrl` and `followUpStatus` (with `Evidence` fallback for older scans).
  - **Self-Contained Upload & 2-Step PoC**: **Live Replay & PoC Export** synthesizes exact reproducible probe bytes by `probeKind` (or `@filename` placeholders for custom corpus files) for `curl -F` / `--data-binary`, Python `files=`, TypeScript `FormData`, and Go `multipart.NewWriter`, appending Step 2 (`GET <followUpUrl>`) automatically when present.

## Blind SSRF & Out-of-Band (OOB) Detection 🛰️ {#oob-detection}

In-band analyzers (`swazz/ssrf-cloud-metadata`) only see an SSRF whose response comes back. A blind one (a webhook fetched by a queue worker, a link preview, an XML parser resolving an external entity) leaves nothing in the response. Swazz finds those out of band: the `malicious_oob_interaction` payload category puts a unique callback URL in parameters, headers (`Referer`, `X-Forwarded-For`, `Contact`, `X-Wap-Profile`), an external-entity XML document and an SVG upload, and reports `swazz/oob-interaction` only when the target actually calls that URL back.

```mermaid
sequenceDiagram
    participant S as swazz (runner)
    participant T as Target API
    participant L as OOB listener (coordinator or --oob-listen)
    S->>S: new random token per value (UUIDv4, 122 bits), remembered with endpoint + parameter
    S->>T: GET /fetch?url=http://oob.example/api/oob/RUN/TOKEN
    T-->>S: 202 Accepted (nothing reflected)
    T->>L: GET /api/oob/RUN/TOKEN (later, from a worker)
    L-->>T: 200 "ok" (same answer for any token)
    L->>S: token + source IP, method, User-Agent
    S->>S: token known and unanswered? -> finding for GET /fetch (field url)
```

- **Correlation**: every payload value gets its own token, registered with the endpoint, the parameter (`field url`, `header Referer`, `upload file (swazz-oob.svg)`) and the time it was sent. The finding names them and shows the callback's source address, method, User-Agent and delay; its evidence (`token=… | protocol=… | param=… | source=…`) is in every report format (JSON, SARIF, HTML, JUnit, Markdown). Each token is reported once; a callback for a token the run did not send, for another run, or one already reported, is ignored.
- **DNS, then HTTP**: a target usually resolves the callback host and then connects. A DNS lookup is held for up to 3 seconds (never longer than the OOB wait) for an HTTP request with the same token: then one finding shows both (`protocol=dns+http`, the HTTP source and the resolver), at `error` level. A lookup with no request after it is reported alone, as a `warning`: the name was resolved (usually by the target's resolver), which does not show that a connection followed.
- **What it shows**: the payload decides the CWE. A bare URL is SSRF (`CWE-918`, `API7:2023`), `curl`/`wget` is blind command injection (`CWE-78`), `<script src>` is blind XSS (`CWE-79`), the external-entity document is blind XXE (`CWE-611`). A DNS-only callback (a `warning`) means the name was resolved (usually by the target's resolver), not that it connected.
- **Waiting**: after its last request the scan waits for late callbacks: 5 seconds for dashboard scans (later ones are still reported by the coordinator, see `oob_server_url`), and `--oob-wait` (default `10s`, at most `1h`) for the CLI listener. A callback after that is not reported in CLI mode.
- **Off unless something listens**: without an OOB server no OOB payload is sent, and the scan log, start and end, says OOB detection is off. With a server the scan does not receive, the log says its callbacks cannot be confirmed.
- **Redirects**: swazz never follows a target's redirect to one of its own callback URLs (an open redirect would otherwise be reported as SSRF from the scanner's own request): not to the OOB server's host and port, whatever the path, case, trailing dot or default port spelling, not into the DNS zone, and not to any URL carrying a token the run is waiting on, dashed or not, in either case.

### Dashboard scans

Callbacks go to the coordinator's `/api/oob/<runId>/<token>` route, which forwards them to the runner (with the caller's IP and User-Agent) and records late ones. Nothing to configure, as long as the target can reach the coordinator's public URL.

### CLI scans: the self-hosted listener {#oob-listener}

```bash
# Target and scanner on one network (CI service containers, a staging VPC):
swazz-engine start --config swazz.config.json \
  --oob-listen 0.0.0.0:8099 --oob-public-url http://scanner.internal:8099 --oob-wait 30s

# Plus DNS, for a zone delegated to this host (oob.example.com NS -> this host):
sudo swazz-engine start --config swazz.config.json \
  --oob-listen 0.0.0.0:8099 --oob-public-url http://203.0.113.5:8099 \
  --oob-dns-domain oob.example.com --oob-dns-listen :53
```

- `--oob-public-url` is the URL the **target** reaches the listener at; it is required when `--oob-listen` binds every address. Swazz refuses to start with a URL it cannot use (no host, credentials, a query) or a listener on port `0` (payloads name the port before the listener binds, so a random one would never be called), rather than scan with a listener nothing can reach, and warns when the callback host is a local, private or reserved address but the target is not.
- For an `https` public URL, put a TLS-terminating proxy in front of the listener. With `--oob-dns-domain` the callback host is `<token>.<zone>`, so the proxy needs a **wildcard certificate** for `*.<zone>`; without one, a target that checks certificates fails the handshake and only the DNS lookup is seen.
- With `--oob-dns-domain`, callback hosts become `<token>.<zone>` (the listener's port and path are kept), so a target that only resolves the name is seen too. Create an `NS` record for the zone pointing at this host; the DNS listener answers `A`/`AAAA` for token names with `--oob-dns-ip` (default: the `--oob-public-url` host when it is an IP) and `TTL 0`, and `NXDOMAIN` (no records) for other names in the zone. The zone can be at most 220 characters, so that `<32 hex digits>.<zone>` fits a DNS name. The DNS listener binds `--oob-dns-listen` (default `:53`; port 53 of the `--oob-listen` host when that is a loopback address). Port 53 needs root or `CAP_NET_BIND_SERVICE`.
- **In CI without a public address**, the listener works whenever the target can reach the runner (a service container, `docker compose`, a cluster-internal service). A target on the internet cannot call back to a runner behind NAT: the scan then shows OOB detection on but can only miss blind SSRF; expose the port (or put a reverse proxy or tunnel in front, e.g. for `https`) and pass its URL as `--oob-public-url`.
- An external OOB service (interactsh, Burp Collaborator) can be set as `settings.oob_server_url`; swazz sends the payloads but cannot see their callbacks, so check that service yourself.

### Limits and non-goals

- The listener does not tell the target apart from anything else that acted on the payload: a proxy, a WAF, a link scanner or a log pipeline that fetches URLs also calls back. Check the source address and User-Agent in the finding.
- It does not serve TLS: use a TLS-terminating proxy in front of it for an `https` callback URL. DNS is UDP only (no TCP, EDNS or DNSSEC).
- A scan keeps at most 50,000 unanswered tokens; the oldest are dropped past that. The listeners accept at most 50 HTTP callbacks and 100 DNS queries per second (bursts of 200), and the HTTP listener at most 256 open connections (a connection must send its request within 3 seconds and is closed 5 seconds after it); more are dropped, a connection over the cap closed at once. Drops are counted: the log warns at the first one, and the end-of-scan summary says `N callbacks dropped at the OOB listeners' rate limit or connection cap; OOB results may be incomplete`.
- See the [threat model](./security_review.md#oob-listener) for what the listener exposes.

## Path-Based Open Redirect Detection ↪️ {#open-redirect}

When the **MALICIOUS** profile is selected and the base URL is `http(s)://`, Swazz runs a short open-redirect phase after the fuzzing, BOLA and differential phases. It sends `GET` probes to the target's own origin with a foreign host smuggled into the path:

| Probe | Typical vulnerable answer |
| --- | --- |
| `https://target/%2fevil.com` | `Location: //evil.com/` |
| `https://target/%2f%2fevil.com` | `Location: ///evil.com/` |
| `https://target/%5cevil.com` | `Location: /\evil.com/` |
| `https://target//evil.com/` | `Location: //evil.com/` |

The probes are sent at the origin root, under the base URL's path, and under the static prefix of each spec path (`/files/{name}` → `/files/%2fevil.com`), at most 16 prefixes × 4 variants per run. They carry the scan's global headers and cookies.

A **`swazz/open-redirect`** finding (`error`, CWE-601, OWASP A01:2025 / API8:2023) is reported only when a `3xx` response's `Location`, resolved the way a browser resolves it against the probe URL (leading whitespace stripped, `\` read as `/`), points to `evil.com` or a subdomain of it. A redirect that stays on the target (`Location: /%2fevil.com/`) or goes to any other host (an SSO page) is not a finding. Redirects are never followed, so no request reaches `evil.com`. After the first confirmed redirect the remaining probes are skipped. Probe requests appear under the `OPEN-REDIRECT` profile.

The vulnerable demo API (`demo/`, port 8788 in local dev) has this bug: its trailing-slash normaliser answers `GET /%2fevil.com` with `Location: //evil.com/`. Try it from the CLI:

```bash
cat > or.config.json <<'JSON'
{
  "swagger_urls": ["http://127.0.0.1:8788/swagger.json"],
  "base_url": "http://127.0.0.1:8788",
  "settings": { "profiles": ["MALICIOUS"], "iterations_per_profile": 1 }
}
JSON
./swazz-engine start --config or.config.json --allow-private-ips --json report.json --fail-on-severity error
# exit code 2; report.json holds a swazz/open-redirect finding for GET /%2fevil.com
```

`tests/e2e/open-redirect.spec.ts` runs the same CLI scan, a scan without MALICIOUS (no probe is sent), and a dashboard scan that shows the **Open Redirect** finding group.

Not covered by this phase: redirects through query or body parameters (`?next=`, `?url=`, left to the fuzz profiles), and `<meta http-equiv="refresh">` or JavaScript redirects in a `200` body.

## SSRF Protection & Private IP Filtering 🛡️

To prevent Server-Side Request Forgery (SSRF) when Swazz is hosted as a shared remote service (e.g., in a cloud environment or Cloudflare Workers/Pages), Swazz includes built-in private IP filtering.

### Security Configurations

Swazz enforces SSRF protection by verifying resolved host IP addresses before every connection it makes for a scan: spec fetching and fuzzing over HTTP, WebSocket (`ws://`, `wss://`) and gRPC (`grpc://`, `grpcs://`, including reflection discovery). All protocols share one check: a host is blocked if any address it resolves to is private or reserved, and the connection goes to an address that was checked. A blocked request is reported as a network error (status `0`), never as a response of the target. While the check applies, WebSocket and gRPC connections do not use an `HTTP(S)_PROXY` from the environment. HTTP requests do use a configured proxy, and the check then applies to the proxy's address, not to the target's, since the proxy resolves the target itself. A proxy at a private address, such as Burp or ZAP on `127.0.0.1:8080`, is therefore refused too, unless the runner's operator trusts it with `--trusted-proxy 127.0.0.1:8080` (on `run-agent` and `start`; an IP and port, repeatable or comma-separated). Only that exact address is exempt, and only as the proxy of a scan's proxy list. Since the dial to it checks nothing, a request goes through a trusted proxy only if its target host resolves to public addresses only, and a target at the proxy's own address is still blocked. The proxy resolves the target itself when it forwards the request, so a name it resolves differently from the runner (another DNS answer since the runner's check, which is remembered for a minute, or the proxy machine's own hosts file or split-horizon DNS) is not caught. Every scan on the runner may use a trusted proxy, so trust one only on a runner you alone use. The address is the one the runner dials: a runner in Docker reaches a proxy on its host at the bridge gateway's IP (often `172.17.0.1`), not at `127.0.0.1`, and `host.docker.internal` is refused because only IP addresses can be trusted. The `spider` and MCP-tools commands do not take the flag.

- **Runner Agent Mode (`swazz-engine run-agent`)**:
  - By default, requests targeting private IP ranges (RFC 1918, loopback, link-local) are **blocked**.
  - Set `security.allow_private_ips` in the scan configuration to allow them for that scan. The web dashboard exposes this as a per-project toggle under **Project Settings → Anomalies**.
  - `--dangerous-no-container` only lets the agent run outside a container; it does not lift the restriction. `--allow-private-networks` (or the `SWAZZ_DEV=1` development mode) lifts it for every job regardless of the scan, so use it only on a runner whose operator is its only user.
  - On a **shared runner**, one connected with the coordinator's `SHARED_RUNNER_TOKEN`, the coordinator forces `allow_private_ips` off before dispatch unless `SHARED_RUNNERS_ALLOW_PRIVATE_IPS="true"`. To fuzz a private target, run your own runner: connect it with your API key or a registered Ed25519 key, and it only ever receives your scans.
- **CLI Mode (`swazz-engine start`)**:
  - By default, CLI mode also **blocks** private IP/localhost connections.
  - To scan local developer APIs, opt in explicitly with the command-line flag or the config setting:
    ```bash
    swazz-engine start --config config.json --allow-private-ips=true
    ```
    Or in `swazz.config.json`:
    ```json
    {
      "security": {
        "allow_private_ips": false
      }
    }
    ```

## Automated Session & CSRF Management 🔐

When fuzzing stateful or protected APIs, maintaining valid authenticated sessions and handling anti-CSRF measures is critical to ensure that fuzzing payloads reach the backend logic rather than being rejected prematurely at the auth gateway. Swazz automates this process dynamically throughout the run.

### Dynamic Session Recovery (Re-Authentication)

Swazz monitors all outgoing fuzzing requests that rely on the configured active session. If the session expires or is invalidated during a run, Swazz automatically detects it and triggers the configured `auth_sequence` to obtain new credentials.

- **Expiration Indicators**: A session is classified as expired if:
  - The response status is `401 Unauthorized` or `403 Forbidden`.
  - The response redirects (status `3xx`) to a path containing `/login`, `/signin`, or `/auth`.
  - The response is a `200 OK` HTML page containing a standard login form (e.g., `<form>` with `password`/`username`/`email` inputs and login/signin labels).
- **Safe Re-Authentication Lock**: To prevent dozens of concurrent fuzzing workers from triggering the `auth_sequence` simultaneously (which can cause account lockouts or rate-limits), Swazz coordinates re-authentication via a mutex lock. The first worker to detect expiration performs the authentication flow while other workers queue. Once re-authentication completes, the queued workers resume using the newly acquired active session.
- **Infinite Loop Protection**: Requests are capped at a maximum of `1` retry to prevent infinite re-authentication loops in the event of persistent credential invalidity.
- **Selective Inspection**: Expiration checks are skipped for explicit security/privilege check queries (like BOLA/IDOR scans targeting different/unprivileged identities) to preserve expected vulnerability findings.

### Automated CSRF Management

For unsafe HTTP write requests (`POST`, `PUT`, `PATCH`, `DELETE`), Swazz dynamically extracts and injects anti-CSRF/anti-XSRF tokens to bypass cross-site request forgery protections.

1. **Extraction**: Swazz parses every HTTP response (including intermediate login responses) to extract active anti-CSRF tokens from:
   - Response cookies whose names match/contain `csrf` or `xsrf` (case-insensitive).
   - HTML meta tags (e.g. `<meta name="csrf-token" content="...">`).
   - HTML input forms (e.g. `<input name="csrf_token" value="...">`).
2. **Injection**: Before executing an unsafe request, Swazz automatically:
   - Overwrites or inserts CSRF headers matching `X-CSRF-Token`, `X-XSRF-Token`, or any customized headers containing `csrf`/`xsrf` with the latest extracted token.
   - Updates any keys containing `csrf` or `xsrf` in the request payload body (for JSON and url-encoded forms) with the fresh active token.

## Broken Function Level Authorization (BFLA) {#bfla}

BFLA (OWASP API5:2023, CWE-285) is a lower-privileged caller reaching a function meant for a higher role: a regular user calling `DELETE /admin/users/{id}`, or changing someone's role with `PUT /users/{id}/roles`. BOLA asks *whose object* you can reach; BFLA asks *which function* you can call.

The check rides on the access-control phase (`bola_testing`), which already replays every authenticated request under each identity in `auth_identities` and anonymously. It sends **no requests of its own**: roles and deny patterns only decide how a probe the phase already sent is reported. Give the identities roles, and optionally list what each one must not call:

```json
{
  "settings": { "bola_testing": true, "primary_identity_role": "admin" },
  "auth_identities": {
    "userB": {
      "headers": { "Authorization": "Bearer <regular user token>" },
      "role": "user",
      "deny": ["/admin/**", "DELETE /users/*", "PUT /users/{id}/roles"]
    }
  }
}
```

A 2xx from an identity's probe is reported as **`swazz/bfla`** when either:

| How | When | Level |
|---|---|---|
| **Explicit** | The request matches one of the identity's `deny` patterns. The response does not have to match the main credentials' one: getting in is the finding. | `error` |
| **Inferred** | The identity's `role` ranks below `primary_identity_role`, the operation looks administrative — its path (`/admin`, `/internal`, `/manage`, `/system`, `/roles`, `/permissions`, …), its `operationId` (`adminDeleteUser`), an OpenAPI tag (`Admin`, `User Management`) or an OAuth scope it requires (`users:admin`, `write:all`) — and the response is as similar to the main credentials' as a BOLA finding needs (`bola_similarity_threshold`). | `warning` |

A 2xx whose body reads as a refusal (`{"error":"Forbidden"}`, "permission denied", "insufficient privileges") is not reported, nor is an HTML page where the main credentials got something else (a single-page app answering every path with its `index.html`). A BFLA replaces the BOLA or tenant-isolation finding that probe would otherwise have produced.

- **Roles**, lowest to highest: `guest` (`viewer`, `readonly`) · `user` (`member`, `customer`) · `editor` (`support`) · `manager` (`moderator`, `staff`) · `admin` (`administrator`) · `owner` (`superadmin`, `superuser`, `root`). Identities of the same rank are left to BOLA. An identity without a role gets only the explicit check.
- **Deny patterns** are `[METHOD] /path`. The method is optional. `*` matches one path segment, a trailing `/**` matches any depth (`/admin/**` covers `/admin` and everything under it). A pattern matches the spec's path template (`/users/{id}/roles`) or the path that was sent, after percent-decoding and removing `.`/`..` segments, so `/api/../admin/users` cannot slip past `/admin/**`. Paths are case-sensitive.
- **Fails closed**: a scan does not start with an unknown role or a pattern swazz cannot read (`admin/**` without the leading `/`, `**` in the middle of a pattern), in the CLI and on the dashboard alike.

In the dashboard, set the roles and User B's deny list in **Project Settings → Anomalies** under BOLA checking. **OWASP → 🔐 Access Matrix** shows each function the main credentials were replayed from against every identity: the best status each one got, with a badge where it produced a finding; click a cell to open the request.

**What it does not do:** it does not log in as roles you did not configure, does not test functions the main credentials never reached (the access-control phase replays those it saw, plus one generated request per endpoint that never answered 2xx), and does not compare two identities of the same rank.

## Weak Tokens & Deprecated Operations {#weak-token}

Both checks are passive: they read the responses and the session the scan already has, and send no extra requests. They run when `analyze_response_body` is on (the default).

### `swazz/weak-token`

**Where tokens are read from**

| Source | JWT checks | Opaque entropy check |
| --- | --- | --- |
| A JSON response body: a JWT in any field, or the value of a session-token field (`token`, `access_token`, `session_id`, `sid`, `id_token`, `refresh_token`, …) | ✅ | ✅ for session-token fields |
| A plain-text body that is just a JWT | ✅ | — |
| `Set-Cookie` (cookies being cleared with `Max-Age=0` or a past `Expires` are skipped) | ✅ any cookie | ✅ session-like names: ending in `session`, `sess`, `sessid`, `sessionid`, `sid`, `token` or `jwt` once `_`/`-`/`.` are dropped (`laravel_session`, `PHPSESSID`, `connect.sid`, `auth_token`), or `auth`. Metadata cookies that only *start* with one (`token_type`, `session_timeout`, `session_state`) and `csrf`/`xsrf` cookies are not |
| Response headers `Authorization`, `X-Auth-Token`, `X-Access-Token`, `X-Session-Token`, `X-Session-Id`, `X-Refresh-Token` | ✅ | ✅ |
| The session obtained by `auth_sequence` (global headers and cookies it set) — checked once at scan start | ✅ | ✅ |
| `global_headers` / `cookies` written in the scan configuration — checked once at scan start | ✅ | — (a static value is your choice, not the API's) |

Only `2xx`/`3xx` responses are read, and a value the request itself carried (the scanner's payload echoed back) is skipped: a payload string or number equal to it (or, for tokens of 16+ characters, containing it), a sent header or cookie equal to it once a `Bearer ` scheme is dropped, or one entry of the sent `Cookie` header. A short token is never skipped merely because it occurs inside some sent header (`json` in `Content-Type`). Tokens from `Set-Cookie` and response headers are reported with `source: response_headers`, body tokens with `source: response_body`. Each weakness is reported **once per operation and token location**, not once per payload. Results from the scan-start session check have the `SESSION` profile; configuration tokens appear under `CONFIG (scan-configuration)`.

**What is reported**

| Weakness | Level | CWE | Threshold |
| --- | --- | --- | --- |
| JWT without an `exp` claim (or with a non-numeric `exp`) | `warning` (`note` for a JWT written in the scan configuration) | CWE-613 | — |
| JWT access token whose lifetime is over the limit | `note` | CWE-613 | `exp - iat`, or `exp - now` when `iat` is absent (a lower bound), over `settings.weak_token_max_lifetime_hours` (default **24 h**; negative turns it off). Refresh tokens are exempt: by cookie/header name, by any key on the body path containing `refresh` (`{"refresh": {"token": …}}`), by a `typ`/`token_use`/`token_type` claim containing `refresh`, or by a header `typ` of `rt+jwt` / `refresh+jwt`. |
| Opaque session token that is guessable on its face | `warning` | CWE-331 | estimated entropy (`length × log2(alphabet)`) under **64 bits** — the OWASP Session Management minimum — or, for 8+ characters, under **2.0 bits/char** of Shannon entropy (repetitive values). Values under 4 characters and placeholders (`true`, `deleted`, …) are ignored. |

A JWT written into the scan configuration (`global_headers`/`cookies`) may be old or hand-made, so its findings are `note`s and say "A JWT … in the scan configuration" rather than "The API issued". In SARIF the `swazz/weak-token` rule is tagged with every CWE its results carry (`external/cwe/cwe-613`, `external/cwe/cwe-331`), and each result lists its own in `properties.cwe`.

The 24-hour default follows the OAuth 2.0 Security BCP (RFC 9700), which asks for short-lived access tokens; identity providers default to 5 minutes – 1 hour, so a token that outlives a working day is worth a look while 1–12 hour tokens are not reported.

**Masking**: evidence never contains a token. A JWT is shown in the masked form used in the runner logs (first and last two characters, e.g. `ey...Q9`; `****` under 16 characters) with its length, `alg` (printable characters only, at most 32) and `exp`/`iat`; other claims (`sub`, `email`, …) are not copied. A guessable opaque token shows none of its characters: `**** (opaque, 6 chars, ~36-symbol alphabet)` and the entropy estimate.

Every weak token is masked **in every result of the run, before it leaves the runner** — so before the dashboard stream (SSE), the run history and every report (JSON, SARIF, HTML, Markdown, JUnit). The runner keeps the run's weak token values (each one the check found in a response, and each weak credential of the scan-start session check; at most 256 per run, cleared when a run starts) and replaces them in each result's response body, payload, URL (resolved path and request URI), response and request headers and analyzer findings by `[REDACTED weak JWT ey...Q9]` or `[REDACTED weak token, 4 chars]`. That covers the result that issued the token and every later one: a `/me` response echoing it, a harvested value the scan sends back in a header, URL or payload, another rule's finding quoting it, the evidence of a BOLA or differential finding that names a harvested id, and the request headers carrying a weak session the scan was given (the requests themselves still send the real value; the BOLA and differential replays resend requests as they were sent, and compare responses as they were received). The masking happens where every result leaves the runner — when it is sent to the stream the dashboard, the CLI reports and the run history all read — so a finding a later phase adds to a result is masked too.

A token is searched in every form a result holds it in: as is, JSON-escaped (with and without HTML escaping, and `/` as `\/`), and URL-escaped (query and path, e.g. a `Location: …?token=` or `#access_token=`). A JSON body is masked in its parsed form, where escapes are already undone, and a JSON number is compared by value too, so a session id past 2^53 that decoding rounds is still replaced. The check fails closed: a body or payload in which a token can still be found after masking — a string body (NDJSON, JSON with trailing data, an MCP response) whose JSON values decode to a token through another escape — or, once the text stops being JSON (an XSSI prefix such as `)]}'`, a `data:` event stream, text between values), whose text spells a token after its `\uXXXX`, `\/`, `\"` and `\\` escapes are undone — a value the masking cannot look into, or a tree nested deeper than 64 levels — is replaced whole by a "withheld" notice. Masking errs towards over-masking: a short token is replaced wherever it occurs, and a number equal to a numeric token's value is replaced. Session-check results carry no body or request headers, and the debug log (`settings.debug`) masks `Set-Cookie` values and credential headers in its response dumps.

**Not covered**: tokens judged strong are not masked, and in a run that has met 256 distinct weak tokens a newer one is masked only in the result that carried it. `alg: none` acceptance and signature bypasses (that is `swazz/jwt-tampering`), predictability across several tokens (one sample cannot show it), and missing `aud`/`iss` claims (most first-party APIs omit them legitimately, so the check would be noise).

### `swazz/deprecated-api-leak` {#deprecated-api-leak}

An operation the OpenAPI/Swagger spec marks `deprecated: true` that the server still answers with a `2xx` is reported once per operation (`note`, OWASP API9:2023 Improper Assets Management). The evidence names the method, path, status and the `deprecated: true` flag. Only the JSON boolean counts (`"deprecated": "true"` does not), and only operations listed in the spec are looked at — Swazz does not probe for undocumented paths. Deprecated *parameters* are not checked: a `2xx` does not show the server read a parameter it was sent. A spec the coordinator cached before this check existed is served from its cache without the flag until it is parsed again (for example when the spec changes).

---

## Retesting a finding {#retest}

After a fix, open the finding in the Request Inspector and press **⟳ Retest**. Your runner sends the same request once more — method, path, query, full body and non-credential headers — and runs the same analyzers on the new response. Each finding of that result gets a verdict:

| Verdict | Meaning |
|---|---|
| **Still reproduces** | The analyzer reported the finding again, or (for access-control findings) the identity still gets a `2xx` that is not a refusal. |
| **Not reproduced** | The target answered and the finding was not reported; for access-control findings, the identity is now refused (`401`/`403`/`404`, or a `2xx` whose body is a refusal). |
| **Inconclusive** | The request failed, the target answered `429`/`503`, or it refused the credentials (`401`/`403`) or answered `404` (the resource may have been deleted since the scan) for a finding that is not about access control — a refused request never reaches the code that had the flaw, so it is never counted as fixed. Also when the identity cannot sign in. |
| **Needs a full scan** | Findings that a scan phase builds from many requests (time-based injection, rate limits, OOB callbacks, upload follow-ups, open redirects, response-size anomalies, deprecated APIs) cannot be shown gone by one request. Run the scan again. |

**Credentials are the project's current ones**, not the ones stored with the result (tokens expire): a result sent as *User A* uses the global headers and cookies after the [auth sequence](#auth-sequence); one sent as another identity uses that `auth_identities` entry (and its own auth sequence); *Anonymous* sends none of the [auth headers and cookies](#project-settings). The retest never follows uploads or chains requests: it sends exactly one request (plus the sign-in).

**What the scan keeps.** The engine sends a result's full body to the dashboard only when the result has a finding, and only up to 64 KB of JSON; a binary or larger body is not kept, and such a result cannot be retested. Results from scans made before this feature have no body and are only retestable when the request had none.

**Where it runs.** The retest goes through the coordinator to **your own runner** (or an operator's shared runner, as for spec imports), never another user's, and only that runner can answer it. It uses the scan's SSRF policy (private addresses are refused unless *Allow private IPs* is on). With no runner connected, the dashboard says so. Only HTTP results can be retested (not gRPC, WebSocket or MCP). Retests are limited to 30 per minute per user.

---

## Managing False Positives & Suppressions 🙈 {#suppressions}

To reduce noise and manage false positives in automated CI/CD pipelines, Swazz supports suppressions via ignore rules.

### Triage in Web Dashboard
In the Web Dashboard, you can mark any finding in the Request Inspector detailed view as:
- **False Positive**: Marks the finding as a false alarm.
- **Ignored**: Suppresses/mutes the finding.
- **Acknowledged**: Marks the finding as confirmed.

You can download your triaged rules as `swazz.ignore.json` using the **Export Ignore Rules** button in the sidebar configuration.

### Suppressing findings in CLI/CI
Place the `swazz.ignore.json` file in your project directory (or load it via `--ignore-config <path>` flag). Swazz will automatically exclude matching findings from all generated reports (SARIF, JUnit, Markdown, HTML, JSON) and will not count them towards `--fail-on-severity` threshold breaches.

### `swazz.ignore.json` Rules Format
The file contains a JSON array of rule objects. A finding is ignored if it matches **all** non-empty criteria fields defined in the rule:
```json
[
  {
    "rule_id": "swazz/reflected-xss",
    "endpoint": "/api/search",
    "method": "GET",
    "payload": "<script>alert(1)</script>"
  },
  {
    "endpoint": "/api/admin/*",
    "method": "DELETE"
  },
  {
    "rule_id": "swazz/status-500",
    "payload": ".*(sql|syntax|database).*"
  }
]
```
- **`rule_id`**: Matches the Swazz vulnerability type (e.g. `swazz/sql-error-leak`, `swazz/reflected-xss`).
- **`endpoint`**: Supports exact matches or wildcards (e.g., `/api/admin/*`).
- **`method`**: Matches the HTTP method (case-insensitive).
- **`payload`**: Matches the sent payload (supports regex patterns or simple substring matches).

### Supported Rule IDs

When specifying a `"rule_id"` in `swazz.ignore.json`, you can target any of the following standard Swazz findings:

#### 1. System & Protocol Rules (Status Codes and Network Failures)
* **`swazz/status-5xx`** (e.g. `swazz/status-500`, `swazz/status-502`): Triggers when the target returns a 5xx Server Error.
* **`swazz/status-4xx`** (e.g. `swazz/status-400`, `swazz/status-422`): Triggers when a 4xx Client Error is returned outside of the standard ignored code list.
* **`swazz/status-2xx`** (e.g. `swazz/status-200`): Triggers when a 2xx Success code is returned for an anomalous input profile.
* **`swazz/timeout`**: Triggers when the HTTP request times out. In the dashboard's request logs, heatmap, and detail modals, these network-level timeouts (HTTP status `0`) are displayed using the infinity symbol (`∞`) for clearer visual representation.
* **`swazz/network-error`**: Triggers when connection resets, DNS resolution fails, or other socket-level errors occur. In the dashboard, these are represented as status `∞` or `ERR`.

#### 2. Specialized Security Analyzer Rules
* **`swazz/reflected-xss`**: Reflected XSS input returned in the HTTP response.
* **`swazz/null-pointer-exception`**: Leaks of stack traces or references indicating null pointer dereferences (Java, Python, Go, Node, etc.).
* **`swazz/sql-error-leak`**: Leaks of SQL engine syntax error messages (MySQL, Postgres, MSSQL, Oracle, SQLite).
* **`swazz/stack-trace-leak`**: Leaks of program execution logs or stack traces.
* **`swazz/sensitive-data-leak`**: Leaks of AWS credentials, JWTs, SSH private keys, or API tokens.
* **`swazz/crlf-injection`**: Response header splitting vulnerabilities.
* **`swazz/open-redirect`**: A path-based open redirect — e.g. `https://target/%2fevil.com` answered with `Location: //evil.com/` (CWE-601). See [Path-Based Open Redirect](#open-redirect).
* **`swazz/cors-misconfig`**: Insecure CORS headers (wildcards or reflected origins).
* **`swazz/csp-missing`**: Missing Content Security Policy (CSP) header on HTML pages.
* **`swazz/csp-unsafe-directive`**: Insecure or overly permissive CSP directives (e.g. `'unsafe-inline'`, `'unsafe-eval'`, or wildcard `*`).
* **`swazz/response-size-anomaly`**: Anomalous response size differences indicating potential unauthorized data access.
* **`swazz/weak-token`**: The API issues a JWT without `exp`, a JWT access token valid longer than `weak_token_max_lifetime_hours`, or a guessable opaque session token (OWASP API2:2023, CWE-613 / CWE-331).
* **`swazz/deprecated-api-leak`**: An operation marked `deprecated: true` in the OpenAPI spec still answers `2xx` (OWASP API9:2023).


### Output Formats

In CLI mode, Swazz outputs findings into `packages/container/internal/output/`. The fuzzer currently supports multiple export formats:
- **JSON**: Detailed machine-readable output. Includes the domain `waf_check` fingerprint object in the root `RunStats`.
- **HTML**: A static report of the findings, featuring an executive summary that groups all findings by their corresponding **OWASP Top 10 (2025)** categories and includes a dedicated **WAF Analysis & Mitigation** summary card with confidence scores, vendor pills, and bypass recommendations.
- **Markdown**: Human-readable scan report with structured vulnerability tables, curl repro commands, and a pre-scan WAF summary block.
- **SARIF**: For integration into GitHub Advanced Security and other SAST/DAST tools.
- **Virtual Patch Exports (`--waf-patch <vendor>`)**: Ready-to-deploy firewall rules (Cloudflare, AWS WAF, GCP Cloud Armor, Azure WAF, ModSecurity, Nginx, HAProxy, Caddy, K8s Ingress, or all vendors) and Terraform HCL. Gated by the report-exports license feature in CLI mode.

### UI Performance Optimization {#ui-performance}

The Swazz Web Dashboard is optimized to handle high-concurrency fuzzing runs. The following strategies keep the interface fluid and responsive:
- **Localized Cell Hover**: Heatmap cells manage their own hover states locally. Moving the cursor over the grid does not trigger expensive dashboard or full-grid re-renders.
- **Memoized Rows**: Endpoint rows use `React.memo` with custom value comparison. A row only updates when its specific endpoint stats change.
- **Findings Pagination**: Both the **Grouped Errors** and **OWASP Top 10** lists cap expanded category views to 50 items by default. A "Show More" button allows loading additional results incrementally, avoiding DOM bloat and lagging.

### Beta Mode

During beta, registrations may be capped (default 50 users) to ensure stability. Once the limit is reached, new users can only register using a `BETA_BYPASS_CODE` provided by the administrator.

## gRPC Microservice Fuzzing 🛰️ {#grpc}

Swazz includes native, high-performance security fuzzing for **gRPC microservices**. Unlike standard HTTP fuzzing, gRPC services communicate over HTTP/2 with binary Protobuf serialization and specialized status codes.

### Target Discovery Modes

You can specify gRPC microservice targets in `swagger_urls` or `base_url`:

1. **Live gRPC Server Reflection (`grpc://` or `grpcs://`)**:
   Swazz connects directly to the target server and queries its `grpc.reflection.v1` / `v1alpha` reflection service to automatically discover all registered service definitions, unary methods, and message field descriptors in real time.
   - `grpc://hostname:port` — Unencrypted gRPC (Insecure plaintext connection)
   - `grpcs://hostname:port` — TLS-encrypted gRPC connection

   The same URL can be pasted into the dashboard's spec loader; the target is set to
   its origin (`grpc://localhost:50051`).

   ```json
   {
     "base_url": "grpc://localhost:50051",
     "swagger_urls": [
       "grpc://localhost:50051"
     ]
   }
   ```

2. **Direct Protobuf Schema Ingestion (`.proto` files)**:
   Swazz can parse local `.proto` source files using its embedded `protocompile` parser, converting Protobuf `service` and `message` definitions into typed fuzzing schemas:
   ```json
   {
     "base_url": "localhost:50051",
     "swagger_urls": [
       "./api/user_service.proto",
       "./api/payment_service.proto"
     ]
   }
   ```

### Dynamic Protobuf Wire Serialization

Swazz's mutation engine converts payload maps dynamically into binary Protobuf wire format (`dynamicpb.Message`), supporting:
- Scalar types (integers, floats, doubles, booleans, strings, bytes)
- Enums (symbolic names and enum integer ordinals)
- Nested messages and repeated arrays
- Maps and structured objects

### gRPC Vulnerability Analysis & Rule Detection

During execution, responses and gRPC error metadata are passed to the analyzer pipeline to identify critical microservice flaws:

| Rule ID | Severity | Description |
| :--- | :--- | :--- |
| `swazz/grpc-internal-error` | **Error** | Target server returned `codes.Internal` (code 13), indicating an unhandled server crash, runtime panic, or nil pointer dereference. |
| `swazz/grpc-server-crash` | **Error** | The gRPC connection dropped, reset by peer, or EOF occurred during RPC invocation. |
| `swazz/grpc-data-loss` | **Error** | Target server returned `codes.DataLoss` (code 15), signaling unrecoverable data loss or corruption. |
| `swazz/grpc-unknown-error` | **Warning** | Target server returned status `Unknown` (code 2). |
| `swazz/sql-error-leak` | **Error** | Database syntax error or SQL exception leaked in gRPC status message or response body. |
| `swazz/cmdi-leak` | **Error** | OS command execution output signatures (e.g. Unix `id` / Windows `whoami`) detected. |
| `swazz/sensitive-data-leak`| **Error** | Leaked secrets, AWS credentials, tokens, or JWTs in Protobuf response fields. |

---

## WebSocket Protocol Fuzzing 🔌 {#websocket}

Swazz supports native security fuzzing of **WebSocket APIs** (`ws://` and `wss://`) and event-driven real-time interfaces. Because WebSocket connections do not have standard built-in introspection or reflection mechanisms like gRPC or OpenAPI, Swazz provides multiple strategies for discovering and specifying message schemas.

### Target Discovery & Specification Modes

You can specify WebSocket targets in `swagger_urls`:

1. **AsyncAPI Specification File (`asyncapi.json` / `asyncapi.yaml`) — Recommended**:
   If your application uses AsyncAPI to document event-driven or WebSocket interfaces, provide the file path or URL directly in `swagger_urls`. Swazz parses all channels, operations (`publish` / `subscribe`), and JSON schema message payload definitions:
   ```json
   {
     "base_url": "wss://api.example.com/ws",
     "swagger_urls": [
       "./specs/asyncapi.json"
     ]
   }
   ```

2. **Recorded Browser Traffic (HAR / Swazz Extension)**:
   If no formal AsyncAPI schema exists, you can record real-world WebSocket traffic using your browser's DevTools, or with the [Swazz browser extension](/browser_extension) and its **⬇ HAR** button, and export it as a `.har` file:
   ```json
   {
     "swagger_urls": [
       "./recordings/ws_session.har"
     ]
   }
   ```
   Swazz reconstructs the JSON frame structures exchanged during the recorded session and uses them as baseline templates for payload mutation.

3. **Interactive Endpoint Synthesis (`ws://` or `wss://` Direct URL)**:
   When targeting a live WebSocket endpoint directly without a schema file, Swazz automatically synthesizes a versatile envelope schema covering standard JSON-RPC, Action-dispatcher, and Command-based patterns:
   - `ws://hostname:port/path` — Plaintext WebSocket connection
   - `wss://hostname:port/path` — TLS-encrypted WebSocket connection

   The URL can also be pasted into the dashboard's spec loader: it shows up as a `WS`
   endpoint, and the target is set to the origin (`ws://hostname:port`).

   The URL in `swagger_urls` is enough on its own — Swazz splits it into the origin it
   dials and the channel path it fuzzes, so `base_url` may be omitted:

   ```json
   {
     "swagger_urls": [
       "wss://api.example.com/socket"
     ],
     "global_headers": {
       "Authorization": "Bearer my_jwt_token"
     },
     "settings": {
       "iterations_per_profile": 20,
       "concurrency": 5,
       "profiles": ["RANDOM", "BOUNDARY", "MALICIOUS"]
     }
   }
   ```

   Set `base_url` only when the origin differs from the spec URL, and give it the origin
   alone (`wss://api.example.com`) rather than the full channel URL — the path from the
   endpoint is appended to it.

   To try this against the bundled vulnerable target, start the local stack with
   `bash scripts/start-local-dev.sh` and point `swagger_urls` at
   `ws://127.0.0.1:50052/ws`. The `BOUNDARY` profile is the one that reaches its crash
   path, so a successful run reports `swazz/ws-internal-error-leak`.

### WebSocket Handshake Authentication
If your WebSocket endpoint requires authentication headers during the initial HTTP Upgrade handshake, configure them in `global_headers`:
```json
"global_headers": {
  "Authorization": "Bearer <token>",
  "Sec-WebSocket-Protocol": "graphql-ws"
}
```

### RFC 6455 Status Code Translation & Vulnerability Detection
Swazz captures WebSocket close frames, disconnection reasons, and asynchronous response messages, mapping them into the vulnerability analysis pipeline:

| Rule ID | Severity | Description |
| :--- | :--- | :--- |
| `swazz/ws-crash-detected` | **Error** | Target server closed connection with code 1011 (Internal Error) or HTTP status 500. |
| `swazz/ws-eof-drop` | **Error** | The WebSocket socket was abruptly reset (code 1006 / unexpected EOF) without a proper close frame, signaling a process crash or unhandled fatal exception. |
| `swazz/ws-internal-error-leak` | **Error** | Runtime panics, internal tracebacks, or unhandled exception signatures leaked in WebSocket response frames. |
| `swazz/sql-error-leak` | **Error** | SQL syntax errors or database exceptions leaked in WebSocket JSON message bodies. |
| `swazz/cmdi-leak` | **Error** | OS command execution output signatures detected in WebSocket response payloads. |
| `swazz/sensitive-data-leak` | **Error** | Leaked secrets, API tokens, or credential signatures in WebSocket frames. |

---

## Domain WAF Analysis & Virtual Patch Generation 🛡️ {#waf-analysis}

Swazz includes an end-to-end Web Application Firewall (WAF) analysis and mitigation pipeline powered by the public [waf.secmy.app](https://waf.secmy.app) service. The feature operates across three complementary stages: pre-scan fingerprinting (Part A), post-scan mitigation rule generation (Part B), and an on-demand standalone security check tab in the web workspace (Part C).

> [!NOTE]
> The **WAF Analysis** feature (`waf_analysis`) is completely free for all users and not license-gated, both in the Web Dashboard and during pre-scan fingerprinting. While initial architecture scaffolded it as a placeholder, it was deliberately made fully free. In CLI mode, exporting offline mitigation files to disk via `--waf-patch <vendor>` is governed by the standard report-exports commercial license feature.

### How It Works: The `waf.secmy.app` Service

Fingerprinting and virtual patching requests are processed server-side (by the Go runner engine or Cloudflare Edge coordinator) through `waf.secmy.app`:
- **Domain-Level Fingerprinting**: Unlike payload analyzers that evaluate individual endpoint responses, WAF fingerprinting is performed once per target domain. The service issues targeted probes (testing HTTP methods, character encodings, and header anomalies) from Cloudflare edge locations to fingerprint the perimeter firewall and test bypass opportunities.
- **Server-Side Execution**: All external service calls are dispatched server-side, avoiding browser CORS limitations and keeping API tokens protected.

---

### Part A: Pre-Scan WAF Fingerprinting

When starting any fuzzing scan with `waf_check_enabled` set to `true` (the default setting), Swazz performs an automated pre-flight domain check:
- **Vendor Detection**: Identifies firewalls including **Cloudflare**, **AWS WAF**, **GCP Cloud Armor**, **Azure WAF**, **Akamai**, **Imperva Incapsula**, **Fastly**, **F5 BIG-IP**, **ModSecurity**, and others.
- **Confidence Scoring**: Computes a confidence percentage (0–100%) based on matched response headers (e.g. `cf-ray`, `x-amzn-requestid`), cookie patterns, and block-page signatures.
- **Suggested Bypass Techniques**: Suggests evasion patterns (e.g. Unicode encoding, double URL-encoding, case variation, parameter pollution) to guide security testing.
- **Dashboard Visibility**: Displays a detection badge directly in the Web Dashboard tab bar (e.g. `🛡️ Cloudflare detected (95% confidence)`).
- **Report Integration**: Surfaced across all report formats:
  - **JSON**: Stored in `stats.waf_check` within the root scan result payload.
  - **HTML**: Rendered as a dedicated summary card featuring the detected vendor, confidence score, and matched evidence items.
  - **Markdown**: Formatted as a pre-scan WAF summary table with detection status and suggested evasion tactics.

To disable pre-scan fingerprinting, set `"waf_check_enabled": false` in your configuration's `settings` block:
```json
{
  "settings": {
    "waf_check_enabled": false
  }
}
```

---

### Part B: Automatic Post-Scan Mitigation Rules (Virtual Patching)

When a WAF is identified and the fuzzing run uncovers confirmed vulnerability bypasses (HTTP 200 responses to attack payloads), Swazz can automatically synthesize ready-to-deploy virtual patches:
- **Supported Attack Categories**: Maps vulnerabilities from Swazz analyzers directly into firewall rule signatures:
  - SQL Injection (`swazz/sql-error-leak`, `swazz/time-based-sqli`)
  - Cross-Site Scripting (`swazz/reflected-xss`)
  - Command Injection (`swazz/cmdi-leak`, `swazz/time-based-cmdi`, `swazz/rce-leak`)
  - Path Traversal (`swazz/path-traversal-leak`)
  - Server-Side Request Forgery (`swazz/ssrf-cloud-metadata`)
  - NoSQL Injection (`swazz/nosql-injection`)
  - XML External Entity (`swazz/xxe-leak`)
  - Server-Side Template Injection (`swazz/ssti-leak`)
  - File Upload Validation (`swazz/unvalidated-file-upload`, `swazz/file-parser-error`) — `multipart/form-data` and raw binary fuzzing for `format: binary` / Swagger 2.0 `type: file` endpoints using non-destructive probes loaded from `packages/container/internal/generator/payloads/upload_corpus/` (plus optional `SWAZZ_UPLOAD_CORPUS_DIR` runtime directory, in-memory EICAR AV canary — note: triggers standard AV/EDR alerts on scanned targets, null-byte/RTL filename probes, GIF89a polyglot + PNG `tEXt` metadata strip canary) with automatic MIME/magic-byte classification, OpenAPI `encoding`/`contentMediaType` extraction, baseline canary type probing, second-order same-origin follow-up `GET` verification, and SVG `{{OOB_URL}}` blind SSRF probing (no DoS/zip bombs/Zip-Slip).
  - CRLF / Header Injection (`swazz/header-injection`)
  - GraphQL Injection (`swazz/graphql-*`)
  - Prototype Pollution (`swazz/prototype-pollution`)
- **9 Vendor Dialects**: Generates native firewall syntax and Terraform HCL for:
  1. **Cloudflare**: Ruleset Engine expression rules (`http.request.uri.path`, `http.request.body.raw`).
  2. **AWS WAF**: JSON rule definitions with ByteMatch and SQLi match statements.
  3. **GCP Cloud Armor**: Expression filters (`evaluatePreconfiguredExpr`).
  4. **Azure WAF**: Custom rule match conditions with `GeoMatch` and `Regex` criteria.
  5. **ModSecurity (OWASP CRS)**: `SecRule` directives with regex pattern matching.
  6. **Nginx**: Location blocks and `map` directives for request filtering.
  7. **HAProxy**: `acl` expressions and `http-request deny` rules.
  8. **Caddy**: Named matcher directives and request rejection rules.
  9. **Kubernetes Ingress**: Snippet annotations (`nginx.ingress.kubernetes.io/server-snippet`).
- **CLI Flags**:
  - `--waf-patch <vendor>`: Vendor dialect (`cloudflare`, `aws`, `gcp`, `azure`, `modsecurity`, `nginx`, `haproxy`, `caddy`, `k8s`, or `all`). Gated by the report-exports license feature in CLI mode.
  - `--waf-patch-output <file>`: Destination file or directory path. If omitted, rules are printed directly to stdout.
- **Web Persistence**: When executed in coordinator/runner mode, the generated `VirtualPatchReport` is persisted to the scan record in the D1 database (`waf_patch_report`) and rendered in the scan's findings and inspector views.

---

### Part C: On-Demand "WAF Check" Tab

The Web Dashboard features a standalone **WAF Check** tab in the main results bar (alongside **Endpoint Heatmap**, **Request Logs**, **Grouped Errors**, and **OWASP Top 10**):
- **Editable Target Input**: Defaults to the active project's `base_url` or scan URL, but can be freely edited by clicking into the field or pressing Enter to execute. Edits remain local to the check and do not overwrite your project's saved `base_url`.
- **Compact Detection Card**: Shows the detected WAF vendor, status badge, and visual confidence ring with expandable evidence and suggested bypass pills.
- **Sensitive Files Probe**: Probes common high-risk origin paths (such as `.env`, `.git/config`, `wp-config.php`, `id_rsa`, `server-status`, `docker-compose.yml`, etc.) to test whether the perimeter firewall actually protects sensitive administrative files from public exposure. Displays checked, unprotected, and blocked counts with an expandable table of exposed paths.
- **WAF Mitigation Rules Viewer**: Includes horizontal vendor tabs to preview native firewall syntax and Terraform HCL side-by-side, complete with one-click top-right copy buttons.

---

## Anonymous Global Scan Counter Telemetry 📊

Swazz includes a completely anonymous telemetry system to track the total number of scans executed globally. This aggregated data helps substantiate the statistics shown in the trust bar. 

### Telemetry Properties
- **Full Privacy Compliance**: No IP addresses, user accounts, target URLs, or scan details are ever logged or tracked.
- **Monthly Ingestion**: Telemetry is categorized globally and monthly using key format `YYMM`.
- **Fault-tolerant**: Telemetry requests are performed asynchronously with a strict **1-second timeout** and fail silently without blocking runner agent execution.

### Disabling Telemetry
If you prefer not to report anonymous telemetry, you can disable it entirely:
- **Command-line flag**: Add `--disable-telemetry` when starting the CLI or runner agent.
- **Environment variable**: Set `SWAZZ_DISABLE_TELEMETRY=true` in your shell environment.

---

## 🔒 Privacy & Account Deletion (Right to be Forgotten) {#account-deletion}

Swazz values user privacy and complies with GDPR requirements. If you wish to delete your account and all associated data, you can do so immediately from the dashboard settings page:

1. Click on **Settings** in the dashboard header.
2. In the left column, scroll down to the **Danger Zone** card.
3. Click **Delete My Account & Data**.
4. Confirm the permanent deletion warning when prompted by clicking **Yes, delete permanently**.

This action will immediately and irreversibly purge:
- Your user profile, API key, and credentials
- All associated projects and project memberships
- All scan histories and result databases from the D1 database
- All fuzzer report archive files (.enc) from R2 object storage
- Active WebSocket runner connections associated with your account
- All local browser history, cache, credentials, and IndexedDB databases

---

[← Back to Installation](./installation.md) | [Next: Architecture →](./architecture.md)
