---
title: Architecture
---

# Architecture & Internals 🧠

Swazz uses a modular **hybrid architecture** that separates the high-performance fuzzing engine from the user interface.

## Repository Structure

The project is structured into workspaces:

### 1. `packages/container` (Backend Engine)
Written in Go, this is the core of Swazz. It handles all heavy lifting, multi-threading, and networking.
- `main.go`: The main entrypoint. Handles commands for both CLI (`start`) and API (`serve`).
- `internal/autochain/`: Builds the 3-tier producer→consumer DAG and manages the bounded FIFO typed state pool for automatic request chaining.
- `internal/analyzer/`: Response security analyzers (`FileUploadAnalyzer`, XSS, SQLi, SSRF, SSTI, Prototype Pollution, etc.).
- `internal/generator/`: Contains logic for analyzing OpenAPI specs and generating smart payloads (e.g., UUIDs, strings, large boundaries). Static payloads and the embedded `upload_corpus/` are kept in `internal/generator/payloads/`.
- `internal/runner/`: The concurrent execution engine. Manages rate limits, parallel execution, adaptive required-parameter learning (`RequiredParamTracker`), second-order upload follow-up verification, and HTTP clients.
- `internal/output/`: Analyzes HTTP responses and outputs them into specific formats (SARIF, JSON).
- `api/`: Gin HTTP handlers that power the Web Dashboard's backend.

### 2. `packages/web` (Frontend UI)
A React 19 Single Page Application built with Vite.
- **Strict UI Separation**: Components in `src/components/` are kept "dumb" focusing only on layout. Complex application states are managed via hooks in `src/hooks/`.
- **Vanilla CSS**: We strictly use Vanilla CSS with CSS variables (`src/index.css`) rather than utility frameworks like Tailwind. This maintains a lean, unified design language with a premium dark-theme aesthetic.
- **Service Layer**: All calls to the edge coordinator API (`/api/*`, proxied to `packages/edge`, which listens on `127.0.0.1:8787` in development) are encapsulated in `src/services/` (e.g., `swaggerService.ts`).

### 3. `packages/edge` (Coordinator)
The Cloudflare Worker and Durable Object coordinator the dashboard talks to. It serves every `/api/*` route, stores data in D1 and R2, and dispatches scans to connected Go runner agents over WebSocket. For a detailed study on optimizing edge deployment costs, latency, and performance using Cloudflare KV and Cache API, see the [Cloudflare KV & Cache API Optimization Research](./cloudflare_kv_cache_research.md). To monitor database queries for performance regressions, refer to the [D1 Slow Query Monitoring Guide](./slow_queries.md).

## Smart Fuzzing Workflow

1. **Parse**: The engine loads the OpenAPI JSON/YAML, HAR, GraphQL, Postman, gRPC, or WebSocket specification.
2. **Plan & Chain**: `internal/autochain` builds a wave-ordered producer→consumer DAG (manual rules, OpenAPI 3 `Links`, REST heuristics) and initializes a bounded typed state pool.
3. **Generate**: For each endpoint and parameter, the Generator creates standard requests, file-upload probes, and boundary/malicious requests based on schema types.
4. **Execute & Adapt**: The Runner executes waves concurrently, learns server-enforced required parameters from `400`/`422` feedback (`RequiredParamTracker`), and dispatches same-origin follow-up `GET` requests for verifiable upload probes.
5. **Analyze**: Response analyzers inspect both direct responses and follow-up `GET` responses for crashes, data leaks, stored XSS, polyglot survival, or unstripped metadata, reporting findings via CLI or live SSE to the React Dashboard.

See [Usage & Configuration](./usage.md#request-chaining) for configuration details on Auto-Chaining, Adaptive Required Parameter Learning, and File Upload Validation.

## Live Scan Stream: Replay and Resume {#live-scan-stream}

The dashboard follows a scan over a WebSocket (`/api/runs/:id/events`) served by the coordinator's Durable Object. Result payloads are not stored server-side (`scan_events` keeps only their type; findings go to the `findings` table), so the live stream is the only way they reach the dashboard. Its socket is upgraded only after the Worker has checked the ticket and access in D1, which takes seconds while D1 is busy with the runner's events. The runner may already be sending results by then.

The coordinator therefore numbers every message of a run (`seq`, from 1, within a stream `epoch`) and keeps recent ones in memory (`packages/edge/src/coordinator/runStreams.ts`):

- Every message to the dashboard carries `seq` and `epoch`. Progress heartbeats are kept only as the latest one.
- A connection may name the last message its dashboard took (`?after=<seq>&epoch=<epoch>`). The coordinator registers the socket and replays everything kept after that cursor in one synchronous step, so each message is either replayed or sent live, never neither. A first connection (no cursor) gets everything kept from the start of the run.
- The first message on every connection is `{"type":"stream","epoch":…,"gap":…}`. `gap` is `true` when some messages after the cursor may no longer be kept: the buffer overflowed, or the coordinator restarted, which starts a new epoch (it is conservative there, as the coordinator cannot tell what the old epoch held). The dashboard then says some live results may be missing, instead of silently missing them.
- The dashboard (`packages/web/src/services/streamCursor.ts`) drops any message it already took (same epoch, `seq` not above its cursor), because a replay and the live stream may overlap. It reconnects with its cursor after a drop. It does not end the scan from the API status while an open stream can still deliver the end.
- Bounds: 5,000 messages and 2 MiB per run, 16 MiB and 256 runs in total, a small fixed share of the single coordinator's 128 MB isolate that serves every tenant. Sizes are counted conservatively: text with any non-ASCII character at two bytes per character, plus a fixed overhead per message. Ended runs are kept for 10 minutes and are evicted first; the stalled-scan watchdog pass frees them too. Dropping a running scan's buffer for lack of room is logged once per coordinator instance. A run the coordinator has no stream for is told how it ended from D1, after the upgrade, so the upgrade never waits on D1.

Data lifetime: the buffer holds full result payloads (request and response previews, analyzer evidence) in the coordinator's memory for the length of the run plus up to 10 minutes, and replays them to anyone who can open the scan's stream, the same people who could see them live. Masking secrets in them is the runner's job, before they leave it (weak tokens, for example, arrive masked once #994 lands); the coordinator neither adds nor removes any.

Non-goals: the buffer is in memory and does not survive a coordinator restart (the dashboard is told of the gap), and it replays no more than the bounds above.

```mermaid
sequenceDiagram
    participant R as Runner
    participant DO as Coordinator (Durable Object)
    participant UI as Dashboard
    R->>DO: result /welcome (seq 1)
    Note over DO: numbered and kept, no dashboard socket yet
    UI->>DO: connect /events (upgrade delayed by D1)
    DO->>UI: stream greeting (gap false)
    DO->>UI: replay seq 1 /welcome
    R->>DO: result /users (seq 2)
    DO->>UI: live seq 2 /users
    Note over UI: connection drops
    UI->>DO: connect /events?after=2&epoch=…
    DO->>UI: greeting, then everything after seq 2
```

## OpenAPI Safety Limits & OOM Protection

To protect the fuzzing runner from excessive memory usage (OOM) on very large, dense, or cyclic OpenAPI specifications, Swazz implements the following schema resolution safety mechanisms:

- **DAG-based Resolution & Memoization**: Each schema reference (`$ref`) is resolved exactly once per root schema and cached. Subsequent encounters of the same reference reuse the cached resolved representation. This transforms an exponential-size resolution tree into a linear-size Directed Acyclic Graph (DAG).
- **Cycle Detection**: Active traversal paths track references on the recursion stack to break cycles safely. Circular references return a fallback `object` schema representation to prevent infinite recursion.
- **Node Budget**: A safety limit of **50,000 SchemaProperty nodes** is enforced during resolution. If exceeded, schema expansion is safely truncated, and a `WARN` log is emitted specifying the endpoint context where the truncation occurred.
- **Depth Limit**: Recursion is limited to a maximum depth of **64**. If exceeded, the schema resolves to a fallback `object`.

## Security & Threat Model 🛡️

For a comprehensive analysis of Swazz's security controls, network isolation mechanisms (including SSRF protection and DNS pinning), agent cryptographic challenge-response authentication, and user access policies, please refer to the [Security Review & Threat Model](./security_review.md).

## CSRF Protection Strategy

Swazz implements a double-submit cookie validation pattern to protect all state-changing endpoints (`POST`, `PUT`, `DELETE`, `PATCH`) under `/api/*` on the coordinator edge server:
- **Token Generation**: On every safe request (`GET`), a cryptographically secure random token (UUID) is generated if not already present in the `csrf_token` cookie. The cookie is marked as `HttpOnly`, `SameSite=Lax`, and `Secure` (when running over HTTPS or localhost).
- **Double-Submit Validation**: The token is copied to the `X-CSRF-Token` response header on safe requests. The frontend reads and stores this token in memory (Zustand state). For all state-changing requests, the client must attach the token in the `X-CSRF-Token` request header.
- **Bypass Patterns**:
  - Safe methods (`GET`, `HEAD`, `OPTIONS`) bypass CSRF validation.
  - Requests authenticated via custom headers, such as `Authorization: Bearer <token>` (the primary auth flow for runners and CLI clients) or `X-Upload-Token` (used by runners for report uploads), bypass CSRF validation since cross-site requests cannot set custom headers.

[← Back to Usage](./usage.md)

---

## Audit Trail System

Swazz maintains an immutable, per-project audit log of all state-changing operations to support compliance and governance requirements.

### Table Schema (`audit_logs`)

| Column | Type | Description |
|---|---|---|
| `id` | TEXT (ULID) | Primary key |
| `project_id` | TEXT | FK → `projects.id` (ON DELETE CASCADE) |
| `user_id` | TEXT (nullable) | Actor's user ID — no FK cascade, survives user deletion |
| `actor_username` | TEXT | Snapshot of username at time of action |
| `actor_role` | TEXT | Snapshot of role at time of action |
| `action` | TEXT | RBAC permission key, e.g. `patch:/api/projects/:id` |
| `action_label` | TEXT | Human-readable label, e.g. `Updated project settings` |
| `source` | TEXT | `web` \| `api_key` \| `mcp` |
| `ip_address` | TEXT | Caller's IP address |
| `timestamp` | DATETIME | UTC, auto-set |

### Source Detection

| Value | Detection logic |
|---|---|
| `mcp` | Request path starts with `/api/mcp` OR `X-MCP-Client` header is present |
| `api_key` | Bearer token starts with `swazz_live_` |
| `web` | All other authenticated requests (JWT session) |

### Logged Actions

All project-scoped mutating routes are automatically instrumented via the `auditLog()` Hono middleware:

- Project settings updated / deleted
- Scan configuration saved
- Scan schedule updated
- Scan launched
- Member invited / removed / role updated
- Custom role created / updated / deleted

### RBAC Access

The `get:/api/projects/:id/audit-logs` permission is granted to **owner** and **editor** roles only. Viewers cannot access audit data.

### User Deletion Resilience

`actor_username` is denormalised (snapshotted at write time) into every audit row. The `user_id` column has no `ON DELETE CASCADE` constraint. This ensures audit history remains intact and human-readable even after a user account is deleted — deleted actors are displayed as `[deleted user]` in the UI.

### Export

The Audit Trail UI tab supports CSV export of filtered results via a client-side `Blob` download, preserving all active filters (search query, source type) at export time.

