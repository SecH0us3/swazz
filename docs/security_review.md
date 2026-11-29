---
title: Security Review
---

# Swazz Security Review & Threat Model 🛡️

This document provides a comprehensive security review and threat model of the Swazz Smart API Fuzzer. It details the trust boundaries, cryptographic protocols, mitigations against Server-Side Request Forgery (SSRF), agent authentication flows, and schema resolution safety measures.

---

## 1. System Architecture & Trust Boundaries

Swazz operates as a hybrid architecture divided into three main components:
1. **Web Dashboard (`packages/web`)**: The React-based frontend browser client.
2. **Edge Coordinator (`packages/edge`)**: A Cloudflare Hono Worker and Durable Object proxying commands, orchestrating runners, caching Swagger documents in Cloudflare R2, and storing metadata in SQLite D1.
3. **Go Runner Agent (`packages/container`)**: A high-performance execution engine running locally (CLI) or as a background service connected to the Edge Coordinator via WebSockets.

### High-Level System Architecture & Component Interaction

```mermaid
graph TD
    %% Define components
    subgraph UI ["Client Tier (packages/web)"]
        Dashboard["Dashboard UI"]
        Inspector["Request Inspector"]
    end

    subgraph Edge ["Edge Coordinator (packages/edge)"]
        Worker["Hono API Worker (index.ts)"]
        DO["Durable Object (Coordinator.ts)"]
        D1[("SQLite D1 Database")]
        R2[("R2 Object Storage")]
    end

    subgraph Runner ["Execution Tier (packages/container)"]
        Agent["Go Agent (agent.go)"]
        Fuzzer["Fuzzing Engine (runner.go)"]
    end

    Target["Target Server API"]

    %% Define connections and flows
    Dashboard -- "HTTPS /api" --> Worker
    Worker -- "Durable Object Binding" --> DO
    DO -- "1. Read/Write Metadata" --> D1
    DO -- "2. Cache specs (Parsed & Raw)" --> R2
    
    Agent -- "3. Secure WebSockets (WSS)" --> DO
    DO -- "4. Dispatch jobs / send cancel" --> Agent
    Agent --> Fuzzer
    Fuzzer -- "5. Smart Payload Fuzzing" --> Target
    Fuzzer -- "6. Real-time Results (WSS)" --> DO
    DO -- "7. WebSocket Event Stream" --> Dashboard
```

### Trust Levels & Boundaries
- **User Dashboard to Edge API (HTTP/TLS)**: Users authenticate via username/password or token. Once authenticated, users can manage projects and trigger scans. Data access is restricted using row-level ownership checks (e.g. project/scan membership).
- **Go Runner Agent to Edge Coordinator (WSS/TLS)**: The agent executes in a potentially untrusted environment (e.g., local developer machines or shared runner networks). It must authenticate before being permitted to receive jobs or upload spec parses.
  - A runner authenticated with a user's API key or registered Ed25519 key belongs to that user (the Worker tags it with the authenticated `user_id`). It receives only that user's scans and spec imports, and only that user can see or restart it. A public key can be registered to one account only.
  - A **shared runner**, which takes every tenant's scans and their target credentials, must present the operator's `SHARED_RUNNER_TOKEN`. The coordinator forces a scan's `allow_private_ips` off before handing the scan to a shared runner, unless `SHARED_RUNNERS_ALLOW_PRIVATE_IPS=true`.
  - Runner-reported data (events, findings, parse results) is tenant-controlled input. It is validated before it is stored, accepted only from the runner a job or parse request was sent to, and cannot fail other tenants' queue batches.
- **Go Runner Agent to Target API (HTTP/S)**: The fuzzer issues massive quantities of highly mutated and potentially malicious payloads. This outbound execution line is heavily guarded to prevent exploitation of the runner's own network.

---

## 2. Server-Side Request Forgery (SSRF) Protection

Because Swazz fetches OpenAPI specifications from user-supplied URLs and issues HTTP fuzzing requests to target systems, it is a high-value target for SSRF attacks. An attacker could register a target or supply a Swagger specification URL pointing to internal hosts (e.g., `http://localhost:8080/admin` or cloud metadata services like `http://169.254.169.254/latest/meta-data/`).

Swazz implements a **dual-layer SSRF mitigation engine** with DNS pinning to block these attacks.

### SSRF Protection Layers
1. **Cloud Agent Mode (`packages/container/internal/safenet/safenet.go`)**: 
   When running in cloud/agent mode, outbound connections to private, loopback, link-local, and unspecified addresses are blocked by default. 
   - Blocked CIDRs include: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918), `127.0.0.0/8` (Loopback), `169.254.0.0/16` (Link-local/Cloud Metadata), `::1/128` (IPv6 Loopback), `fe80::/10` (IPv6 Link-local), and `0.0.0.0/8` / `::/128` (Unspecified).
   - This check is bypassable for local debug setups only if `AllowLocalNetwork` is explicitly configured.
   - **Edge replay proxy and webhooks (`packages/edge/src/utils/ssrf.ts`)**: private, reserved and DoH-unresolvable targets are refused. **Non-goal:** DNS rebinding between the DoH check and `fetch()`, because the Workers runtime cannot pin the checked address. On Cloudflare's edge, resolver caching bounds this; a self-hosted coordinator should be kept off networks it must not reach, or have its egress firewalled.
2. **Local CLI Mode (`packages/container/internal/security/ssrf.go`)**:
   Provides custom SSRF protection wrapping the standard Go transport. It restricts access to private IPs unless `--allow-private-ips=true` is passed on the command line or `security.allow_private_ips` is set in the scan config; both default to `false`.

### Out-of-Band (OOB) Callback Listeners {#oob-listener}

Blind SSRF is confirmed by a callback to a listener: the coordinator's `/api/oob/<runId>/<token>` route for dashboard scans, or the engine's own HTTP and DNS listeners for CLI scans (`swazz-engine start --oob-listen`, `--oob-dns-domain`; `internal/oob/listener.go`, `internal/oob/dns.go`). A listener has to be reachable by the target, so it is a public endpoint by design.

- **Trust boundary**: everything a listener receives is attacker-controlled: path, host, headers, DNS names, and the timing. The token in it is attacker-*known* too: it was sent to the target, so the target, and anything on its path (proxies, WAFs, log pipelines), sees it.
- **Invariant: a listener only records.** It never makes a request, follows a redirect, or resolves or forwards a name for a caller, so it cannot be used as a proxy or reach anything the scanner can reach. `internal/safenet` and `internal/security` are not changed or bypassed: the listeners are inbound only.
- **Invariant: no oracle, no reflection.** Every HTTP callback gets the same constant `200 ok` whether its token exists or not, and nothing from the request is echoed. The DNS listener answers only for names in its own zone (`REFUSED` otherwise; it is not a resolver), with at most one `A`/`AAAA` record (`TTL 0`) for the one question asked, so an answer is about the size of the query and is no use for amplification. A name in the zone that is not a token's gets `NXDOMAIN` with no records.
- **Invariant: a callback counts only for a token the run itself sent and has not matched yet**, for that run only. Tokens are UUIDv4 (122 bits from `crypto/rand`), so callbacks cannot be forged for a token that was not sent, and a replayed or second callback for a token adds nothing. Tokens and DNS names are normalized (lowercase canonical UUID, lowercased name without the trailing dot, as DNS 0x20 mixes case) before they are compared.
- **Invariant: the engine never requests its own callback URLs.** The fuzzing HTTP client does not follow a redirect to the OOB server's `(host, port)` whatever the path, to the DNS zone, or to a URL carrying a token the run is waiting on (or holding, below), so an open redirect cannot be reported as SSRF from the scanner's own request. Both sides of each comparison go through one normalizer (`runner.oobHostPort`: lowercase host without the trailing dot, canonical IP, the scheme's default port when none is given), and tokens are found with the listener's own parser (`oob.TokensIn` → `oob.ParseToken`: either case, dashed or 32 hex digits), so a redirect that only re-spells the callback URL (`:80`, `CB.EXAMPLE.`, an uppercase or dashless token, `//api/oob/…`) is still refused.
- **One finding per token, DNS then HTTP.** A DNS lookup for a token is held for at most 3 s (never longer than the OOB wait), so an HTTP request for the same token makes one `dns+http` finding rather than being dropped as a repeat. Held lookups are reported before the run's end event, and nothing is reported after it.
- **Privacy and storage**: no request body is read or kept. Of the rest, only the source address, method, User-Agent, DNS name and type are kept, each cut to 256 bytes and stripped of control characters (`oob.Interaction.Clean`; the coordinator cuts them the same way before forwarding). They appear in the finding's evidence and are escaped by the report formatters like any other attacker-influenced evidence: HTML-escaped in the HTML report, and Markdown-escaped (no links, images, emphasis or HTML; line breaks flattened) in the Markdown report and SARIF `message.markdown`. The run ID a callback path names is attacker-controlled too: it is only compared, and is cut to 64 bytes, stripped of control characters and quoted before it is logged. The coordinator takes the source address from `CF-Connecting-IP` only (never `X-Forwarded-For`), and stores nothing new in D1.
- **Limits (fail closed)**: HTTP: 50 callbacks/s (burst 200), at most 256 open connections (one over the cap is closed at once and counted as a drop, so idle connections cannot hold callbacks back unseen), 8 KB of headers, 3 s to read them, 10 s per request and 5 s idle; closing the listener ends connections still open after 2 s and waits for the server to stop. DNS: 100 queries/s (burst 200), 512-byte packets, a short pause after a socket read error. Past a limit a callback is dropped, not queued, and **counted**: the run warns at the first drop and its summary says how many were dropped and that OOB results may be incomplete (the limits are global, so background noise can crowd out the target). A run keeps at most 50,000 unanswered tokens. The CLI refuses to start a listener it cannot describe to the target (unspecified bind address without `--oob-public-url`, port `0`, a URL with credentials or a query, a DNS zone too long for `<token>.<zone>`), keeps the DNS listener on loopback when the HTTP one is, and without any OOB server no OOB payload is sent.
- **Non-goals**: telling the target apart from anything else that acted on the payload (the finding shows source address and User-Agent for that); TLS on the engine's listener (put a TLS-terminating proxy in front; with a DNS zone it needs a wildcard certificate for `*.<zone>`); DNS over TCP, EDNS or DNSSEC; hiding tokens from parties on the target's path; a trustworthy source address on a coordinator that is not behind Cloudflare's edge (a self-hosted `wrangler dev` coordinator passes on the `CF-Connecting-IP` it receives, which the rest of that coordinator trusts as well).

### DNS Rebinding & Pinning Flow
To prevent Time-of-Check to Time-of-Use (TOCTOU) DNS rebinding attacks (where a DNS entry resolves to a public IP during verification but returns a private IP during connection execution), Swazz handles resolution and dial routing explicitly:

```mermaid
sequenceDiagram
    autonumber
    participant R as Fuzz Runner
    participant DNS as DNS Resolver
    participant SSRF as SSRF Validator (safenet/ssrf)
    participant Target as Target Host (Resolved IP)

    R->>DNS: Resolve Hostname (e.g. evil.com)
    DNS-->>R: Return IP addresses (e.g. [1.2.3.4, 127.0.0.1])
    R->>SSRF: Validate IP list
    note over SSRF: Check all resolved IPs against blocked CIDR list
    alt Any IP in blocked range (e.g. 127.0.0.1)
        SSRF-->>R: Block Request (SSRF policy error)
    else All IPs safe (e.g. only [1.2.3.4])
        SSRF-->>R: Proceed with safe IP list
        R->>Target: Dial safe IP directly (Pin connection to 1.2.3.4)
        Target-->>R: Return HTTP Response
    end
```

---

## 3. Agent-to-Coordinator Security & Authentication

Shared agents connect to the Cloudflare Durable Object coordinator to accept scan jobs. To prevent rogue runners from hijacking work, stealing user configurations, or injecting false reports, Swazz supports **Ed25519 Cryptographic Challenge-Response Authentication**.

### Challenge-Response Flow

```mermaid
sequenceDiagram
    autonumber
    participant A as Go Agent (agent.go)
    participant C as Hono Router (runners.ts)
    participant DO as Durable Object (Coordinator.ts)
    participant DB as SQLite D1 Database

    A->>C: Connect WS with X-Runner-Public-Key header
    C->>DB: Check if user exists with public_key
    DB-->>C: User Record (Valid)
    C->>DO: Forward WebSocket Connection
    note over DO: Set state to runner-pending
    DO->>DO: Generate cryptographically secure 32-byte nonce
    DO-->>A: WS Challenge Message { type: "challenge", nonce }
    note over A: Sign nonce using private key (Ed25519)
    A-->>DO: WS Challenge Response { signature: "<hex_sig>" }
    DO->>DO: Verify signature using SubtleCrypto Web API
    alt Signature is Valid
        DO->>DO: Promote state to runner (Active)
        DO-->>A: WS Authentication Successful { type: "auth_ok" }
    else Signature is Invalid
        DO-->>A: WS Authentication Failed
        DO->>DO: Terminate Socket Connection
    end
```

### Safety Features
- **Key Generation**: Agents generate keypairs via cryptographically secure randomness (`ed25519.GenerateKey(nil)` utilizing `crypto/rand`).
- **Auth Timeout**: The coordinator enforces a strict **5-second timeout** on pending handshakes. If challenge verification is not completed within 5 seconds, the WebSocket is forcefully closed to mitigate resource exhaustion attacks.

---

## 4. User Session & Identity Management

Authentication and session controls on the Web platform enforce the following security parameters:

- **Password Hashing**: Done via **PBKDF2 with SHA-256** using 100,000 iterations and a unique salt. The hashing and verification are performed on the server side using the Cloudflare WebCrypto API.
- **JWT Authentication**: Users receive a JSON Web Token (JWT) upon successful login, signed with a secure asymmetric key or environmental secret.
- **Failed Login Rate Limiting**:
  - Keeps track of failed login attempts by username and IP address.
  - Automatically locks out login capability for a user/IP after **5 failed attempts** for a duration of **15 minutes**.
- **Turnstile Verification**: The login and register pages validate a Cloudflare Turnstile token to deter bots and automated brute-force attacks.
- **Data Isolation**: Database queries validating project updates, scan retrievals, and deletions verify project membership using `checkProjectMembership` or scan membership using `checkScanMembership`.

### JWT/Key Authentication Sequences

```mermaid
sequenceDiagram
    autonumber
    actor User as Web/API Client
    participant Worker as Hono API Worker (index.ts)
    participant DB as SQLite D1 Database

    %% Session Login
    Note over User, Worker: Option A: Login with Credentials
    User->>Worker: POST /api/auth/login (username, password)
    Worker->>DB: Query user by username
    DB-->>Worker: Return stored hash (PBKDF2)
    Worker->>Worker: Verify password (timingSafeEqual)
    alt Password Valid
        Worker->>Worker: Sign JWT token (HS256 with JWT_SECRET)
        Worker-->>User: Return JWT token
    else Password Invalid
        Worker-->>User: 401 Unauthorized
    end

    %% Session Request
    Note over User, Worker: Option B: Authenticating API Requests
    User->>Worker: GET /api/projects (Authorization: Bearer <token>)
    alt Token starts with swazz_live_
        Worker->>DB: Query user by api_key
        DB-->>Worker: Return User Record
    else Standard JWT
        Worker->>Worker: Verify JWT signature (HS256 using JWT_SECRET)
    end
    alt Auth Valid
        Worker-->>User: Proceed (200 OK with Data)
    else Auth Invalid
        Worker-->>User: 401 Unauthorized
    end
```

---

## 5. D1 Database & R2 Storage Caching Data Flow

To optimize performance and minimize remote runner overhead, the Edge Coordinator utilizes Cloudflare D1 for metadata indexing and Cloudflare R2 for storing schema documents.

### Cache Lookup and Write Sequences

```mermaid
sequenceDiagram
    autonumber
    participant UI as Dashboard UI
    participant Worker as Hono API Worker
    participant DO as Durable Object Coordinator
    participant DB as SQLite D1 Database
    participant R2 as R2 Object Storage
    participant Agent as Go Runner Agent

    UI->>Worker: POST /api/runs (Swagger Spec URL / Config)
    Worker->>DB: Insert scan record (status: 'pending')
    Worker->>DO: Dispatch run job (runId, url, userPublicKey)
    
    %% Cache Check
    Note over DO,DB: swagger_cache is keyed per requesting user ("user:<id>|<url>"), so one tenant never reads or writes another's entries
    DO->>DB: SELECT base_path, endpoints_r2_key FROM swagger_cache WHERE url = <per-user key>
    alt Cache Hit
        DB-->>DO: Return cache records (base_path, endpoints_r2_key)
        DO->>R2: GET key (endpoints_r2_key)
        R2-->>DO: Return cached endpoints (JSON)
        DO->>Agent: Dispatch job with config & endpoints
    else Cache Miss
        DB-->>DO: Return NULL
        DO->>Agent: Request endpoints parsing: parse_swagger(url, reqId)
        Agent->>Agent: Fetch & Parse OpenAPI spec
        Agent-->>DO: WS message: parse_result { reqId, base_path, endpoints, raw_swagger }
        DO->>R2: PUT raw_swagger & endpoints JSON
        R2-->>DO: Return storage keys
        DO->>DB: INSERT INTO swagger_cache (<per-user key>, base_path, endpoints_r2_key, fetched_at)
        DO->>Agent: Dispatch job with config & endpoints
    end
```

---

## 6. WebSocket / SSE Streaming Sequence

Real-time scanning feedback and vulnerability discoveries are reported immediately to the front-end dashboard using persistent streaming channels.

Browsers cannot set headers on a WebSocket, so the dashboard does not put its session JWT in the stream's URL, where proxy and Cloudflare logs would keep it. It trades the session for a one-time ticket first: the ticket opens one run's stream, for the user it was issued to, once, within 30 seconds, and access to the run is checked again when it is used. Session JWTs are not accepted from a query string anywhere: `?token=` is read only for an API key (`swazz_live_...`), for MCP clients that cannot set headers. Not covered: the runner agent may still pass its runner token as `?token=` on `/api/runners/connect` (the Go agent sends a header), and the JWT itself still lives in `localStorage`, so script running on the dashboard's origin can read it.

```mermaid
sequenceDiagram
    autonumber
    actor UI as Dashboard UI
    participant Worker as Hono API Worker
    participant DO as Durable Object Coordinator
    participant Agent as Go Runner Agent
    participant DB as SQLite D1 Database

    %% Establish Streams
    UI->>Worker: POST /api/runs/:id/stream-ticket (Authorization: Bearer)
    Worker->>DB: Store SHA-256 of a one-time ticket (this user, this run, 30 s)
    UI->>Worker: WS Connection: /api/runs/:id/events?ticket=...
    Worker->>DB: DELETE ... RETURNING the ticket (used once)
    Worker->>DO: Forward WebSocket client connection (ticket stripped)
    note over DO: Register client WebSocket in active client set for runId

    Agent->>DO: WS Connection: /connect-runner (Authenticated)
    note over DO: Register runner WebSocket in active runners set

    %% Streaming Fuzzing Events
    Agent->>DO: WS message: event { type: "event", runId, data: { status: "fuzzing", endpoint, payload } }
    DO->>UI: Broadcast WS message: event { type: "event", runId, data }
    
    %% Streaming Findings
    Agent->>DO: WS message: event { type: "finding", runId, data: { vulnerability, severity, path } }
    DO->>DB: INSERT INTO findings (scan_id, type, severity, path)
    DO->>UI: Broadcast WS message: event { type: "finding", runId, data }
```

---

## 7. OpenAPI Schema Processing Safety (OOM & ReDoS Mitigation)

Large, complex, or circular OpenAPI specifications can crash parsing tools via memory exhaustion (OOM) or stack overflows. Swazz protects its engine with the following limits:

- **DAG-based Resolution & Memoization**: References (`$ref`) are resolved and cached, transforming potential exponential-tree expansion into a Directed Acyclic Graph (DAG) with linear memory complexity.
- **Cycle Detection**: Active resolution paths are tracked on a recursion stack. Recursive loops are broken immediately, returning a fallback representation.
- **Node Budget**: Enforces a strict budget of **50,000 SchemaProperty nodes** per schema. Traversal is truncated if the budget is exceeded, saving the scanner from memory exhaustion.
- **Recursion Depth Limit**: A strict depth ceiling of **64** is enforced during schema expansion.

---

## 8. Supply Chain Security

To protect the Swazz project against supply chain compromises, the build and pipeline actions conform to strict configurations:

- **Pinned Actions & Base Images**: All GitHub Actions configurations and Dockerfiles pin dependencies and base images to specific, immutable SHA-256 commit hashes (rather than mutable version tags like `latest` or `v1`).
- **Dependency Audit**: The build process runs automated static code analysis (`gosec` for Go backend, npm security audit for frontend) to discover code and dependency vulnerabilities.
- **Excluded Rules**: The `.gosec.conf` excludes `G404` (use of weak random numbers). Since Swazz is a fuzzer, utilizing fast pseudo-random values (via `math/rand`) is required for payload variation speed. Cryptographically sensitive operations (challenge signatures, cryptographic nonces, etc.) bypass `math/rand` in favor of standard secure libraries (`crypto/rand`).

---

## 9. Lifetime Username Lock via Secure Hashing

To prevent username recycling or hijacking (where an account is deleted and its username is subsequently registered by another user to impersonate or hijack the identity), Swazz implements a **lifetime username lock** mechanism:

- **Salted SHA-256 Hashing**: Upon registration, a secure SHA-256 hash of the normalized, lower-cased username combined with a pepper/salt constant is generated.
- **Persistent Username Registry**: This hash is stored in a dedicated `username_registry` table.
- **GDPR-Compliant Deletion**: When an account is deleted or purged (Right to be Forgotten), all records from the `users`, `projects`, `scans`, and `runners` tables are cascaded and fully purged. However, the record in `username_registry` is **never** deleted.
- **Hijack Prevention**: The registration endpoint verifies the requested username's hash against `username_registry` and rejects the request if a match is found, ensuring once a username is registered, it remains forever locked and reserved.

