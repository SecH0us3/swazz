---
title: Deployment
---

# Production Deployment Guidelines 🚀

This guide outlines the production deployment topology, environment configurations, and security hardening steps required to run Swazz in a secure, scalable, and reliable manner.

---

## 1. Deployment Topology Options

Swazz's hybrid architecture allows for two main deployment models:

```
                  ┌──────────────────────────────┐
                  │   Browser React Dashboard    │
                  └──────────────┬───────────────┘
                                 │ HTTPS / WSS
                                 ▼
                  ┌──────────────────────────────┐
                  │ Cloudflare Edge Coordinator  │
                  │   (Hono Worker + DO + R2)    │
                  └──────────────┬───────────────┘
                                 │ WSS (Auth Challenged)
                                 ▼
                  ┌──────────────────────────────┐
                  │ Go Runner Agent (Isolated)   │
                  └──────────────┬───────────────┘
                                 │ HTTP / HTTPS (SSRF Protected)
                                 ▼
                  ┌──────────────────────────────┐
                  │      Target API Server       │
                  └──────────────────────────────┘
```

### Option A: Cloud Hybrid (Recommended for Teams)
In this model, the control plane is fully managed and serverless, while the scanning runners are hosted on private VM/container instances:
1. **Frontend Dashboard**: Deployed on **Cloudflare Pages** for global, low-latency delivery.
2. **Edge Coordinator**: Deployed as a **Cloudflare Worker** utilizing a **Durable Object** for real-time runner coordination, **SQLite D1** for metadata, and **R2** for object storage.
3. **Go Runner Agent**: Deployed in your own cloud network (GCP, AWS, Azure, or on-premise Kubernetes) running in background agent mode.

### Option B: Self-Hosted Single VM (Recommended for Personal Dev)
The entire stack is deployed on a single virtual machine (VM) using **Docker Compose**:
- React frontend runs behind an **Nginx** container.
- Go backend runs as a containerized service.
- Local SQLite files/databases are mounted via Docker volumes.

---

## 2. Option A: Cloud Hybrid Deployment Walkthrough

### 1. Pre-requisites & Accounts
- A Cloudflare Account (with Workers, D1, and R2 enabled).
- A VM/container host to run the Go engine (e.g., GCP Compute Engine, AWS EC2).

### 2. Coordinator (Cloudflare Workers & D1)
1. Initialize the SQLite D1 database and apply migrations:
   ```bash
   npx wrangler d1 create swazz_db
   npx wrangler d1 migrations apply swazz_db --remote
   ```
2. Configure your environment variables in `wrangler.toml` (or via the Cloudflare dashboard):
   - `AUTH_ENABLED=true`
   - `ALLOWED_ORIGINS=https://dashboard.yourdomain.com`
   - `VERSION=1.0.0`
3. Deploy the coordinator:
   ```bash
   cd packages/edge
   npm run deploy
   ```

### 3. Frontend (Cloudflare Pages)
1. Build the dashboard bundles:
   ```bash
   cd packages/web
   npm run build
   ```
2. Deploy to Cloudflare Pages:
   ```bash
   npm run deploy
   ```
   *(Ensure you configure Pages Custom Domain to match your `ALLOWED_ORIGINS` setting.)*

#### Client-side routes {#frontend-spa-routing}

Dashboard URLs such as `/projects/<id>/findings` or `/settings/security` are routes of the single-page app ([Dashboard URLs & deep links](./usage.md#dashboard-urls)): the server must answer them with `index.html`, or a reload or a shared link returns 404. The bundled setups already do:

- **Cloudflare** (`packages/web/wrangler.jsonc`): `assets.run_worker_first` sends every request except the hashed bundles under `/assets/` and a few static downloads (`/screenshots/*`, `/swazz_demo.webm`, `/favicon.svg`, `/swazz-extension.zip`) through `worker.ts`, so all HTML, `/api/*` and `/health` get its Content-Security-Policy and security headers. Exclude only non-HTML files from it. The worker proxies `/api/*` and `/health` to the coordinator and serves everything else from the static assets:
  - a file that exists (`/favicon.svg`, `/robots.txt`, …) is served as is;
  - a dashboard route (`/`, `/projects/…`, `/settings/…`, `/about`, …) gets `index.html` with `200`, revalidated with the browser's `If-None-Match`/`If-Modified-Since` so a reload can get `304`;
  - the invitation link `/accept-invite?token=…` gets `index.html` with `200` and `X-Robots-Tag: noindex`;
  - another path opened in a browser gets `index.html` with `404` and `X-Robots-Tag: noindex` (the app opens its default view), and any other miss a plain `404`;
  - a missing `/assets/*` file (a bundle from an older deploy) is a plain `404`, never `index.html`, so a stale tab fails loudly instead of parsing HTML as JavaScript.
  The policy allows `worker-src 'self' blob:` because password sign-in and guest sign-in solve their proof-of-work challenge in a Web Worker built from a `blob:` URL; `script-src` allows only `'self'` and Turnstile (`https://challenges.cloudflare.com`), with no `'unsafe-inline'`. Cloudflare's **JavaScript Detections** (also used by Bot Fight Mode / Super Bot Fight Mode) injects an inline script into HTML responses, and this policy blocks it: the browser logs a CSP violation and the zone gets no JS detection signal. Turn JavaScript Detections off for the zone (Security → Bots → Configure), or accept that consciously; do not add `'unsafe-inline'` to `script-src` to make it run. Do not add `not_found_handling = "single-page-application"`: browser navigations then bypass the worker and get `index.html` without these headers.
- **Docker / nginx** (`packages/web/nginx.conf`): `try_files $uri $uri/ /index.html`.
- **Other servers**: add the equivalent fallback, keep `/api/*` proxied to the coordinator ahead of it, and send the same security headers on `index.html`.

### 4. Runner Agent Setup (Isolated VM) {#runner-agent-setup}
1. Generate an Ed25519 keypair for the agent:
   ```bash
   swazz-engine generate-keys
   ```
   This generates `swazz_runner.key` and prints the user public key. Save the public key in your user profile on the Swazz Web Dashboard.
2. Run the agent in daemon/service mode:
   ```bash
   swazz-engine run-agent \
     --coordinator wss://your-coordinator.workers.dev/api/runners/connect \
     --key /path/to/swazz_runner.key \
     --name "production-runner-01"
   ```
   Ensure the service is monitored (e.g., via `systemd` or as a Kubernetes Deployment with a restart policy).

   A key-authenticated runner serves only the account that registered its public key. A key can be registered to one account only.
3. To operate a **shared runner** that takes every user's scans, set the `SHARED_RUNNER_TOKEN` secret on the coordinator (`wrangler secret put SHARED_RUNNER_TOKEN`, at least 32 characters). Then start the agent with `--token <that value>`. A shared runner receives other users' target credentials, so run it only on infrastructure you control. Leave `SHARED_RUNNERS_ALLOW_PRIVATE_IPS` unset so tenants cannot aim it at your private network.

---

## 3. Option B: Self-Hosted Docker Compose Walkthrough

For rapid self-hosted environments:

1. **Clone and Configure Environment**:
   ```bash
   cp .env.example .env
   ```
2. **Configure Hardened Production Values** in `.env`:
   ```env
   # Control ports
   FRONTEND_PORT=80
   BACKEND_PORT=8080

   # Disable debug log verbosity in production
   LOG_LEVEL=info

   # CRITICAL: Define the exact domain hosting the UI
   ALLOWED_ORIGIN=https://swazz.yourdomain.com

   ```
   Private subnets are blocked by default; there is no environment variable that
   widens this. Scanning internal ranges is opted into per scan via
   `--allow-private-ips=true` or `security.allow_private_ips` in the scan config.
3. **Build and Run**:
   ```bash
   docker compose -f compose.yml up -d --build
   ```

---

## 4. Security Hardening Checklist

When deploying Swazz to production, ensure all of the following controls are strictly verified:

| Check | Control | Risk Addressed | Implementation Detail |
| :--- | :--- | :--- | :--- |
| 🛡️ | **Disable Private IP Fuzzing** | Server-Side Request Forgery (SSRF) | Blocked by default. Keep `security.allow_private_ips` unset/false in scan configs, and never start the runner agent with `--allow-private-networks` or `SWAZZ_DEV=1`, both of which lift the restriction for every job (`--dangerous-no-container` only skips the container check). Pass `--trusted-proxy` only to a runner one user has: every job on it may send requests through the trusted proxy. |
| 🔑 | **Pin Docker Image Tags** | Supply Chain Compromise | In Dockerfiles and Compose configurations, use specific SHA-256 hashes instead of `latest` or mutable version tags. |
| 🌐 | **Restrict CORS Headers** | Cross-Origin Data Leakage | Set `ALLOWED_ORIGIN` (compose) or `ALLOWED_ORIGINS` (Workers) to the exact URL of your frontend dashboard. Never use `*`. |
| 🤖 | **Enable Turnstile CAPTCHA** | Brute-force & Bot registrations | Set `TURNSTILE_SITE_KEY` and `TURNSTILE_SECRET` variables to enable Captcha verification during registration/login. Verification is skipped whenever `TURNSTILE_SECRET` is unset, so confirm the exact name. |
| 🔒 | **Enforce HTTPS / SSL** | MitM & Token theft | Use a reverse proxy (e.g., Traefik, Nginx) in front of compose deployments to manage SSL termination via Let's Encrypt. |
| 👮 | **Agent Isolation** | Host system compromise | Run target fuzzing runners inside stateless, isolated docker containers or scratch VMs with no connection to the agent's internal subnet. |
| ♻️ | **Recycle Runners When Idle** | State of past scans carrying over | Start shared runners with `--recycle-when-idle` (or `SWAZZ_RECYCLE_WHEN_IDLE=true`) under a restart policy (`docker run --restart unless-stopped`, a Kubernetes Deployment). Once no scan runs and every result was delivered (at most 2 minutes of waiting), the agent exits with code 0 and is restarted as a clean process: no global stores, caches, memory or temporary files of one scan reach the next. A scan dispatched while it waits cancels the recycle. Without a restart policy the runner stays down. |
