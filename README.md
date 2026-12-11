<h1 align="center">vitabridge-server</h1>

<p align="center">
  <strong>Open-source companion backend for <a href="https://github.com/Loo1015/VitaBridge">VitaBridge</a>: rolling hot cache · remote MCP Server · read-only REST API · programmable Web Dashboard API</strong><br/>
  Receives structured health updates over HTTPS from the Android app and serves strictly read-only health queries and programmable dashboard endpoints to personal AI assistants and static web frontends
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-0EA5E9.svg?style=flat-square" alt="License: MIT" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.12%2B-0284C7.svg?style=flat-square" alt="Python 3.12+" /></a>
  <a href="#mcp-tools--api-reference"><img src="https://img.shields.io/badge/MCP_Server-9_Tools-0284C7.svg?style=flat-square" alt="MCP Server: 9 Tools" /></a>
  <a href="#security--privacy-model"><img src="https://img.shields.io/badge/Storage-SQLite_WAL_%C2%B7_AES--256--GCM-16A34A.svg?style=flat-square" alt="Storage: SQLite WAL · AES-256-GCM" /></a>
  <a href="https://github.com/Loo1015/VitaBridge"><img src="https://img.shields.io/badge/Companion-VitaBridge_v0.1.0-475569.svg?style=flat-square" alt="Companion: VitaBridge v0.1.0" /></a>
</p>

<div align="center">

[![M8ven Score](https://m8ven.ai/badge/mcp/loo1015-vitabridge-server-gectp2?v=d3b36592279aa50aa902ebc11b908e8a)](https://m8ven.ai/mcp/loo1015-vitabridge-server-gectp2?s=readme)

</div>

<p align="center">
  <strong>English</strong> &nbsp;|&nbsp; <a href="README_ZH.md">简体中文</a>
</p>

<p align="center">
  <a href="https://vitabridge.org/en/">Website</a> &nbsp;·&nbsp;
  <a href="#quick-start-5-minute-self-hosting">Quick Start</a> &nbsp;·&nbsp;
  <a href="#connect-app--ai-assistants">Connect AI</a> &nbsp;·&nbsp;
  <a href="#mcp-tools--api-reference">API Reference</a> &nbsp;·&nbsp;
  <a href="#programmable-web-dashboard-api-v1dashboard">Dashboard API</a> &nbsp;·&nbsp;
  <a href="#security--privacy-model">Security &amp; Privacy</a> &nbsp;·&nbsp;
  <a href="https://vitabridge.org/en/legal/privacy/">Privacy Policy</a> &nbsp;·&nbsp;
  <a href="#local-development">Development</a> &nbsp;·&nbsp;
  <a href="#contributing">Contributing</a>
</p>

> **中文简介：**[VitaBridge](https://github.com/Loo1015/VitaBridge) 配套开源热缓存后端（FastAPI + SQLite WAL + Docker + Nginx），提供无状态远程 **MCP Server（`/mcp`，9 个只读工具）** 与只读 **REST API（`/v1/health/*`）**，支持可选 AES-256-GCM 静态加密。只想直接用 App？官方节点 `https://api.vitabridge.org` 已内置。**[阅读完整中文文档 →](README_ZH.md)**

> [!TIP]
> **Just want to connect your phone to an AI assistant without hosting a server?** The official public node **`https://api.vitabridge.org`** is already built into the [VitaBridge](https://github.com/Loo1015/VitaBridge) Android app. This repository is for **self-hosting**, **security auditing**, and **API development**.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/readme/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/readme/architecture-light.svg" />
    <img src="assets/readme/architecture-light.svg" alt="vitabridge-server data flow: VitaBridge Android app posts gzip batches to /v1/ingest with a Sync JWT → Nginx TLS reverse proxy and ingest filter → optional AES-256-GCM encryption and SQLite WAL 30-day rolling cache → AI assistants query /mcp (9 tools) and /v1/health/* REST API with read-only vb_mcp_* keys" width="100%" />
  </picture>
</p>

---

## Highlights

- 🔌 **Remote MCP + Read-Only REST** — Stateless Streamable HTTP `/mcp` (9 read-only tools) and `/v1/health/*` share the same query layer, plus a public self-describing `/v1/health/guide` endpoint (Markdown or `?format=json`)
- 📊 **CORS-Ready Programmable Web Dashboard API** — Built-in configurable `CORSMiddleware` (`CORS_ALLOW_ORIGINS`, defaulting to `https://vitabridge.org` in production) and `/v1/dashboard/*` endpoints power static frontends directly; AI agents with opt-in `can_write_dashboard=true` can pin insight cards and update dashboard targets/layout
- 🔑 **Strict Read/Write Separation & Scoped Keys** — Mobile sync uses short-lived JWTs (`scope=sync`, 60 min) + rotating refresh tokens; AI assistants default to strictly read-only `vb_mcp_*` keys (health ingest and account mutations always return `403`, and `can_write_dashboard` defaults to `false`), up to **10 labeled keys** per account that can be scoped or revoked independently
- ⏳ **30-Day Rolling Hot Cache (Not a Backup)** — Your phone's local database is the sole source of truth; live syncs expire after **30 days** and on-demand historical backfills after **7 days**, purged by `expires_at` (backfills never shorten existing 30-day records or emit events)
- 🔐 **Optional Encryption at Rest & No Plaintext Emails** — Setting `DATA_ENCRYPTION_KEY` encrypts health payloads and emails with AES-256-GCM; SQLite stores zero plaintext numeric health columns, and email lookups use HMAC-SHA256 hashes
- 🐳 **Single Lightweight Container** — FastAPI + SQLite WAL with prebuilt multi-arch GHCR images (`linux/amd64`, `linux/arm64`) and no external database; binds `127.0.0.1:8000` only and runs as an unprivileged user on a read-only filesystem (`512 MB` RAM / `1.0` CPU limit)

---

## Quick Start (5-Minute Self-Hosting)

> Requirements: Docker Engine with the Compose plugin (`docker compose`), `git`, and a domain (or Tailscale `*.ts.net` hostname). Full details and troubleshooting live in **[`docs/SELF_HOSTING.md`](docs/SELF_HOSTING.md)**.

### 1. Generate `.env` and Secrets

```bash
git clone https://github.com/Loo1015/vitabridge-server.git
cd vitabridge-server

# Generates .env (chmod 600) with random 64-hex JWT_SECRET & DATA_ENCRYPTION_KEY,
# personal no-mail auth (AUTH_ALLOW_ANONYMOUS=true), and a VB-... INVITE_CODE.
./scripts/init-selfhost.sh
```

Or run non-interactively (modes: `tunnel`, `caddy`, `tailscale`, `proxy`):

```bash
./scripts/init-selfhost.sh --mode caddy --domain vb.example.com --non-interactive
```

### 2. Start with Your Preferred Ingress

- **Cloudflare Tunnel (no open ports — NAS / behind CGNAT)** — add `CLOUDFLARE_TUNNEL_TOKEN` in `.env`, point the tunnel hostname to `http://vitabridge-server:8000`, and enable **Always Use HTTPS** in Cloudflare:

  ```bash
  docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.cloudflared.yml up -d
  ```

- **Caddy v2 (automatic HTTPS — Linux VPS with ports 80/443)**:

  ```bash
  docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.caddy.yml up -d
  ```

- **Tailscale Serve / Funnel**:

  ```bash
  docker compose --env-file .env -f deploy/compose.selfhost.yml up -d
  tailscale serve --bg 8000   # private tailnet only, or `tailscale funnel --bg 8000` for public HTTPS
  ```

- **Existing host Nginx**: start `compose.selfhost.yml` and follow the host Nginx steps below.

Verify health:

```bash
curl -sS http://127.0.0.1:8000/healthz
```

Expected response:

```json
{"status":"ok","version":"0.1.0","encryption_enabled":true,"retention_days":30,"backfill_retention_days":7}
```

### Manual Source Build & Host Nginx

For multi-user email OTP setups, building directly from source (`docker-compose.yml` with `./data:/app/data`), or terminating TLS with host Nginx:

<details>
<summary><strong>Manual <code>.env</code> setup, source build &amp; <code>nginx.conf.example</code> instructions</strong></summary>

1. Copy `.env.example` (multi-user email) or `.env.selfhost.example` (personal no-mail) to `.env`, set `PUBLIC_BASE_URL`, and generate secrets:

   ```bash
   cp .env.example .env
   python3 -c "import secrets; print('JWT_SECRET=' + secrets.token_hex(32))"
   python3 -c "import secrets; print('DATA_ENCRYPTION_KEY=' + secrets.token_hex(32))"
   ```

   Pick **one** authentication mode (in `APP_ENV=production`, keeping `AUTH_ALLOW_EMAIL=true` with `MAIL_PROVIDER=console` exits on startup validation):

   - **Personal no-mail**: `AUTH_ALLOW_EMAIL=false`, `AUTH_ALLOW_ANONYMOUS=true`, and a non-placeholder `INVITE_CODE`.
   - **Multi-user email OTP + password**: `AUTH_ALLOW_EMAIL=true`, `AUTH_ALLOW_ANONYMOUS=false`, `MAIL_PROVIDER=smtp` (or `resend`), `MAIL_FROM`, plus SMTP (`SMTP_HOST` / `SMTP_USERNAME` / `SMTP_PASSWORD`) or `RESEND_API_KEY`.

2. Build and start from source:

   ```bash
   docker compose up -d --build
   curl -sS http://127.0.0.1:8000/healthz
   ```

3. Install [`nginx.conf.example`](nginx.conf.example) + Certbot on Ubuntu/Debian (TLS 1.2/1.3, `$uri`-only logs, IP masking, and edge rate limits):

   ```bash
   sudo apt update && sudo apt install -y nginx certbot python3-certbot-nginx
   sudo mkdir -p /var/www/certbot
   sudo certbot certonly --standalone \
     --pre-hook "systemctl stop nginx" \
     --post-hook "systemctl start nginx" \
     -d api.your-domain.com
   sudo cp nginx.conf.example /etc/nginx/sites-available/vitabridge.conf
   sudo sed -i 's/api\.example\.com/api.your-domain.com/g' /etc/nginx/sites-available/vitabridge.conf
   sudo ln -sf /etc/nginx/sites-available/vitabridge.conf /etc/nginx/sites-enabled/vitabridge.conf
   sudo nginx -t && sudo systemctl reload nginx
   sudo certbot renew --dry-run
   ```

   Once the initial certificate is active, switch renewal to zero-downtime webroot mode with `sudo certbot certonly --webroot -w /var/www/certbot -d api.your-domain.com --deploy-hook "systemctl reload nginx"`.

</details>

> [!WARNING]
> **Keep `DATA_ENCRYPTION_KEY` safe**: rotating or losing it prevents decrypting existing encrypted cache rows (`payload_decryption_error`). Your phone's local database is unaffected—clear cloud cache and re-sync to recover.

<details>
<summary><strong>Key environment variables (full docs in <code>.env.example</code>)</strong></summary>

| Area | Variable | Default | Notes |
| --- | --- | --- | --- |
| Service | `PUBLIC_BASE_URL` | `http://127.0.0.1:8000` | Public HTTPS URL shown in `/v1/health/guide` |
| Auth | `JWT_SECRET` | — | Required in production (`>= 32` random chars) |
| Crypto | `DATA_ENCRYPTION_KEY` | empty | 32-byte AES-256 key (64-char hex or base64); empty stores plain JSON (plain & encrypted rows coexist on read) |
| Auth | `AUTH_ALLOW_EMAIL` / `AUTH_ALLOW_ANONYMOUS` | `true` / `false` | At least one must be `true` |
| Auth | `INVITE_CODE` | empty | Optional invite gate for registration |
| Mail | `MAIL_PROVIDER` / `MAIL_FROM` | `console` / — | `smtp` / `resend` / `console` (`console` is blocked in production when email auth is enabled) |
| Abuse | `EMAIL_CODE_GLOBAL_MAX_PER_DAY` | `500` | Persistent UTC daily OTP circuit breaker (`0` disables); set slightly below your provider's daily cap |
| Abuse & caps | `MAX_TOTAL_ACCOUNTS` / `MAX_DAILY_NEW_ACCOUNTS` / `INGEST_RATE_LIMIT_PER_HOUR` / `MAX_STORAGE_BYTES_PER_ACCOUNT` | `300` / `50` / `60` / `20 MiB` | Beta capacity caps (with `/v1/auth/waitlist`), hourly ingest rate limit & per-account storage cap (`0` = unlimited) |
| Abuse | `EMAIL_BLOCKED_DOMAINS` | empty | Comma-separated blocked email domains (e.g. disposable mail hosts) |
| Cache | `RETENTION_DAYS` / `BACKFILL_RETENTION_DAYS` | `30` / `7` | Rolling expiry in days (global sweep runs every `PURGE_INTERVAL_MINUTES=60` min) |
| Quotas | `MAX_INGEST_BYTES` / `MAX_INGEST_ITEMS` | `1048576` / `500` | Per-batch byte cap (both compressed & decompressed) and item cap |
| Quotas | `MAX_RECORDS_PER_ACCOUNT` / `MAX_MCP_TOKENS_PER_ACCOUNT` | `50000` / `10` | Unexpired record limit & active read-only key limit per account |
| MCP | `ALLOW_QUERY_TOKEN` | `false` | Enable `?token=` only for MCP clients that cannot send headers (keep query strings out of proxy logs) |
| MCP | `MCP_ALLOWED_HOSTS` | empty | Comma-separated Host allowlist; enables MCP SDK DNS rebinding protection when set |
| Demo | `DEMO_MCP_TOKEN` / `DEMO_RATE_LIMIT_PER_MINUTE` / `DEMO_GLOBAL_RATE_LIMIT_PER_MINUTE` | empty / `30` / `300` | Optional public read-only `vb_mcp_demo_*` key serving an isolated daily-refreshed in-memory synthetic dataset (disabled when blank) |

</details>

---

## Device diagnostics and maintenance

The app can submit structured diagnostics over HTTPS to `POST /v1/diagnostics/reports` without an account. Send uncompressed JSON up to 32 KiB and reuse the same `report_id` on retry. The first submission keeps its original content and 30-day expiry. The application allows six requests per IP per minute and 60 total per minute per process. The supplied Nginx config also limits traffic at the proxy.

The maintainer dashboard is disabled by default. Set a separate random `ADMIN_SECRET` in the server's `.env` (see `.env.example`), recreate the container, and open `/admin` on your HTTPS host. Use browser HTTP Basic sign-in with username `admin` and the configured secret as the password. The dashboard shows aggregate account, sync, and anonymized storage metrics, lets you toggle cloud maintenance mode or update registration caps live without restarting, displays the waitlist (with CSV export at `/admin/waitlist.csv`), and provides the diagnostic report inbox at `/admin/reports`. When `DATA_ENCRYPTION_KEY` is configured, report descriptions, waitlist emails, and event details are encrypted at rest.

---

## Connect App & AI Assistants

### 1. Point VitaBridge App to Your Server

Open the app → **Settings → Export & push** → **Advanced: self-hosted server** (also available inside **Cloud account** and the sign-in screen) → enter `https://api.your-domain.com`, then sign up or sign in. The app automatically uploads your recent 30-day summaries and gives you a read-only `vb_mcp_*` key plus a one-sentence setup prompt.

### 2. Remote MCP Client Configuration (Streamable HTTP)

Works with Claude Code, Cursor, and other MCP clients supporting Streamable HTTP + Bearer auth (uses stateless JSON responses without long-lived SSE; exact `/mcp` requests rewrite internally to avoid `307` redirects):

```json
{
  "mcpServers": {
    "vitabridge": {
      "type": "http",
      "url": "https://api.your-domain.com/mcp",
      "headers": {
        "Authorization": "Bearer vb_mcp_your_read_only_key"
      }
    }
  }
}
```

### 3. Quick REST Connectivity Check

```bash
# Public self-describing API guide (for agents without native MCP)
curl -sS "https://api.your-domain.com/v1/health/guide"

# Verify read-only key and 7-day overview
curl -sS -H "Authorization: Bearer vb_mcp_your_read_only_key" \
  "https://api.your-domain.com/v1/health/overview?days=7"
```

> Responses include a `meta` object with `available_from`, `truncated`, `cursor_expired`, and `hint`. Check these fields before assuming data is missing for a date range.

### 4. Try with a Public Read-Only Demo Key (Optional)

When a public node enables `DEMO_MCP_TOKEN` (disabled by default for self-hosters), `GET /v1/health/guide` (and `?format=json`) publishes a ready-to-copy `vb_mcp_demo_*` token and MCP client snippet. Demo requests run against an isolated, daily-refreshed in-memory synthetic SQLite snapshot (`PRAGMA query_only=ON`) with zero access to real accounts and strict per-IP / global rate limits (`429 demo_rate_limited`), and all dashboard/ingest/account write routes return `403`.

---

## MCP Tools & API Reference

### Read-Only Health Queries (9 MCP Tools ↔ REST Endpoints)

Every endpoint below (plus `POST /mcp`) requires `Authorization: Bearer vb_mcp_xxx`. Endpoints with `granularity=auto` downsample automatically: `<= 90d` → `day`, `91–365d` → `week`, `> 365d` → `month`.

| REST Endpoint | MCP Tool | Summary & Key Params |
| --- | --- | --- |
| `GET /v1/health/overview` | `get_health_overview` | Steps, distance, calories, active minutes, resting/avg/min/max HR, HRV, SpO2, stress, sleep, weight/body fat, and workout counts (`days=7`, `start_date`, `end_date`, `granularity=auto`) |
| `GET /v1/health/sleep` | `get_sleep_analysis` | Sleep sessions with deep/light/REM/awake minutes, awake count, naps, sleep HR stats; pass `include_stages=true` for per-night stage timelines (`days=14`, `include_naps=true`, `include_stages=false`) |
| `GET /v1/health/body-composition` | `get_body_composition` | Smart-scale weigh-ins: weight, BMI, calibrated/stabilized body fat %, lean mass, muscle/water/bone mass, BMR, and period deltas (`days=30`) |
| `GET /v1/health/workouts` | `get_workouts` | Exercise sessions: category, duration, calories, HR & Z1–Z5 zones, distance/pace, coordinate-free `km_splits`, structured strength exercises (with drop-set parts), opt-in notes, and opt-in simplified routes (`days=14`, `category`, `limit=50`) |
| `GET /v1/health/workouts/{record_key}/series` | `get_workout_series` | High-frequency per-workout curves (`t_sec`, `hr`, `pace_sec_per_km`, `altitude_m`, `cadence_spm`) from the rolling live cache (`max_points=360`, max `3600`) |
| `GET /v1/health/intraday` | `get_intraday_series` | Single-day intraday curve (`metric=hr\|steps\|stress\|spo2`, `resolution=1h\|15m\|5m\|1m`, default `15m`; `1m` returns compact `[minute_offset, value]` pairs skipping nulls) |
| `GET /v1/health/vitals` | `get_vitals` | Single-metric trend series (`metric` required, `days=30`, `granularity=auto`) |
| `GET /v1/health/events` | `get_recent_events` | Live event cursor feed (`scale_weighed`, `morning_wakeup`, `device_synced`, `test_ping`); omitting or passing an expired cursor returns the last 24h only (`cursor`, `since`, `types`, `limit=20`) |
| `GET /v1/health/devices` | `get_devices_status` | Latest paired wearable/scale snapshots (name, type, battery %, state; truncated address hash only, never raw Bluetooth MAC) |

Supported `metric` values for `get_vitals` (21 total): `steps`, `distance`, `active_kcal`, `total_kcal`, `resting_kcal`, `active_minutes`, `resting_hr`, `avg_hr`, `min_hr`, `max_hr`, `hrv`, `spo2`, `stress`, `hydration`, `elevation_gained`, `respiratory_rate`, `vo2_max`, `blood_pressure`, `blood_glucose`, `body_temperature`, `skin_temperature`.

### Programmable Web Dashboard API (`/v1/dashboard/*`)

Powers static Web Dashboards (such as `https://vitabridge.org/dashboard/`) with a single-roundtrip snapshot, lightweight curve queries, and programmable layout/insight controls (rate-limited per account via `DASHBOARD_RATE_LIMIT_PER_MINUTE`). The `dashboard_states` table uses True-1A AES-256-GCM encryption at rest (AAD bound to `{account_id}:dashboard`, zero plaintext numeric columns). Even when a `vb_mcp_*` key is explicitly granted `can_write_dashboard=true`, it can **only** mutate dashboard view settings and pinned insight cards—never underlying health records.

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /v1/dashboard/snapshot` | Account JWT or any `vb_mcp_*` | Single-roundtrip payload combining account quota metadata, dashboard state, overview, sleep, body composition, workouts, intraday curve, devices, and events |
| `GET /v1/dashboard/intraday` | Account JWT or any `vb_mcp_*` | Lightweight single-day intraday curve (`hr`, `steps`, `stress`, `spo2`) without reloading the full snapshot |
| `GET /v1/dashboard/workouts/{record_key}/series` | Account JWT or any `vb_mcp_*` | Lightweight high-frequency per-workout curve for both account JWT and `vb_mcp_*` sessions |
| `GET /v1/dashboard/state` | Account JWT or any `vb_mcp_*` | Read dashboard title, default window, focus metric, widget order, daily targets, status banner, and pinned cards |
| `PATCH /v1/dashboard/state` (`PUT` / `DELETE` also supported) | Account JWT or `vb_mcp_*` with `can_write_dashboard` | Partially update layout, targets, or status banner; `DELETE` resets to defaults |
| `POST /v1/dashboard/pins` | Account JWT or `vb_mcp_*` with `can_write_dashboard` | Idempotently push or update an AI/automation insight card pinned to the dashboard (max 20 pins) |
| `DELETE /v1/dashboard/pins/{pin_id}` (or `DELETE /v1/dashboard/pins`) | Account JWT or `vb_mcp_*` with `can_write_dashboard` | Remove a single pinned insight card or clear all pins |

<details>
<summary><strong>System, auth, API key, ingest &amp; account endpoints (20 remaining HTTP routes)</strong></summary>

| Group | Method &amp; Path | Auth | Purpose |
| --- | --- | --- | --- |
| System | `GET /healthz` | Public | Liveness, encryption status, and retention windows |
| System | `GET /v1/health/guide` | Public | Self-describing API guide for AI assistants (`?format=markdown\|json`) |
| System | `GET /v1/auth/capabilities` | Public | Advertised auth modes and whether `INVITE_CODE` is required |
| Auth | `POST /v1/auth/email/send-code` | Public | Send 6-digit OTP code for registration or password reset (10-min TTL) |
| Auth | `POST /v1/auth/email/register` | Public | Register with email + OTP + password (optional `INVITE_CODE`) and issue initial `vb_mcp_*` |
| Auth | `POST /v1/auth/email/login` | Public | Sign in with email + password |
| Auth | `POST /v1/auth/email/reset-password` | Public | Reset password with email + OTP |
| Auth | `POST /v1/auth/register` | Public* | Anonymous registration (`account_id` + `recovery_code`, requires `AUTH_ALLOW_ANONYMOUS=true`) |
| Auth | `POST /v1/auth/login` | Public* | Restore anonymous session (requires `AUTH_ALLOW_ANONYMOUS=true`) |
| Auth | `POST /v1/auth/refresh` | Public | Rotate `refresh_token` and issue a new `access_token` |
| Auth | `POST /v1/auth/logout` | Sync JWT | Revoke refresh token(s) |
| Keys | `GET /v1/mcp/tokens` | Sync JWT | List active labeled `vb_mcp_*` keys (masked prefixes, labels, and `can_write_dashboard`) |
| Keys | `POST /v1/mcp/tokens` | Sync JWT | Create an additional labeled `vb_mcp_*` key (optional `can_write_dashboard`, default `false`, shown once) |
| Keys | `PATCH /v1/mcp/tokens/{token_id}` | Sync JWT | Update a key's label or toggle `can_write_dashboard` scope live |
| Keys | `DELETE /v1/mcp/tokens/{token_id}` | Sync JWT | Revoke a single key without disconnecting other agents |
| Keys | `GET /v1/mcp/credentials` | Sync JWT | Inspect masked key summary, quota, and `available_from` |
| Keys | `POST /v1/mcp/credentials/rotate` | Sync JWT | Revoke all existing keys and issue one fresh read-only key |
| Ingest | `POST /v1/ingest` | Sync JWT | Atomic batch UPSERT (`gzip` supported, idempotent by `delivery_id`, `<= 500` items, `<= 1 MiB`, `<= 256 KiB` per record) |
| Account | `DELETE /v1/account/data` | Sync JWT | Delete all cached health records, events, and device snapshots |
| Account | `DELETE /v1/account` | Sync JWT | Permanently delete account and cascade-delete all data and keys |

</details>

---

## Security & Privacy Model

> **This server is NOT end-to-end encrypted (E2EE).**

- **Transport & at-rest encryption**: Production deployments enforce HTTPS (TLS 1.2/1.3) via Caddy, Cloudflare Tunnel, Tailscale, or Nginx. When `DATA_ENCRYPTION_KEY` is set, stored health `payload_json` and email values are encrypted with **AES-256-GCM** (random 96-bit nonce, AAD bound to account and record type). Because the server briefly decrypts payloads in memory to compute date-range aggregations, **encryption at rest protects against offline SQLite file leaks, not against a compromised live VPS or server operator**. For zero third-party trust, self-host with Docker or use the app's offline JSONL export.
- **Ingest filtering & opt-in fields**: Identity and communications PII (Bluetooth MAC addresses, real names, phone numbers, emails, avatars, notification bodies, alarms, watchface files) and legacy unstructured GPS/sensor keys (`route`, `coordinates`, `lat`/`lng`, `samples`, `hr_series`, `speed_samples`, `deltas`, etc.) are stripped recursively (case-insensitive) on ingest. Only bounded structured fields are accepted: **free-text workout notes** and **simplified `route_points`** (`<= 300` points, trimmed 200 m at each endpoint by the app, allowed only on top-level exercise sessions) are **off by default**. Intraday and high-frequency workout curves live only inside the rolling live cache window.
- **Accounts & credentials**: Passwords use **Argon2id**; read-only `vb_mcp_*` keys are stored as **SHA-256** hashes; emails are never stored in plaintext (only an HMAC-SHA256 unique lookup hash and an encrypted value for masked display).
- **No body or token logging**: Uvicorn runs with `--no-access-log`, exception handlers log only method, path, and exception class name, and both [`nginx.conf.example`](nginx.conf.example) and [`deploy/Caddyfile`](deploy/Caddyfile) strip all query strings from access logs, mask IPs (IPv4 `/24`, IPv6 `/48`), and omit `Authorization`, `Cookie`, and `Referer`.
- **Bounded ingest & full deletion**: `POST /v1/ingest` streams request bodies with strict compressed and decompressed byte caps (anti-zip-bomb), rejecting `NaN`/`Infinity` and overly deep JSON. Users can wipe all cached cloud data or delete their account at any time without affecting local phone data.
- **Privacy Policy**: See [PRIVACY.md](PRIVACY.md) and the full policy at [vitabridge.org/en/legal/privacy/](https://vitabridge.org/en/legal/privacy/).

---

## Local Development

Uses [uv](https://docs.astral.sh/uv/) (Python `>= 3.12`):

```bash
uv sync --group dev
uv run uvicorn app.main:get_app --factory --reload --port 8000

# Run tests and linter
uv run pytest -q
uv run ruff check app tests scripts
```

Local dev defaults to `APP_ENV=development` and `MAIL_PROVIDER=console` (OTP codes print directly to stdout), so no real mailer is needed.

When changing routes or Pydantic request/response models, regenerate the OpenAPI snapshot (CI verifies it with `export_openapi.py --check` and checks `/v1/` compatibility with `oasdiff`):

```bash
uv run python scripts/export_openapi.py
```

---

## Contributing

Issues and PRs are welcome:

- **Helpful areas**: deployment guides and reverse-proxy templates, mail provider integrations, MCP client compatibility fixes, and tests.
- **Keep scope focused**: open an Issue first for large changes or new endpoints; keep `/v1/` backward compatible (add optional fields with defaults or new read-only routes).
- **Before opening a PR**: source lives in `app/` and tests in `tests/`; run `uv run pytest -q` and `uv run ruff check app tests scripts` (plus `export_openapi.py` if routes or schemas changed).

---

## Related & License

- **[VitaBridge](https://github.com/Loo1015/VitaBridge)** — Open-source Android wearable & smart-scale companion app (based on Gadgetbridge, AGPLv3)
- Licensed under the [MIT License](LICENSE).
