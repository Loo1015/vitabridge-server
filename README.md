# vitabridge-server

Open-source, anonymous, rolling hot-cache backend for **VitaBridge**. It accepts structured, privacy-filtered health updates over HTTPS from the Android app and exposes strictly read-only **REST APIs (`/v1/health/*`)** plus a stateless **remote MCP endpoint (`/mcp`)** for personal AI assistants.

## Honest Security & Privacy Model

> **This server is NOT end-to-end encrypted (E2EE).**

- **Transport encryption**: Mandatory HTTPS (TLS) in production via Nginx reverse proxy (`nginx.conf.example` + Let's Encrypt / Certbot).
- **Optional database encryption at rest (True 1A)**: When `DATA_ENCRYPTION_KEY` (32-byte AES-256 key) is configured, every `payload_json` column in `health_records`, `health_events`, and `device_snapshots` is encrypted with **AES-256-GCM** (`enc:v1:` prefix, random 96-bit nonce, AAD bound to `account_id:record_type`). SQLite tables contain **zero plaintext numeric health columns** (only index & TTL metadata: `account_id`, `record_type`, `record_key`, `local_date`, `recorded_at`, `expires_at`). To perform SQL-range queries and aggregation, the server holds `DATA_ENCRYPTION_KEY` in memory and decrypts records briefly while answering a request.
  - Plaintext rows (created in dev with an empty key) and `enc:v1:` rows coexist seamlessly on read.
  - Because the server holds the decryption key, static encryption protects against offline SQLite file leaks, **not** against a compromised live VPS or the server operator. Users requiring zero third-party trust should self-host with Docker or use VitaBridge's offline Local Folder (JSONL) export / self-hosted Webhook.
- **30-day rolling hot cache (NOT a backup)**: Your phone's local database is the **sole source of truth**. Live syncs expire after `RETENTION_DAYS` (default `30` days); on-demand historical backfills (`90d` / `1y` / `all`) expire after `BACKFILL_RETENTION_DAYS` (default `7` days). Purge runs strictly by `expires_at < now`, never by `recorded_at`. The server does not back up health databases.
- **Anonymous minimal accounts**: No email, phone number, or real name is collected. Registration issues a random `account_id` + high-entropy `recovery_code` (stored only as an Argon2id hash).
- **Strict read/write token separation**:
  - Mobile sync uses short-lived JWT `access_token` (`scope=sync`) + rotating `refresh_token`.
  - AI assistants receive only a read-only `vb_mcp_xxx` token (stored as SHA-256 hash), rejected (`403`) on write/account routes, rotatable at any time.
- **Blacklist enforced on both phone and server**: GPS `route` coordinates, raw minute/second sensor arrays (`samples`, `hr_series`, `speed_samples`, `deltas`), raw Bluetooth MAC addresses, avatars, phone numbers, and notification bodies are stripped before upload and stripped recursively again on ingest.
- **No body / token logging**: Uvicorn runs with `--no-access-log`, exception handlers never log request bodies or tokens, and `nginx.conf.example` logs only `$uri` (never `$request` / `$request_uri`), masks IPs (`/24` & `/48`), and omits `Authorization` and `Cookie` headers.

## Quick Start (Docker Compose)

```bash
cp .env.example .env
# Generate JWT_SECRET and DATA_ENCRYPTION_KEY:
python3 -c "import secrets; print('JWT_SECRET=' + secrets.token_urlsafe(48))"
python3 -c "import secrets; print('DATA_ENCRYPTION_KEY=' + secrets.token_hex(32))"
# Edit .env with PUBLIC_BASE_URL=https://api.your-domain.com (and optional INVITE_CODE)

docker compose up -d --build
```

### Reverse Proxy & HTTPS (Nginx + Certbot on Ubuntu/Debian)

```bash
# 1. Install Nginx and Certbot
sudo apt update && sudo apt install -y nginx certbot python3-certbot-nginx
sudo mkdir -p /var/www/certbot

# 2. Issue initial TLS certificate (replace api.your-domain.com; make sure ports 80/443 are open)
sudo certbot certonly --standalone --pre-hook "systemctl stop nginx" --post-hook "systemctl start nginx" -d api.your-domain.com

# 3. Install privacy-hardened Nginx config and replace placeholder domain
sudo cp nginx.conf.example /etc/nginx/sites-available/vitabridge.conf
sudo sed -i 's/api\.example\.com/api.your-domain.com/g' /etc/nginx/sites-available/vitabridge.conf
sudo ln -sf /etc/nginx/sites-available/vitabridge.conf /etc/nginx/sites-enabled/vitabridge.conf
sudo nginx -t && sudo systemctl reload nginx

# 4. Verify auto-renewal dry run (switches renewal to webroot or standalone seamlessly)
sudo certbot renew --dry-run
```

> Tip: After the first certificate is active, you can switch Certbot renewal to zero-downtime webroot mode by running `sudo certbot certonly --webroot -w /var/www/certbot -d api.your-domain.com --deploy-hook "systemctl reload nginx"` (the port-80 block in `nginx.conf.example` already serves `/.well-known/acme-challenge/`).

## Local Development

```bash
uv run uvicorn app.main:get_app --factory --reload --port 8000
uv run pytest -q
```

## API Overview

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /healthz` | Public | Liveness & retention/encryption flags |
| `GET /v1/health/guide` | Public | Self-describing Markdown/JSON guide (`?format=json`) for AI assistants |
| `POST /v1/auth/register` | Public (+ optional `INVITE_CODE`) | Create anonymous account + recovery code + initial `vb_mcp_xxx` |
| `POST /v1/auth/login` | Public | Restore session via `account_id` + `recovery_code` |
| `POST /v1/auth/refresh` | Public | Rotate `refresh_token` and issue fresh `access_token` |
| `POST /v1/auth/logout` | Sync JWT | Revoke refresh token(s) |
| `GET /v1/mcp/credentials` | Sync JWT | Inspect masked MCP token prefix, quota, and `available_from` |
| `POST /v1/mcp/credentials/rotate` | Sync JWT | Revoke old `vb_mcp_xxx` and issue a new read-only token |
| `DELETE /v1/account/data` | Sync JWT | Delete all cached health records, events, and device snapshots |
| `DELETE /v1/account` | Sync JWT | Physically delete account and cascade-delete all data & tokens |
| `POST /v1/ingest` | Sync JWT | Gzip-capable atomic batch UPSERT (`<= 500` items, `<= 1 MiB`, `50,000` active cap) |
| `GET /v1/health/overview` | `vb_mcp_xxx` | Rolling overview (`granularity=auto\|day\|week\|month`) |
| `GET /v1/health/sleep` | `vb_mcp_xxx` | Sleep sessions & stage breakdown / trends |
| `GET /v1/health/body-composition` | `vb_mcp_xxx` | Weigh-ins, calibrated body fat %, BMI, lean mass & deltas |
| `GET /v1/health/workouts` | `vb_mcp_xxx` | Structured workouts & HR zones (never GPS routes) |
| `GET /v1/health/vitals` | `vb_mcp_xxx` | Single-metric trend series |
| `GET /v1/health/events` | `vb_mcp_xxx` | Live event cursor feed (24h cap on missing/expired cursor) |
| `GET /v1/health/devices` | `vb_mcp_xxx` | Latest paired device snapshots |
| `POST /mcp` | `vb_mcp_xxx` | Stateless Streamable HTTP remote MCP (7 read-only tools) |
