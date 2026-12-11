# Self-Hosting Guide

Run your own private `vitabridge-server` instance in a few minutes using prebuilt multi-arch images (`linux/amd64`, `linux/arm64`) from GitHub Container Registry.

> **Security baseline**: `vitabridge-server` uses HTTPS in transit and optional **AES-256-GCM** encryption at rest (`DATA_ENCRYPTION_KEY`). It is **not end-to-end encrypted (E2EE)** because the server decrypts payloads in memory to compute date-range aggregations.

---

## 1. Choose Your Ingress Mode

| Mode | Compose Command | Open Ports / Public IP Needed? | Web Dashboard (`vitabridge.org/dashboard/`) | Best For |
| --- | --- | --- | --- | --- |
| **Cloudflare Tunnel** | `compose.selfhost.yml` + `compose.cloudflared.yml` | No (outbound only) | Works everywhere | Home NAS, mini-PC, Raspberry Pi, behind CGNAT |
| **Caddy v2 (Auto HTTPS)** | `compose.selfhost.yml` + `compose.caddy.yml` | Yes (`80/tcp`, `443/tcp`, `443/udp`) | Works everywhere | Linux VPS with a domain pointed at its IP |
| **Tailscale Serve / Funnel** | `compose.selfhost.yml` + host `tailscale` | Serve: No · Funnel: No | Funnel: Yes · Serve: see PNA note below | Existing Tailscale tailnet users |
| **Host Nginx + Certbot** | `compose.selfhost.yml` (or root `docker-compose.yml`) | Yes (`80/tcp`, `443/tcp`) | Works everywhere | Servers already running Nginx |

> [!CAUTION]
> **Never bind port `8000` to `0.0.0.0`.** `deploy/compose.selfhost.yml` binds `127.0.0.1:8000:8000` intentionally. Uvicorn runs with `--proxy-headers --forwarded-allow-ips=*`, so exposing port `8000` directly lets attackers spoof `X-Forwarded-Proto: https` and client IPs.

---

## 2. Five-Minute Quick Start

Prerequisites: Docker Engine with the Compose plugin (`docker compose`), `git`, and a domain (or Tailscale `*.ts.net` hostname).

```bash
git clone https://github.com/Loo1015/vitabridge-server.git
cd vitabridge-server

# Generates .env with chmod 600, random 64-hex JWT_SECRET & DATA_ENCRYPTION_KEY,
# no-mail anonymous auth, and a personal VB-... INVITE_CODE.
./scripts/init-selfhost.sh
```

If you hit `Permission denied` (or are running on Windows/WSL), run `chmod +x scripts/init-selfhost.sh` or `bash scripts/init-selfhost.sh`.

Or run non-interactively:

```bash
./scripts/init-selfhost.sh --mode caddy --domain vb.example.com --non-interactive
```

### Start by Mode

#### Option A: Cloudflare Tunnel (no open ports)

1. In Cloudflare Zero Trust → **Networks → Tunnels**, create a tunnel and copy its token into `.env` as `CLOUDFLARE_TUNNEL_TOKEN=...`.
2. Add a public hostname route pointing your domain (e.g. `vb.example.com`) to `http://vitabridge-server:8000`.
3. **Required**: in Cloudflare Dashboard → **SSL/TLS → Edge Certificates**, enable **Always Use HTTPS** (otherwise plain `http://` traffic reaches the backend with `X-Forwarded-Proto: http`).
4. Start the stack:

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.cloudflared.yml up -d
```

#### Option B: Caddy v2 (automatic Let's Encrypt HTTPS)

Ensure DNS `A`/`AAAA` records for `VITABRIDGE_DOMAIN` point to your VPS and ports `80/tcp`, `443/tcp`, `443/udp` are open:

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.caddy.yml up -d
```

[`deploy/Caddyfile`](../deploy/Caddyfile) enables HSTS, strips all query strings from access logs, masks IPs (`/24` IPv4, `/48` IPv6), removes `Authorization` / `Cookie` / `Referer` from logs, strips `Authorization` on `/v1/diagnostics/reports*`, and sets `X-Real-IP` to `{remote_host}`.

#### Option C: Tailscale Serve or Funnel

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml up -d

# Private tailnet HTTPS only (recommended for personal phone + local MCP):
tailscale serve --bg 8000

# Or expose publicly over HTTPS:
tailscale funnel --bg 8000
```

> [!NOTE]
> **Browser PNA limitation with `tailscale serve`**: `tailscale serve` resolves to a private CGNAT IP (`100.64.0.0/10`). The VitaBridge Android app and local MCP clients work directly, but opening `https://vitabridge.org/dashboard/` in modern Chromium-based browsers may be blocked by Private Network Access (PNA) checks. Use **Cloudflare Tunnel**, **Caddy**, or **`tailscale funnel`** if you want to connect from `https://vitabridge.org/dashboard/`.

#### Option D: Existing Host Nginx

Start the container on `127.0.0.1:8000`:

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml up -d
```

Then install [`nginx.conf.example`](../nginx.conf.example) with Certbot as shown in the [README](../README.md#manual-source-build--host-nginx).

---

## 3. Verify & Connect the App

```bash
curl -sS http://127.0.0.1:8000/healthz
curl -sS https://vb.example.com/healthz
```

Expected output:

```json
{"status":"ok","version":"0.1.0","encryption_enabled":true,"retention_days":30,"backfill_retention_days":7}
```

In the **VitaBridge Android app**:

1. Open **Settings → Export & push → Advanced: self-hosted server** (also available in **Cloud account** and the sign-in screen).
2. Enter `https://vb.example.com` and register with the `INVITE_CODE` printed by `init-selfhost.sh` (stored in `.env`).
3. **Save your `account_id` and `recovery_code` immediately**: the personal self-host preset disables email (`AUTH_ALLOW_EMAIL=false`, `AUTH_ALLOW_ANONYMOUS=true`), so there is no email password reset.

---

## 4. Optional Features & Multi-User Setup

- **Maintainer dashboard (`/admin`)**: pass `--with-admin` to `init-selfhost.sh` (or set a >= 32-character random `ADMIN_SECRET` in `.env` and recreate the container). Open `https://vb.example.com/admin` and sign in with username `admin` and your `ADMIN_SECRET` (HTTP requests return `404`).
- **Email verification (multi-user)**: set `AUTH_ALLOW_EMAIL=true`, `AUTH_ALLOW_ANONYMOUS=false`, `MAIL_PROVIDER=smtp` (or `resend`), `MAIL_FROM`, and the corresponding SMTP/Resend credentials from [`.env.example`](../.env.example).
- **`MCP_ALLOWED_HOSTS`**: leave empty unless you specifically need MCP SDK DNS rebinding protection. When non-empty, the MCP SDK enables host validation with `allowed_origins=[]`, which rejects browser/WebView MCP clients sending an `Origin` header (`403`) and requires exact `Host` header matches (including port or `:*`).

---

## 5. Backups & Upgrades

### What to Back Up

- **Back up `.env` (especially `DATA_ENCRYPTION_KEY`)**. Your phone's local database is the sole source of truth for health data, while `vitabridge-server` is a 30-day rolling hot cache. If you lose or rotate `DATA_ENCRYPTION_KEY`, existing encrypted rows in SQLite cannot be decrypted (`payload_decryption_error`); to recover, wipe the server cache and re-sync from your phone.
- **SQLite WAL backup**: SQLite runs in WAL mode (`vitabridge.db`, `-wal`, `-shm`). Never copy `vitabridge.db` directly while the container is running—stop the container first, or run an online SQLite backup:

```bash
# Stop-and-copy or use sqlite3 .backup inside a running/consistent volume:
docker compose --env-file .env -f deploy/compose.selfhost.yml stop vitabridge-server
docker run --rm -v vitabridge_vitabridge_data:/data -v "$PWD":/backup alpine \
  tar czf /backup/vitabridge-data.tar.gz -C /data .
docker compose --env-file .env -f deploy/compose.selfhost.yml start vitabridge-server
```

### Upgrading to a New Image

Include the same `-f` overlays you used when starting:

```bash
docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.caddy.yml pull
docker compose --env-file .env -f deploy/compose.selfhost.yml -f deploy/compose.caddy.yml up -d
```

> [!NOTE]
> **For maintainers / forks**: personal GitHub accounts may create new GHCR packages as Private by default. Ensure the package visibility on GitHub Packages is set to **Public** so unauthenticated `docker compose pull` does not fail with `403 denied`.

### Existing VPS Using Root `docker-compose.yml`

If your VPS already runs from root [`docker-compose.yml`](../docker-compose.yml) with `./data:/app/data`, keep updating with:

```bash
git pull --ff-only && docker compose up -d --build
```

The container image pins `vitabridge` to UID/GID `999:999` and only changes ownership on `/app/data`, matching existing `./data` bind mounts.

---

## 6. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Startup error: `INVITE_CODE must not use a template placeholder` | `.env` still has `replace-with-*` | Run `./scripts/init-selfhost.sh` or replace `INVITE_CODE`, `JWT_SECRET`, and `DATA_ENCRYPTION_KEY` |
| Startup error: `MAIL_PROVIDER=console is not allowed in production` | `AUTH_ALLOW_EMAIL=true` with default `MAIL_PROVIDER=console` | Set `AUTH_ALLOW_EMAIL=false` + `AUTH_ALLOW_ANONYMOUS=true`, or configure `smtp` / `resend` |
| `docker compose` complains `deploy/.env: no such file` | Ran `compose.selfhost.yml` without `.env` at repo root | Run from repo root after `./scripts/init-selfhost.sh`, or set `VITABRIDGE_ENV_FILE=.env` if `deploy/` was copied standalone |
| `vitabridge.org/dashboard/` fails to connect | Missing `CORS_ALLOW_ORIGINS=https://vitabridge.org`, or using private `tailscale serve` in Chromium (PNA) | Check `CORS_ALLOW_ORIGINS` in `.env`, or switch from `tailscale serve` to Funnel / Caddy / Cloudflare Tunnel |
| `/admin` returns `404` | `ADMIN_SECRET` is empty or request reached FastAPI over plain HTTP | Set `ADMIN_SECRET` (>= 32 chars) and verify HTTPS + `X-Forwarded-Proto: https` (enable Cloudflare Always Use HTTPS) |
| `payload_decryption_error` (HTTP 500) | `DATA_ENCRYPTION_KEY` changed or lost | Restore the original key in `.env`, or clear cloud data (`DELETE /v1/account/data` / wipe volume) and re-sync from phone |
