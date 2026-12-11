#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/init-selfhost.sh [OPTIONS]

Generate a production .env file for vitabridge-server self-hosting.

Options:
  --mode <mode>        Ingress mode: tunnel | caddy | tailscale | proxy
  --domain <host|url>  Public domain or URL (e.g. vb.example.com or https://vb.example.com)
  --output <path>      Output .env path (default: .env)
  --with-admin         Generate ADMIN_SECRET to enable /admin maintainer dashboard
  --force              Overwrite an existing output file (warns about key rotation)
  --non-interactive    Run without prompts (requires --domain; --mode defaults to tunnel)
  -h, --help           Show this help message
EOF
}

die() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

gen_hex_32() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32 | tr -d '\r\n'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_hex(32))' | tr -d '\r\n'
  elif command -v python >/dev/null 2>&1; then
    python -c 'import secrets; print(secrets.token_hex(32))' | tr -d '\r\n'
  else
    die "Neither openssl nor python3 is available to generate random secrets."
  fi
}

gen_invite_code() {
  local hex
  if command -v openssl >/dev/null 2>&1; then
    hex="$(openssl rand -hex 8 | tr -d '\r\n' | tr '[:lower:]' '[:upper:]')"
  elif command -v python3 >/dev/null 2>&1; then
    hex="$(python3 -c 'import secrets; print(secrets.token_hex(8).upper())' | tr -d '\r\n')"
  elif command -v python >/dev/null 2>&1; then
    hex="$(python -c 'import secrets; print(secrets.token_hex(8).upper())' | tr -d '\r\n')"
  else
    die "Neither openssl nor python3 is available to generate invite code."
  fi
  printf 'VB-%s' "$hex"
}

normalize_mode() {
  local raw
  raw="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  case "$raw" in
    tunnel|caddy|tailscale|proxy)
      printf '%s' "$raw"
      ;;
    *)
      return 1
      ;;
  esac
}

normalize_domain() {
  local raw="$1"
  case "$raw" in
    *$'\n'*|*$'\r'*)
      return 1
      ;;
  esac

  raw="$(printf '%s' "$raw" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  case "$raw" in
    ""|*[[:space:]]*)
      return 1
      ;;
  esac

  local lower
  lower="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')"
  case "$lower" in
    https://*) raw="${raw#????????}" ;;
    http://*)  raw="${raw#???????}" ;;
  esac

  raw="${raw%%/*}"
  raw="${raw%%\?*}"
  raw="${raw%%#*}"
  raw="${raw%.}"

  if [ -z "$raw" ]; then
    return 1
  fi

  if ! printf '%s' "$raw" | grep -Eq '^[A-Za-z0-9._:-]+$'; then
    return 1
  fi

  printf '%s' "$raw" | tr '[:upper:]' '[:lower:]'
}

resolve_abs_path() {
  local target="$1"
  local dir base abs_dir
  dir="$(dirname "$target")"
  base="$(basename "$target")"
  abs_dir="$(cd "$dir" && pwd)"
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "${abs_dir}/${base}"
  else
    printf '%s/%s' "$abs_dir" "$base"
  fi
}

mode=""
domain_input=""
output=".env"
with_admin=0
force=0
non_interactive=0
tunnel_token=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --mode)
      [ "$#" -ge 2 ] || die "--mode requires a value"
      mode="$2"
      shift 2
      ;;
    --domain)
      [ "$#" -ge 2 ] || die "--domain requires a value"
      domain_input="$2"
      shift 2
      ;;
    --output)
      [ "$#" -ge 2 ] || die "--output requires a value"
      output="$2"
      shift 2
      ;;
    --with-admin)
      with_admin=1
      shift
      ;;
    --force)
      force=1
      shift
      ;;
    --non-interactive)
      non_interactive=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option: $1 (use --help for usage)"
      ;;
  esac
done

if [ "$non_interactive" -eq 1 ]; then
  if [ -z "$mode" ]; then
    mode="tunnel"
  fi
  mode="$(normalize_mode "$mode")" || die "Invalid --mode '$mode'. Must be one of: tunnel, caddy, tailscale, proxy."
  [ -n "$domain_input" ] || die "--domain is required with --non-interactive"
else
  if [ -z "$mode" ]; then
    printf 'Select ingress mode:\n'
    printf '  1) tunnel    - Cloudflare Tunnel (recommended for home NAS / no open ports)\n'
    printf '  2) caddy     - Built-in Caddy v2 automatic HTTPS (VPS with ports 80/443)\n'
    printf '  3) tailscale - Tailscale Serve / Funnel (host Tailscale daemon)\n'
    printf '  4) proxy     - Existing host reverse proxy (Nginx / etc.)\n'
    printf 'Choice [1-4, default 1]: '
    read -r choice
    case "${choice:-1}" in
      1|tunnel) mode="tunnel" ;;
      2|caddy) mode="caddy" ;;
      3|tailscale) mode="tailscale" ;;
      4|proxy) mode="proxy" ;;
      *) die "Invalid mode selection: $choice" ;;
    esac
  fi
  mode="$(normalize_mode "$mode")" || die "Invalid --mode '$mode'. Must be one of: tunnel, caddy, tailscale, proxy."

  if [ -z "$domain_input" ]; then
    printf 'Enter your public domain (e.g. vb.example.com): '
    read -r domain_input
  fi

  if [ "$with_admin" -eq 0 ]; then
    printf 'Enable maintainer dashboard at /admin? [y/N]: '
    read -r admin_ans
    case "$(printf '%s' "${admin_ans:-n}" | tr '[:upper:]' '[:lower:]')" in
      y|yes) with_admin=1 ;;
    esac
  fi

  if [ "$mode" = "tunnel" ]; then
    printf 'Cloudflare Tunnel token (optional now, press Enter to fill later): '
    read -r tunnel_token
    tunnel_token="$(printf '%s' "$tunnel_token" | tr -d '\r\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  fi
fi

domain="$(normalize_domain "$domain_input")" || die "Invalid --domain '$domain_input'. Provide a valid hostname without spaces or newlines."

if [ -e "$output" ] && [ "$force" -ne 1 ]; then
  die "Output file '$output' already exists. Pass --force to overwrite."
fi

if [ -e "$output" ] && [ "$force" -eq 1 ]; then
  printf '\nWARNING: Overwriting existing %s.\n' "$output" >&2
  printf 'Rotating DATA_ENCRYPTION_KEY will make previously encrypted cache rows unreadable (payload_decryption_error).\n' >&2
  printf 'Your phone local database is unaffected—either restore the old DATA_ENCRYPTION_KEY or clear cloud cache and re-sync.\n\n' >&2
fi

jwt_secret="$(gen_hex_32)"
data_encryption_key="$(gen_hex_32)"
invite_code="$(gen_invite_code)"
admin_secret=""
if [ "$with_admin" -eq 1 ]; then
  admin_secret="$(gen_hex_32)"
fi

out_dir="$(dirname "$output")"
mkdir -p "$out_dir"

tmp_file=""
cleanup() {
  if [ -n "${tmp_file:-}" ] && [ -f "$tmp_file" ]; then
    rm -f "$tmp_file"
  fi
}
trap cleanup EXIT

tmp_file="$(mktemp "${out_dir}/.vitabridge-env.XXXXXX")"
chmod 600 "$tmp_file"

cat > "$tmp_file" <<EOF
# Generated by scripts/init-selfhost.sh (mode: ${mode})
APP_ENV=production
PUBLIC_BASE_URL=https://${domain}
VITABRIDGE_DOMAIN=${domain}

JWT_SECRET=${jwt_secret}
DATA_ENCRYPTION_KEY=${data_encryption_key}

AUTH_ALLOW_EMAIL=false
AUTH_ALLOW_ANONYMOUS=true
INVITE_CODE=${invite_code}
MAX_TOTAL_ACCOUNTS=5
MAX_DAILY_NEW_ACCOUNTS=5
WAITLIST_ENABLED=false

CORS_ALLOW_ORIGINS=https://vitabridge.org
DASHBOARD_RATE_LIMIT_PER_MINUTE=60
EOF

if [ "$mode" = "tunnel" ]; then
  cat >> "$tmp_file" <<EOF

# Cloudflare Tunnel token (required for deploy/compose.cloudflared.yml)
CLOUDFLARE_TUNNEL_TOKEN=${tunnel_token}
EOF
fi

if [ "$with_admin" -eq 1 ]; then
  cat >> "$tmp_file" <<EOF

# Maintainer dashboard password at /admin (username: admin)
ADMIN_SECRET=${admin_secret}
EOF
fi

if [ "$output" != ".env" ] && [ "$output" != "./.env" ]; then
  resolved_env_file="$(resolve_abs_path "$output")"
  cat >> "$tmp_file" <<EOF

# Resolve container env_file relative to custom output path
VITABRIDGE_ENV_FILE=${resolved_env_file}
EOF
fi

mv -f "$tmp_file" "$output"
chmod 600 "$output"
tmp_file=""

case "$mode" in
  tunnel)
    compose_cmd="docker compose --env-file ${output} -f deploy/compose.selfhost.yml -f deploy/compose.cloudflared.yml up -d"
    ;;
  caddy)
    compose_cmd="docker compose --env-file ${output} -f deploy/compose.selfhost.yml -f deploy/compose.caddy.yml up -d"
    ;;
  tailscale|proxy)
    compose_cmd="docker compose --env-file ${output} -f deploy/compose.selfhost.yml up -d"
    ;;
esac

printf '\nWrote %s (mode: %s, permissions: 600)\n\n' "$output" "$mode"
printf '1. Start the server:\n'
if [ "$mode" = "tunnel" ] && [ -z "$tunnel_token" ]; then
  printf '   First add your CLOUDFLARE_TUNNEL_TOKEN to %s (point tunnel hostname %s -> http://vitabridge-server:8000\n' "$output" "$domain"
  printf '   and enable "Always Use HTTPS" in Cloudflare SSL/TLS -> Edge Certificates), then run:\n'
fi
printf '   %s\n' "$compose_cmd"
if [ "$mode" = "tailscale" ]; then
  printf '   # Expose on your tailnet (private) or public internet:\n'
  printf '   tailscale serve --bg 8000   # or: tailscale funnel --bg 8000\n'
elif [ "$mode" = "proxy" ]; then
  printf '   # Point your host reverse proxy (see nginx.conf.example) for %s -> http://127.0.0.1:8000\n' "$domain"
fi

printf '\n2. Verify health:\n'
printf '   curl -sS http://127.0.0.1:8000/healthz\n'
printf '   curl -sS https://%s/healthz\n' "$domain"

printf '\n3. Connect the VitaBridge Android app:\n'
printf '   Settings -> Export & push -> Advanced: self-hosted server -> https://%s\n' "$domain"
printf '   Invite code for registration: %s\n' "$invite_code"
printf '   Save the one-time account_id + recovery_code shown in the app (anonymous mode has no email reset).\n'
