from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

from app.config import Settings
from app.state import client_ip

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, val = line.partition("=")
        if sep:
            values[key.strip()] = val.strip()
    return values


def test_selfhost_env_template_requires_replacing_placeholders_and_passes_once_set() -> None:
    template = REPO_ROOT / ".env.selfhost.example"
    assert template.is_file()
    raw_values = _load_env_file(template)

    # Unedited template contains replace-with placeholders and must fail production validation.
    with pytest.raises(ValueError):
        Settings(**raw_values).validate_runtime()

    # Replacing only JWT_SECRET & DATA_ENCRYPTION_KEY while leaving INVITE_CODE placeholder must fail.
    partial = dict(raw_values)
    partial["JWT_SECRET"] = "a" * 64
    partial["DATA_ENCRYPTION_KEY"] = "b" * 64
    with pytest.raises(ValueError, match="INVITE_CODE"):
        Settings(**partial).validate_runtime()

    # Case-insensitive check on INVITE_CODE placeholder.
    partial["INVITE_CODE"] = "Replace-With-Code"
    with pytest.raises(ValueError, match="INVITE_CODE"):
        Settings(**partial).validate_runtime()

    # Replacing all placeholders passes production validation cleanly.
    ready = dict(partial)
    ready["INVITE_CODE"] = "VB-A1B2C3D4E5F60718"
    Settings(**ready).validate_runtime()

    # Empty INVITE_CODE remains allowed in production.
    open_reg = dict(partial)
    open_reg["INVITE_CODE"] = ""
    Settings(**open_reg).validate_runtime()


def test_console_mailer_error_includes_selfhost_guidance() -> None:
    with pytest.raises(ValueError, match="MAIL_PROVIDER=console") as exc_info:
        Settings(
            app_env="production",
            jwt_secret="x" * 64,
            auth_allow_email=True,
            mail_provider="console",
        ).validate_runtime()
    msg = str(exc_info.value)
    assert "AUTH_ALLOW_EMAIL=false" in msg
    assert "AUTH_ALLOW_ANONYMOUS=true" in msg


def test_client_ip_prefers_rightmost_xff_over_spoofed_x_real_ip() -> None:
    cfg = Settings(trust_proxy_headers=True)

    # Caddy / Tailscale Funnel append/set X-Forwarded-For without stripping spoofed X-Real-IP.
    req = MagicMock()
    req.headers = {
        "x-real-ip": "198.51.100.99",
        "x-forwarded-for": "1.2.3.4, 203.0.113.42",
    }
    req.client = MagicMock(host="127.0.0.1")
    assert client_ip(req, cfg) == "203.0.113.42"

    # Single-hop X-Real-IP fallback when X-Forwarded-For is absent or blank.
    req_real_only = MagicMock()
    req_real_only.headers = {"x-real-ip": "203.0.113.7"}
    req_real_only.client = MagicMock(host="127.0.0.1")
    assert client_ip(req_real_only, cfg) == "203.0.113.7"

    req_blank_xff = MagicMock()
    req_blank_xff.headers = {"x-forwarded-for": " ,  ", "x-real-ip": "203.0.113.8"}
    req_blank_xff.client = MagicMock(host="127.0.0.1")
    assert client_ip(req_blank_xff, cfg) == "203.0.113.8"

    # Trailing-comma X-Forwarded-For must not skip the rightmost valid IP and fall back to spoofed X-Real-IP.
    req_trailing_comma = MagicMock()
    req_trailing_comma.headers = {
        "x-forwarded-for": "203.0.113.42, ",
        "x-real-ip": "198.51.100.99",
    }
    req_trailing_comma.client = MagicMock(host="127.0.0.1")
    assert client_ip(req_trailing_comma, cfg) == "203.0.113.42"

    # Multi-hop (3+ entries) picks the rightmost valid hop.
    req_multi_hop = MagicMock()
    req_multi_hop.headers = {
        "x-forwarded-for": "1.1.1.1, 8.8.8.8, 198.51.100.10, 203.0.113.55",
        "x-real-ip": "198.51.100.99",
    }
    req_multi_hop.client = MagicMock(host="127.0.0.1")
    assert client_ip(req_multi_hop, cfg) == "203.0.113.55"

    # Untrusted proxy headers ignore both.
    req_untrusted = MagicMock()
    req_untrusted.headers = {
        "x-real-ip": "198.51.100.99",
        "x-forwarded-for": "203.0.113.42",
    }
    req_untrusted.client = MagicMock(host="10.0.0.5")
    assert client_ip(req_untrusted, Settings(trust_proxy_headers=False)) == "10.0.0.5"


def test_deploy_compose_stacks_security_and_structure() -> None:
    selfhost = yaml.safe_load((REPO_ROOT / "deploy" / "compose.selfhost.yml").read_text(encoding="utf-8"))
    assert selfhost["name"] == "vitabridge"
    srv = selfhost["services"]["vitabridge-server"]
    assert srv["image"] == "${VITABRIDGE_IMAGE:-ghcr.io/loo1015/vitabridge-server:latest}"
    assert "${VITABRIDGE_ENV_FILE:-../.env}" in srv["env_file"]
    assert "vitabridge_data:/app/data" in srv["volumes"]
    assert srv["ports"] == ["127.0.0.1:8000:8000"]
    assert srv["read_only"] is True
    assert "no-new-privileges:true" in srv["security_opt"]
    assert "/tmp" in srv["tmpfs"]
    assert "vitabridge" in srv["networks"]

    cf = yaml.safe_load((REPO_ROOT / "deploy" / "compose.cloudflared.yml").read_text(encoding="utf-8"))
    cf_srv = cf["services"]["cloudflared"]
    assert "2025." not in cf_srv["image"]
    assert "TUNNEL_TOKEN" in cf_srv["environment"]
    assert "--token" not in str(cf_srv["command"])
    assert cf_srv["read_only"] is True
    assert "no-new-privileges:true" in cf_srv["security_opt"]
    assert "vitabridge-server" in cf_srv["depends_on"]

    caddy = yaml.safe_load((REPO_ROOT / "deploy" / "compose.caddy.yml").read_text(encoding="utf-8"))
    caddy_srv = caddy["services"]["caddy"]
    assert caddy_srv["image"] == "caddy:2-alpine"
    assert set(caddy_srv["ports"]) >= {"80:80", "443:443", "443:443/udp"}
    assert "VITABRIDGE_DOMAIN" in caddy_srv["environment"]
    assert "./Caddyfile:/etc/caddy/Caddyfile:ro" in caddy_srv["volumes"]
    assert caddy_srv["cap_drop"] == ["ALL"]
    assert caddy_srv["cap_add"] == ["NET_BIND_SERVICE"]
    assert "no-new-privileges:true" in caddy_srv["security_opt"]
    assert "vitabridge-server" in caddy_srv["depends_on"]


def test_deploy_caddyfile_sanitization_and_headers() -> None:
    caddyfile = (REPO_ROOT / "deploy" / "Caddyfile").read_text(encoding="utf-8")
    assert "request>uri_query" not in caddyfile
    for required in (
        "request>uri regexp",
        "ip_mask 24 48",
        "defer",
        "header_up X-Real-IP {remote_host}",
        "header_up -Authorization",
    ):
        assert required in caddyfile
