from __future__ import annotations

import secrets
from pathlib import Path

from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.main import create_app


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    db_file = tmp_path / "auth.db"
    defaults = dict(
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        jwt_secret="test-jwt-secret-0123456789abcdef0123456789",
        data_encryption_key=secrets.token_hex(32),
        public_base_url="https://api.example.com",
        auth_rate_limit_per_minute=100,
        auth_allow_anonymous=True,
    )
    defaults.update(overrides)
    return Settings(**defaults)


async def test_anonymous_register_invite_gate_login_refresh_and_scope_isolation(tmp_path: Path):
    app = create_app(_make_settings(tmp_path, invite_code="BETA-SECRET"))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Invite code gate blocks missing / wrong code.
            assert (await client.post("/v1/auth/register", json={})).status_code == 403
            assert (
                await client.post("/v1/auth/register", json={"invite_code": "wrong"})
            ).status_code == 403

            # Register anonymously (no email/phone/name).
            reg_res = await client.post(
                "/v1/auth/register",
                json={"timezone": "Asia/Shanghai", "device_label": "Phone", "invite_code": "BETA-SECRET"},
            )
            assert reg_res.status_code == 201
            reg = reg_res.json()
            assert reg["account_id"].startswith("vb_")
            assert reg["recovery_code"].startswith("vbr_")
            assert reg["mcp_token"].startswith("vb_mcp_")
            assert reg["encryption_enabled"] is True

            access = reg["access_token"]
            refresh = reg["refresh_token"]
            mcp_tok = reg["mcp_token"]

            # Strict read/write token isolation:
            # 1) Read-only vb_mcp_xxx MUST be rejected with 403 on write/account endpoints.
            assert (
                await client.post(
                    "/v1/ingest",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                    json={"delivery_id": "x", "records": []},
                )
            ).status_code == 403
            assert (
                await client.get(
                    "/v1/mcp/credentials", headers={"Authorization": f"Bearer {mcp_tok}"}
                )
            ).status_code == 403
            assert (
                await client.delete("/v1/account", headers={"Authorization": f"Bearer {mcp_tok}"})
            ).status_code == 403

            # 2) Mobile sync JWT MUST be rejected with 403 on read-only health endpoints.
            assert (
                await client.get(
                    "/v1/health/overview", headers={"Authorization": f"Bearer {access}"}
                )
            ).status_code == 403

            # 3) Query-string token disabled by default.
            assert (await client.get(f"/v1/health/overview?token={mcp_tok}")).status_code == 401

            # 4) Refresh token rotates; reusing old token returns 401.
            ref_res = await client.post("/v1/auth/refresh", json={"refresh_token": refresh})
            assert ref_res.status_code == 200
            new_refresh = ref_res.json()["refresh_token"]
            assert new_refresh != refresh
            assert (
                await client.post("/v1/auth/refresh", json={"refresh_token": refresh})
            ).status_code == 401

            # 5) Recovery code login works; wrong recovery code fails with 401.
            assert (
                await client.post(
                    "/v1/auth/login",
                    json={"account_id": reg["account_id"], "recovery_code": "vbr_wrong_code_1234"},
                )
            ).status_code == 401
            login_res = await client.post(
                "/v1/auth/login",
                json={"account_id": reg["account_id"], "recovery_code": reg["recovery_code"]},
            )
            assert login_res.status_code == 200
            assert "mcp_token" not in login_res.json()  # never re-exposes plaintext MCP token
            assert login_res.json()["mcp_token_prefix"] == reg["mcp_token_prefix"]

            # 6) Rotate MCP token immediately revokes previous vb_mcp_xxx.
            rot = (
                await client.post(
                    "/v1/mcp/credentials/rotate",
                    headers={"Authorization": f"Bearer {access}"},
                )
            ).json()
            new_mcp = rot["mcp_token"]
            assert new_mcp != mcp_tok
            assert (
                await client.get(
                    "/v1/health/overview", headers={"Authorization": f"Bearer {mcp_tok}"}
                )
            ).status_code == 401
            assert (
                await client.get(
                    "/v1/health/overview", headers={"Authorization": f"Bearer {new_mcp}"}
                )
            ).status_code == 200

            # 7) Delete account physically removes account and invalidates both tokens immediately.
            del_res = await client.delete(
                "/v1/account", headers={"Authorization": f"Bearer {access}"}
            )
            assert del_res.status_code == 200
            assert (
                await client.get(
                    "/v1/mcp/credentials", headers={"Authorization": f"Bearer {access}"}
                )
            ).status_code == 401
            assert (
                await client.get(
                    "/v1/health/overview", headers={"Authorization": f"Bearer {new_mcp}"}
                )
            ).status_code == 401
