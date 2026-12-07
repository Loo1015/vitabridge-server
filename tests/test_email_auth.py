from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, update

from app.auth.mailer import ConsoleMailer, MailDeliveryError, ResendMailer, SmtpMailer
from app.auth.security import (
    ip_subnet_key,
    is_email_domain_blocked,
    mask_email,
    normalize_and_validate_email,
    now_ms,
)
from app.config import Settings
from app.db.models import EmailDailyQuota, EmailVerificationCode
from app.main import create_app
from app.state import client_ip
from app.tasks.retention import purge_all_expired


def _email_settings(tmp_path: Path, **overrides) -> Settings:
    db_file = tmp_path / "email_auth.db"
    defaults = dict(
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        jwt_secret="test-jwt-secret-0123456789abcdef0123456789",
        data_encryption_key=secrets.token_hex(32),
        public_base_url="https://api.example.com",
        auth_rate_limit_per_minute=200,
        email_code_cooldown_seconds=60,
        email_code_max_attempts=5,
        mail_provider="console",
    )
    defaults.update(overrides)
    return Settings(**defaults)


def test_email_validation_and_masking() -> None:
    assert normalize_and_validate_email("  Alice.Test@Example.COM ") == "alice.test@example.com"
    assert mask_email("alice@example.com") == "a***e@example.com"
    assert mask_email("ab@example.com") == "a***@example.com"
    assert mask_email("a@example.com") == "*@example.com"
    for bad in ("", "not-an-email", "a@b", "a..b@example.com", "a@example.com\r\nBcc:x@y.com"):
        with pytest.raises(ValueError):
            normalize_and_validate_email(bad)


def test_production_mail_config_guardrails() -> None:
    base = dict(
        app_env="production",
        jwt_secret="x" * 48,
        data_encryption_key=secrets.token_hex(32),
    )
    with pytest.raises(ValueError, match="MAIL_PROVIDER=console"):
        Settings(**base, mail_provider="console").validate_runtime()

    with pytest.raises(ValueError, match="MAIL_FROM"):
        Settings(**base, mail_provider="smtp", mail_from="noreply@example.com").validate_runtime()

    with pytest.raises(ValueError, match="SMTP_HOST"):
        Settings(
            **base,
            mail_provider="smtp",
            mail_from="noreply@vitabridge.health",
            smtp_host="",
        ).validate_runtime()

    with pytest.raises(ValueError, match="RESEND_API_KEY"):
        Settings(
            **base,
            mail_provider="resend",
            mail_from="noreply@vitabridge.health",
            resend_api_key="",
        ).validate_runtime()

    with pytest.raises(ValueError, match="cannot both be true"):
        Settings(
            **base,
            mail_provider="smtp",
            mail_from="noreply@vitabridge.health",
            smtp_host="smtpdm-ap-southeast-1.aliyun.com",
            smtp_username="noreply@vitabridge.health",
            smtp_password="secret-smtp-password",
            smtp_use_ssl=True,
            smtp_use_starttls=True,
        ).validate_runtime()

    # Valid Aliyun DirectMail 465 SSL config passes.
    Settings(
        **base,
        mail_provider="smtp",
        mail_from="noreply@vitabridge.health",
        smtp_host="smtpdm-ap-southeast-1.aliyun.com",
        smtp_port=465,
        smtp_username="noreply@vitabridge.health",
        smtp_password="secret-smtp-password",
        smtp_use_ssl=True,
        smtp_use_starttls=False,
    ).validate_runtime()

    # Valid Resend config passes.
    Settings(
        **base,
        mail_provider="resend",
        mail_from="noreply@vitabridge.health",
        resend_api_key="re_live_example_key",
    ).validate_runtime()


async def test_default_disables_anonymous_and_full_email_lifecycle(tmp_path: Path) -> None:
    mailer = ConsoleMailer(log_code=False)
    settings = _email_settings(tmp_path, invite_code="BETA-2026")
    db_file = tmp_path / "email_auth.db"
    app = create_app(settings, mailer=mailer)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1) Capabilities reflect email-only default.
            caps = (await client.get("/v1/auth/capabilities")).json()
            assert caps["email_enabled"] is True
            assert caps["anonymous_enabled"] is False
            assert caps["invite_code_required"] is True
            assert caps["password_min_length"] == 8
            assert caps["code_length"] == 6

            # 2) Legacy anonymous endpoints remain in OpenAPI but reject with 403 by default.
            r_anon = await client.post("/v1/auth/register", json={"invite_code": "BETA-2026"})
            assert r_anon.status_code == 403
            assert r_anon.json()["code"] == "anonymous_auth_disabled"
            r_anon_login = await client.post(
                "/v1/auth/login",
                json={"account_id": "vb_1234567890", "recovery_code": "vbr_1234567890"},
            )
            assert r_anon_login.status_code == 403
            assert r_anon_login.json()["code"] == "anonymous_auth_disabled"

            # 3) Invite gate blocks sending register OTP.
            r_bad_inv = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "alice@vitabridge.test", "purpose": "register"},
            )
            assert r_bad_inv.status_code == 403
            assert len(mailer.sent) == 0

            # 4) Send register OTP succeeds, immediate retry triggers 429 code_cooldown.
            r_send = await client.post(
                "/v1/auth/email/send-code",
                json={
                    "email": "Alice@VitaBridge.TEST",
                    "purpose": "register",
                    "invite_code": "BETA-2026",
                    "locale": "zh-CN",
                },
            )
            assert r_send.status_code == 200
            assert r_send.json()["cooldown_seconds"] == 60
            assert len(mailer.sent) == 1
            first_code = mailer.sent[0].code
            assert len(first_code) == 6 and first_code.isdigit()

            r_cool = await client.post(
                "/v1/auth/email/send-code",
                json={
                    "email": "alice@vitabridge.test",
                    "purpose": "register",
                    "invite_code": "BETA-2026",
                },
            )
            assert r_cool.status_code == 429
            assert r_cool.json()["code"] == "code_cooldown"
            assert r_cool.json()["retry_after"] >= 1

            # 5) Wrong code increments attempts until max_attempts lock.
            wrong = "000000" if first_code != "000000" else "999999"
            for i in range(5):
                r_try = await client.post(
                    "/v1/auth/email/register",
                    json={
                        "email": "alice@vitabridge.test",
                        "code": wrong,
                        "password": "StrongPassword!123",
                        "invite_code": "BETA-2026",
                    },
                )
                assert r_try.status_code == 400
                expected_code = "code_too_many_attempts" if i == 4 else "invalid_or_expired_code"
                assert r_try.json()["code"] == expected_code

            # Backdate previous code timestamp so resend bypasses cooldown in test.
            async with app.state.runtime.db.session_factory() as sess:
                await sess.execute(
                    update(EmailVerificationCode).values(created_at=now_ms() - 120_000)
                )
                await sess.commit()

            r_resend = await client.post(
                "/v1/auth/email/send-code",
                json={
                    "email": "alice@vitabridge.test",
                    "purpose": "register",
                    "invite_code": "BETA-2026",
                    "locale": "en",
                },
            )
            assert r_resend.status_code == 200
            second_code = mailer.sent[-1].code

            # 6) Complete email registration.
            r_reg = await client.post(
                "/v1/auth/email/register",
                json={
                    "email": "alice@vitabridge.test",
                    "code": second_code,
                    "password": "StrongPassword!123",
                    "timezone": "Asia/Shanghai",
                    "device_label": "Honor Band Phone",
                    "invite_code": "BETA-2026",
                },
            )
            assert r_reg.status_code == 201
            reg = r_reg.json()
            assert reg["account_id"].startswith("vb_")
            assert reg["email_masked"] == "a***e@vitabridge.test"
            assert reg["mcp_token"].startswith("vb_mcp_")
            assert reg["encryption_enabled"] is True

            # Verify True-1A privacy: zero plaintext email / password / OTP on disk in SQLite.
            raw_bytes = db_file.read_bytes()
            assert b"alice@vitabridge.test" not in raw_bytes
            assert b"StrongPassword!123" not in raw_bytes
            assert second_code.encode("ascii") not in raw_bytes

            # 7) Duplicate registration rejected with 409.
            r_dup = await client.post(
                "/v1/auth/email/send-code",
                json={
                    "email": "alice@vitabridge.test",
                    "purpose": "register",
                    "invite_code": "BETA-2026",
                },
            )
            assert r_dup.status_code == 409
            assert r_dup.json()["code"] == "email_already_registered"

            # 8) Login with wrong password fails, right password (mixed case email) succeeds.
            assert (
                await client.post(
                    "/v1/auth/email/login",
                    json={"email": "alice@vitabridge.test", "password": "WrongPassword!"},
                )
            ).status_code == 401

            r_login = await client.post(
                "/v1/auth/email/login",
                json={"email": "ALICE@vitabridge.test", "password": "StrongPassword!123"},
            )
            assert r_login.status_code == 200
            login = r_login.json()
            assert login["account_id"] == reg["account_id"]
            assert login["email_masked"] == "a***e@vitabridge.test"
            assert "mcp_token" not in login
            old_refresh = login["refresh_token"]

            # Credentials endpoint exposes auth_mode=email and masked email.
            r_cred = await client.get(
                "/v1/mcp/credentials",
                headers={"Authorization": f"Bearer {login['access_token']}"},
            )
            assert r_cred.status_code == 200
            assert r_cred.json()["email_masked"] == "a***e@vitabridge.test"
            assert r_cred.json()["auth_mode"] == "email"

            # 9) Password reset: unknown email returns silent 200 without sending email.
            sent_before = len(mailer.sent)
            r_unknown = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "nobody@vitabridge.test", "purpose": "reset_password"},
            )
            assert r_unknown.status_code == 200
            assert len(mailer.sent) == sent_before

            # Registered email receives reset OTP; resetting revokes old refresh tokens.
            r_reset_send = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "alice@vitabridge.test", "purpose": "reset_password"},
            )
            assert r_reset_send.status_code == 200
            reset_code = mailer.sent[-1].code

            r_reset = await client.post(
                "/v1/auth/email/reset-password",
                json={
                    "email": "alice@vitabridge.test",
                    "code": reset_code,
                    "new_password": "BrandNewPassword!456",
                },
            )
            assert r_reset.status_code == 200

            assert (
                await client.post("/v1/auth/refresh", json={"refresh_token": old_refresh})
            ).status_code == 401
            assert (
                await client.post(
                    "/v1/auth/email/login",
                    json={"email": "alice@vitabridge.test", "password": "StrongPassword!123"},
                )
            ).status_code == 401
            r_relogin = await client.post(
                "/v1/auth/email/login",
                json={"email": "alice@vitabridge.test", "password": "BrandNewPassword!456"},
            )
            assert r_relogin.status_code == 200

            # 10) Delete account removes verification codes as well.
            r_del = await client.delete(
                "/v1/account",
                headers={"Authorization": f"Bearer {r_relogin.json()['access_token']}"},
            )
            assert r_del.status_code == 200
            async with app.state.runtime.db.session_factory() as sess:
                remaining_otp = await sess.scalar(select(func.count(EmailVerificationCode.id)))
                assert remaining_otp == 0


async def test_mail_delivery_failure_rolls_back_cooldown_and_purge_cleans_expired(
    tmp_path: Path,
) -> None:
    class FailingMailer:
        async def send_verification_code(self, **kwargs) -> None:
            raise MailDeliveryError("simulated upstream failure")

    app = create_app(_email_settings(tmp_path), mailer=FailingMailer())
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "bob@vitabridge.test", "purpose": "register"},
            )
            assert r.status_code == 502
            assert r.json()["code"] == "mail_delivery_failed"

        # Verify DB rolled back so user isn't stuck behind cooldown.
        async with app.state.runtime.db.session_factory() as sess:
            assert (await sess.scalar(select(func.count(EmailVerificationCode.id)))) == 0
            sess.add(
                EmailVerificationCode(
                    email_hash="deadbeef",
                    purpose="register",
                    code_hash="cafebabe",
                    attempts=0,
                    expires_at=now_ms() - 10_000,
                    used_at=None,
                    created_at=now_ms() - 600_000,
                )
            )
            await sess.commit()

        stats = await purge_all_expired(app.state.runtime.db)
        assert stats.verification_codes_deleted == 1


async def test_legacy_sqlite_accounts_table_auto_migrates(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_file)
    conn.execute(
        """
        CREATE TABLE accounts (
            id VARCHAR(64) PRIMARY KEY,
            recovery_hash VARCHAR(255) NOT NULL,
            timezone VARCHAR(64) NOT NULL,
            events_purged_before_id BIGINT NOT NULL,
            created_at BIGINT NOT NULL,
            updated_at BIGINT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()

    mailer = ConsoleMailer()
    app = create_app(
        _email_settings(tmp_path, database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}"),
        mailer=mailer,
    )
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            assert (
                await client.post(
                    "/v1/auth/email/send-code",
                    json={"email": "mig@vitabridge.test", "purpose": "register"},
                )
            ).status_code == 200
            code = mailer.sent[0].code
            res = await client.post(
                "/v1/auth/email/register",
                json={
                    "email": "mig@vitabridge.test",
                    "code": code,
                    "password": "MigratePassword!9",
                },
            )
            assert res.status_code == 201


async def test_smtp_and_resend_mailers_dispatch_clean_messages() -> None:
    smtp_mock = MagicMock()
    smtp_cm = MagicMock()
    smtp_cm.__enter__.return_value = smtp_mock
    smtp_cm.__exit__.return_value = False

    with patch("app.auth.mailer.smtplib.SMTP_SSL", return_value=smtp_cm) as ssl_ctor:
        mailer = SmtpMailer(
            host="smtpdm-ap-southeast-1.aliyun.com",
            port=465,
            username="noreply@vitabridge.health",
            password="smtp-secret-password",
            mail_from="noreply@vitabridge.health",
            use_ssl=True,
        )
        await mailer.send_verification_code(
            to_email="user@example.org",
            code="123456",
            purpose="register",
            ttl_minutes=10,
            locale="zh-CN",
        )
        assert ssl_ctor.called
        smtp_mock.login.assert_called_once_with("noreply@vitabridge.health", "smtp-secret-password")
        assert smtp_mock.send_message.called
        sent_msg = smtp_mock.send_message.call_args.args[0]
        assert "123456" in sent_msg["Subject"]
        assert "http://" not in sent_msg.as_string()
        assert "https://" not in sent_msg.as_string()

    fake_resp = MagicMock(status_code=200)

    class DummyAsyncClient:
        def __init__(self, *args, **kwargs):
            self.captured = None

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json=None, headers=None):
            assert url == "https://api.resend.com/emails"
            assert headers["Authorization"] == "Bearer re_test_key"
            assert json["to"] == ["user@example.org"]
            assert "654321" in json["subject"]
            return fake_resp

    with patch("app.auth.mailer.httpx.AsyncClient", DummyAsyncClient):
        rm = ResendMailer(api_key="re_test_key", mail_from="noreply@vitabridge.health")
        await rm.send_verification_code(
            to_email="user@example.org",
            code="654321",
            purpose="reset_password",
            ttl_minutes=10,
            locale="en",
        )


def test_proxy_client_ip_ignores_spoofed_leftmost_xff_and_subnet_grouping() -> None:
    cfg = Settings(trust_proxy_headers=True)

    req_with_real = MagicMock()
    req_with_real.headers = {
        "x-forwarded-for": "1.2.3.4, 198.51.100.77",
        "x-real-ip": "198.51.100.77",
    }
    req_with_real.client = MagicMock(host="127.0.0.1")
    assert client_ip(req_with_real, cfg) == "198.51.100.77"

    req_xff_only = MagicMock()
    req_xff_only.headers = {"x-forwarded-for": "9.9.9.9, 10.0.0.1, 203.0.113.55"}
    req_xff_only.client = MagicMock(host="127.0.0.1")
    assert client_ip(req_xff_only, cfg) == "203.0.113.55"

    assert ip_subnet_key("203.0.113.1") == "203.0.113.0/24"
    assert ip_subnet_key("203.0.113.254") == "203.0.113.0/24"
    assert ip_subnet_key("::ffff:203.0.113.42") == "203.0.113.0/24"
    assert ip_subnet_key("2001:db8:abcd:1234::1") == "2001:db8:abcd::/48"
    assert is_email_domain_blocked("a@mailinator.com", frozenset({"mailinator.com"})) is True
    assert is_email_domain_blocked("a@sub.mailinator.com", frozenset({"mailinator.com"})) is True
    assert is_email_domain_blocked("a@notmailinator.com", frozenset({"mailinator.com"})) is False


async def test_open_registration_protections_subnet_daily_quota_capacity_and_domain(
    tmp_path: Path,
) -> None:
    class FlakyMailer(ConsoleMailer):
        def __init__(self) -> None:
            super().__init__(log_code=False)
            self.fail_next = False

        async def send_verification_code(self, **kwargs) -> None:
            if self.fail_next:
                self.fail_next = False
                raise MailDeliveryError("transient smtp error")
            await super().send_verification_code(**kwargs)

    mailer = FlakyMailer()
    settings = _email_settings(
        tmp_path,
        email_code_ip_max_per_hour=10,
        email_code_subnet_max_per_hour=2,
        email_code_global_max_per_day=2,
        email_blocked_domains="tempmail.test, throwaway.example",
        max_total_accounts=1,
    )
    app = create_app(settings, mailer=mailer)

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1) Blocked domain rejected before quota/SMTP.
            r_blk = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "bot@sub.tempmail.test", "purpose": "register"},
                headers={"X-Real-IP": "198.51.100.1"},
            )
            assert r_blk.status_code == 403
            assert r_blk.json()["code"] == "email_domain_blocked"
            assert len(mailer.sent) == 0

            # 2) Transient SMTP failure refunds daily quota slot.
            mailer.fail_next = True
            r_fail = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "u1@example.org", "purpose": "register"},
                headers={"X-Real-IP": "198.51.100.10"},
            )
            assert r_fail.status_code == 502
            async with app.state.runtime.db.session_factory() as s:
                used = await s.scalar(select(func.sum(EmailDailyQuota.sent_count)))
                assert int(used or 0) == 0

            # 3) Subnet limiter blocks 3rd send from rotating IPs inside same /24.
            r1 = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "u1@example.org", "purpose": "register"},
                headers={"X-Real-IP": "198.51.100.11"},
            )
            assert r1.status_code == 200
            r_sub = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "u2@example.org", "purpose": "register"},
                headers={"X-Real-IP": "198.51.100.12"},
            )
            assert r_sub.status_code == 429
            assert r_sub.json()["code"] == "rate_limited"

            # 4) Global daily quota survives OTP TTL purge and caps at 2 across fresh subnets.
            r2 = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "u2@example.org", "purpose": "register"},
                headers={"X-Real-IP": "203.0.113.1"},
            )
            assert r2.status_code == 200

            await purge_all_expired(app.state.runtime.db, cutoff_ms=now_ms() + 3_600_000)
            r_cap_mail = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "u3@example.org", "purpose": "register"},
                headers={"X-Real-IP": "192.0.2.1"},
            )
            assert r_cap_mail.status_code == 429
            assert r_cap_mail.json()["code"] == "mail_daily_quota_reached"

            # 5) Raise daily cap temporarily to test MAX_TOTAL_ACCOUNTS=1 blocking both register & send-code.
            app.state.runtime.settings.email_code_global_max_per_day = 10
            r_ok = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "u4@example.org", "purpose": "register"},
                headers={"X-Real-IP": "192.0.2.2"},
            )
            assert r_ok.status_code == 200
            otp_u4 = mailer.sent[-1].code
            r_reg = await client.post(
                "/v1/auth/email/register",
                json={
                    "email": "u4@example.org",
                    "code": otp_u4,
                    "password": "strong-password-123",
                },
                headers={"X-Real-IP": "192.0.2.2"},
            )
            assert r_reg.status_code == 201

            sent_before = len(mailer.sent)
            r_full = await client.post(
                "/v1/auth/email/send-code",
                json={"email": "u5@example.org", "purpose": "register"},
                headers={"X-Real-IP": "192.0.2.3"},
            )
            assert r_full.status_code == 503
            assert r_full.json()["code"] == "registration_capacity_reached"
            assert len(mailer.sent) == sent_before


async def test_multi_mcp_api_keys_lifecycle_isolation_limit_and_migration(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "legacy_keys.db"
    # Simulate a pre-label mcp_tokens table (like existing SQLite DBs before upgrade).
    con = sqlite3.connect(db_file)
    try:
        con.execute(
            """
            CREATE TABLE mcp_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id VARCHAR(64) NOT NULL,
                token_prefix VARCHAR(24) NOT NULL,
                token_hash VARCHAR(64) NOT NULL UNIQUE,
                last_used_at BIGINT,
                revoked_at BIGINT,
                created_at BIGINT NOT NULL
            )
            """
        )
        con.commit()
    finally:
        con.close()

    mailer = ConsoleMailer(log_code=False)
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        jwt_secret="test-jwt-secret-0123456789abcdef0123456789",
        data_encryption_key=secrets.token_hex(32),
        public_base_url="https://api.example.com",
        auth_rate_limit_per_minute=200,
        max_mcp_tokens_per_account=3,
        mail_provider="console",
    )
    app = create_app(settings, mailer=mailer)

    async def register_user(client: AsyncClient, email: str) -> dict:
        s_resp = await client.post(
            "/v1/auth/email/send-code",
            json={"email": email, "purpose": "register"},
        )
        assert s_resp.status_code == 200
        code = mailer.sent[-1].code
        r_resp = await client.post(
            "/v1/auth/email/register",
            json={"email": email, "code": code, "password": "strong-password-123"},
        )
        assert r_resp.status_code == 201
        return r_resp.json()

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            alice = await register_user(client, "alice@example.org")
            bob = await register_user(client, "bob@example.org")
            alice_sync = {"Authorization": f"Bearer {alice['access_token']}"}
            bob_sync = {"Authorization": f"Bearer {bob['access_token']}"}

            # Initial auto-issued Default key works.
            k1 = alice["mcp_token"]
            assert (await client.get("/v1/health/overview", headers={"Authorization": f"Bearer {k1}"})).status_code == 200

            # Create two additional named keys (total 3 == max_mcp_tokens_per_account).
            c2 = await client.post("/v1/mcp/tokens", headers=alice_sync, json={"label": "Mac OpenClaw"})
            assert c2.status_code == 201
            k2_body = c2.json()
            assert k2_body["label"] == "Mac OpenClaw"
            assert k2_body["mcp_token"].startswith("vb_mcp_")

            c3 = await client.post("/v1/mcp/tokens", headers=alice_sync, json={"label": "Cloud Muse"})
            assert c3.status_code == 201
            k3_body = c3.json()

            # 4th active key hits limit 409 without revoking earlier keys.
            c4 = await client.post("/v1/mcp/tokens", headers=alice_sync, json={"label": "Extra"})
            assert c4.status_code == 409
            assert c4.json()["code"] == "mcp_token_limit_reached"

            # All 3 keys work simultaneously.
            for tok in (k1, k2_body["mcp_token"], k3_body["mcp_token"]):
                resp = await client.get("/v1/health/devices", headers={"Authorization": f"Bearer {tok}"})
                assert resp.status_code == 200

            # List returns metadata only (no plaintext mcp_token!).
            listed = (await client.get("/v1/mcp/tokens", headers=alice_sync)).json()
            assert listed["active_count"] == 3
            assert listed["max_tokens"] == 3
            assert all("mcp_token" not in item for item in listed["tokens"])
            assert {item["label"] for item in listed["tokens"]} == {"Default", "Mac OpenClaw", "Cloud Muse"}

            # Credentials endpoint reports additive active_token_count.
            creds = (await client.get("/v1/mcp/credentials", headers=alice_sync)).json()
            assert creds["active_token_count"] == 3

            # Cross-account isolation: Bob cannot revoke Alice's key.
            cross = await client.delete(f"/v1/mcp/tokens/{k2_body['id']}", headers=bob_sync)
            assert cross.status_code == 404

            # Alice revokes only k2: k2 fails with 401, k1 & k3 remain valid!
            rev = await client.delete(f"/v1/mcp/tokens/{k2_body['id']}", headers=alice_sync)
            assert rev.status_code == 200
            assert rev.json()["revoked_id"] == k2_body["id"]
            assert (
                await client.get("/v1/health/devices", headers={"Authorization": f"Bearer {k2_body['mcp_token']}"})
            ).status_code == 401
            assert (await client.get("/v1/health/devices", headers={"Authorization": f"Bearer {k1}"})).status_code == 200
            assert (
                await client.get("/v1/health/devices", headers={"Authorization": f"Bearer {k3_body['mcp_token']}"})
            ).status_code == 200

            # Slot freed: Alice can issue a new key again.
            c_new = await client.post("/v1/mcp/tokens", headers=alice_sync, json={"label": "  New Agent  "})
            assert c_new.status_code == 201
            assert c_new.json()["label"] == "New Agent"

            # Double-revoke returns 404.
            rev_again = await client.delete(f"/v1/mcp/tokens/{k2_body['id']}", headers=alice_sync)
            assert rev_again.status_code == 404
