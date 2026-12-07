from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.crypto import (
    ENC_PREFIX_V1,
    DecryptionKeyMissingError,
    PayloadCipher,
    PayloadCryptoError,
    parse_aes256_key,
    record_aad,
)
from app.db.models import HealthEvent, HealthRecord
from app.main import create_app


def test_parse_aes256_key_accepts_hex_and_base64_and_rejects_bad_lengths():
    assert parse_aes256_key("") is None
    raw_hex = secrets.token_hex(32)
    assert len(parse_aes256_key(raw_hex) or b"") == 32

    import base64

    raw_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    assert len(parse_aes256_key(raw_b64) or b"") == 32

    with pytest.raises(ValueError):
        parse_aes256_key("too-short")
    with pytest.raises(ValueError):
        parse_aes256_key(secrets.token_hex(16))


def test_payload_cipher_roundtrip_aad_binding_and_mixed_plaintext_compat():
    key = secrets.token_hex(32)
    enc_cipher = PayloadCipher.from_env_value(key)
    plain_cipher = PayloadCipher.from_env_value("")

    sample = {"weight_kg": 71.25, "body_fat_percent": 17.4, "note": "morning"}
    aad_a = record_aad("vb_acc_a", "body_composition")
    aad_b = record_aad("vb_acc_b", "body_composition")
    aad_wrong_type = record_aad("vb_acc_a", "daily_summary")

    stored_enc = enc_cipher.encode(sample, aad_a)
    assert stored_enc.startswith(ENC_PREFIX_V1)
    assert "71.25" not in stored_enc
    assert "morning" not in stored_enc
    assert enc_cipher.decode(stored_enc, aad_a) == sample

    # Cross-account / cross-record-type ciphertext transplant MUST fail GCM auth tag.
    with pytest.raises(PayloadCryptoError):
        enc_cipher.decode(stored_enc, aad_b)
    with pytest.raises(PayloadCryptoError):
        enc_cipher.decode(stored_enc, aad_wrong_type)

    # Reading enc:v1: without a key fails loudly instead of returning garbage.
    with pytest.raises(DecryptionKeyMissingError):
        plain_cipher.decode(stored_enc, aad_a)

    # Seamless mixed-mode: encrypted cipher still reads legacy plaintext dev rows.
    stored_plain = plain_cipher.encode(sample, aad_a)
    assert not stored_plain.startswith(ENC_PREFIX_V1)
    assert enc_cipher.decode(stored_plain, aad_a) == sample


def test_sqlite_schema_has_no_plaintext_health_numeric_columns():
    forbidden = {
        "weight",
        "weight_kg",
        "bmi",
        "body_fat",
        "body_fat_percent",
        "steps",
        "distance",
        "calories",
        "active_kcal",
        "total_kcal",
        "heart_rate",
        "resting_hr",
        "sleep_minutes",
        "duration_minutes",
        "spo2",
        "hrv",
        "stress",
    }
    hr_cols = set(HealthRecord.__table__.columns.keys())
    he_cols = set(HealthEvent.__table__.columns.keys())
    assert hr_cols == {
        "account_id",
        "record_type",
        "record_key",
        "local_date",
        "recorded_at",
        "expires_at",
        "updated_at",
        "payload_json",
    }
    assert hr_cols.isdisjoint(forbidden)
    assert he_cols.isdisjoint(forbidden)


async def test_mixed_plain_and_encrypted_rows_coexist_on_disk(tmp_path: Path):
    db_file = tmp_path / "mixed.db"
    db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
    jwt_secret = "test-jwt-secret-0123456789abcdef0123456789"

    # Phase 1: Dev mode (no encryption key) -> stores plaintext JSON row.
    app_plain = create_app(
        Settings(
            database_url=db_url,
            jwt_secret=jwt_secret,
            data_encryption_key="",
            auth_allow_anonymous=True,
        )
    )
    async with app_plain.router.lifespan_context(app_plain):
        async with AsyncClient(transport=ASGITransport(app=app_plain), base_url="http://test") as client:
            reg = (await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})).json()
            access = reg["access_token"]
            mcp_tok = reg["mcp_token"]
            r = await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}"},
                json={
                    "delivery_id": "d-plain-1",
                    "mode": "live",
                    "records": [
                        {
                            "record_type": "daily_summary",
                            "record_key": "2026-12-01",
                            "local_date": "2026-12-01",
                            "recorded_at": "2026-12-01T22:00:00+08:00",
                            "payload": {"steps": 6543, "resting_hr": 58},
                        }
                    ],
                },
            )
            assert r.status_code == 200

    # Phase 2: Enable DATA_ENCRYPTION_KEY -> stores enc:v1: row AND reads both rows seamlessly.
    enc_key = secrets.token_hex(32)
    app_enc = create_app(
        Settings(
            database_url=db_url,
            jwt_secret=jwt_secret,
            data_encryption_key=enc_key,
            auth_allow_anonymous=True,
        )
    )
    async with app_enc.router.lifespan_context(app_enc):
        async with AsyncClient(transport=ASGITransport(app=app_enc), base_url="http://test") as client:
            r = await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}"},
                json={
                    "delivery_id": "d-enc-2",
                    "mode": "live",
                    "records": [
                        {
                            "record_type": "daily_summary",
                            "record_key": "2026-12-02",
                            "local_date": "2026-12-02",
                            "recorded_at": "2026-12-02T22:00:00+08:00",
                            "payload": {"steps": 9876, "resting_hr": 55},
                        }
                    ],
                },
            )
            assert r.status_code == 200

            ov = await client.get(
                "/v1/health/overview?start_date=2026-12-01&end_date=2026-12-02",
                headers={"Authorization": f"Bearer {mcp_tok}"},
            )
            assert ov.status_code == 200
            data = ov.json()
            assert [s["period"] for s in data["series"]] == ["2026-12-01", "2026-12-02"]
            assert data["series"][0]["steps_total"] == 6543
            assert data["series"][1]["steps_total"] == 9876

    # Inspect raw SQLite file directly: 2026-12-02 MUST be ciphertext without "9876" in plaintext.
    conn = sqlite3.connect(db_file)
    try:
        rows = dict(conn.execute("SELECT record_key, payload_json FROM health_records").fetchall())
        assert not rows["2026-12-01"].startswith(ENC_PREFIX_V1)
        assert rows["2026-12-02"].startswith(ENC_PREFIX_V1)
        assert "9876" not in rows["2026-12-02"]
    finally:
        conn.close()
