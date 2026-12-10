from __future__ import annotations

import base64
import json
import os
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ENC_PREFIX_V1 = "enc:v1:"
NONCE_BYTES = 12
KEY_BYTES = 32


class PayloadCryptoError(RuntimeError):
    """Raised when an encrypted payload cannot be decrypted or authenticated."""


class DecryptionKeyMissingError(PayloadCryptoError):
    """Raised when encountering enc:v1: ciphertext while DATA_ENCRYPTION_KEY is unset."""


def parse_aes256_key(raw: str) -> bytes | None:
    """Parses a 32-byte AES-256 key from 64-char hex or base64/urlsafe-base64.

    Returns None when [raw] is empty (encryption disabled). Raises ValueError immediately on
    malformed non-empty keys so misconfiguration never silently falls back to plaintext.
    """
    cleaned = raw.strip()
    if not cleaned:
        return None

    # 1. Exact 64-character hex string.
    if len(cleaned) == 64:
        try:
            key = bytes.fromhex(cleaned)
            if len(key) == KEY_BYTES:
                return key
        except ValueError:
            pass

    # 2. Standard or URL-safe base64 (with or without padding).
    padded = cleaned + "=" * (-len(cleaned) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            key = decoder(padded.encode("ascii"))
            if len(key) == KEY_BYTES:
                return key
        except Exception:
            continue

    raise ValueError(
        "DATA_ENCRYPTION_KEY must decode to exactly 32 bytes (64-char hex or base64)."
    )


class PayloadCipher:
    """True-1A static encryption helper for SQLite payload_json columns.

    - When configured with a 32-byte key, encrypts JSON with AES-256-GCM using a fresh 96-bit
      CSPRNG nonce and binds `aad` (e.g. `account_id:record_type`) so ciphertext cannot be moved
      across accounts or record types.
    - Ciphertexts carry the `enc:v1:` version prefix.
    - When reading, branches on `enc:v1:` so plaintext rows (dev) and encrypted rows (prod)
      coexist seamlessly without crashing.
    """

    def __init__(self, key: bytes | None) -> None:
        if key is not None and len(key) != KEY_BYTES:
            raise ValueError(f"Expected {KEY_BYTES}-byte AES key, got {len(key)} bytes.")
        self._aesgcm = AESGCM(key) if key is not None else None

    @classmethod
    def from_env_value(cls, raw_key: str) -> PayloadCipher:
        return cls(parse_aes256_key(raw_key))

    @property
    def enabled(self) -> bool:
        return self._aesgcm is not None

    def encode(self, payload: dict[str, Any], aad: str) -> str:
        raw_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        if self._aesgcm is None:
            return raw_json
        nonce = os.urandom(NONCE_BYTES)
        ct = self._aesgcm.encrypt(nonce, raw_json.encode("utf-8"), aad.encode("utf-8"))
        token = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
        return f"{ENC_PREFIX_V1}{token}"

    def decode(self, stored: str, aad: str) -> dict[str, Any]:
        if stored.startswith(ENC_PREFIX_V1):
            if self._aesgcm is None:
                raise DecryptionKeyMissingError(
                    "Encrypted payload (enc:v1:) encountered but DATA_ENCRYPTION_KEY is not set."
                )
            b64 = stored[len(ENC_PREFIX_V1) :]
            try:
                blob = base64.urlsafe_b64decode(b64.encode("ascii"))
                if len(blob) <= NONCE_BYTES + 16:
                    raise PayloadCryptoError("Truncated ciphertext payload.")
                nonce, ct = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
                plaintext = self._aesgcm.decrypt(nonce, ct, aad.encode("utf-8"))
            except InvalidTag as exc:
                raise PayloadCryptoError(
                    "Payload authentication tag mismatch (wrong key or AAD)."
                ) from exc
            except PayloadCryptoError:
                raise
            except Exception as exc:
                raise PayloadCryptoError("Failed decoding encrypted payload.") from exc
            parsed = json.loads(plaintext.decode("utf-8"))
        else:
            parsed = json.loads(stored)

        if not isinstance(parsed, dict):
            raise PayloadCryptoError("Stored payload must be a JSON object.")
        return parsed


def record_aad(account_id: str, record_type: str) -> str:
    return f"{account_id}:{record_type}"


def event_aad(account_id: str, event_type: str) -> str:
    return f"{account_id}:event:{event_type}"


def device_aad(account_id: str) -> str:
    return f"{account_id}:device"


def email_aad(account_id: str) -> str:
    return f"{account_id}:email"


def dashboard_aad(account_id: str) -> str:
    return f"{account_id}:dashboard"
