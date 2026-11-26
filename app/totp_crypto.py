"""Envelope encryption for TOTP seeds.

The TOTP seed is encrypted at rest with a Fernet key supplied through the
externally managed NEXUS_TOTP_KEY environment variable.  Multiple comma
separated keys may be supplied during rotation; the first key encrypts new
values and every key is tried when decrypting (MultiFernet).

Ciphertexts are prefixed with a version marker so stored plaintext values from
older builds can never be mistaken for encrypted data.
"""

from __future__ import annotations

import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken, MultiFernet

PREFIX = "v1:"


def _derive_development_key(secret_key: str) -> bytes:
    """Derive a stable development key from the Flask secret key.

    Production deployments must provide NEXUS_TOTP_KEY; this fallback keeps
    the local scaffold usable without weakening production behaviour.
    """
    digest = hashlib.sha256(("nexus-totp-dev-key:" + secret_key).encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def build_fernet(secret_key: str) -> MultiFernet:
    raw = os.environ.get("NEXUS_TOTP_KEY", "").strip()
    keys = [part.strip() for part in raw.split(",") if part.strip()]
    if not keys:
        if os.environ.get("NEXUS_ENV") == "production":
            raise RuntimeError("NEXUS_TOTP_KEY is required in production")
        keys = [_derive_development_key(secret_key).decode("ascii")]
    return MultiFernet([Fernet(key.encode("ascii")) for key in keys])


def encrypt_secret(fernet: MultiFernet, plaintext: str) -> str:
    return PREFIX + fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(fernet: MultiFernet, value: str) -> str:
    if not value or not value.startswith(PREFIX):
        raise InvalidToken("TOTP seed is not encrypted")
    return fernet.decrypt(value[len(PREFIX) :].encode("ascii")).decode("utf-8")


__all__ = ["PREFIX", "InvalidToken", "build_fernet", "decrypt_secret", "encrypt_secret"]
