"""Production secret policy shared by application startup and CI.

Only the standard library is used so `scripts/check-secrets.sh` can import
this module without initialising Flask or opening a database connection.

No exception message ever includes a secret value; failures name the variable
and the policy that was violated.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
from urllib.parse import unquote, urlsplit

MIN_SECRET_LENGTH = 32
MIN_PASSWORD_LENGTH = 24
_FERNET_KEY_BYTES = 32
_FERNET_KEY_CHARS = 44
_PLACEHOLDERS = (
    "replace_with",
    "replace-me",
    "changeme",
    "change_me",
    "placeholder",
    "not-a-real",
    "ci-only",
    "test-only",
    "example",
)
_URI_SAFE = re.compile(r"^[A-Za-z0-9_-]+$")


class SecretPolicyError(RuntimeError):
    """Raised when deployment secrets are missing, weak or placeholders."""


def _clean(environ, name):
    return (environ.get(name) or "").strip()


def _has_placeholder(value):
    lowered = value.lower()
    return any(marker in lowered for marker in _PLACEHOLDERS)


def _check_length(errors, name, value, minimum):
    if not value:
        errors.append(f"{name} is required")
    elif len(value) < minimum:
        errors.append(f"{name} must be at least {minimum} characters")
    elif _has_placeholder(value):
        errors.append(f"{name} still contains a placeholder value")


def _url_password(uri):
    try:
        return unquote(urlsplit(uri).password or "")
    except ValueError:
        return ""


def _validate_fernet(errors, raw):
    keys = [key.strip() for key in raw.split(",") if key.strip()]
    if not keys:
        errors.append("NEXUS_TOTP_KEY is required")
        return
    for index, key in enumerate(keys, start=1):
        if _has_placeholder(key):
            errors.append(f"NEXUS_TOTP_KEY key {index} still contains a placeholder value")
            continue
        if len(key) != _FERNET_KEY_CHARS:
            errors.append(f"NEXUS_TOTP_KEY key {index} is not a valid Fernet key")
            continue
        try:
            decoded = base64.b64decode(key.encode("ascii"), altchars=b"-_", validate=True)
        except (binascii.Error, UnicodeEncodeError, ValueError):
            errors.append(f"NEXUS_TOTP_KEY key {index} is not a valid Fernet key")
            continue
        if len(decoded) != _FERNET_KEY_BYTES:
            errors.append(f"NEXUS_TOTP_KEY key {index} is not a valid Fernet key")


def _validate_database(errors, url, required=True):
    if not url:
        if required:
            errors.append("DATABASE_URL is required")
        return
    try:
        parts = urlsplit(url)
    except ValueError:
        errors.append("DATABASE_URL is not a valid URL")
        return
    scheme = parts.scheme.lower()
    if scheme.startswith("sqlite"):
        errors.append("DATABASE_URL must not use SQLite in production")
        return
    if not scheme.startswith("postgres"):
        errors.append("DATABASE_URL must use PostgreSQL in production")
        return
    password = _url_password(url)
    if not password:
        errors.append("DATABASE_URL must include the database password")
    elif len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"DATABASE_URL password must be at least {MIN_PASSWORD_LENGTH} characters")
    elif _has_placeholder(password):
        errors.append("DATABASE_URL password still contains a placeholder value")


def _validate_limiter(errors, uri, required=True):
    if not uri:
        if required:
            errors.append("RATELIMIT_STORAGE_URI or REDIS_URL is required")
        return
    try:
        scheme = urlsplit(uri).scheme.lower()
    except ValueError:
        errors.append("RATELIMIT_STORAGE_URI/REDIS_URL is not a valid URL")
        return
    if scheme == "memory":
        errors.append("RATELIMIT_STORAGE_URI/REDIS_URL must not use memory:// in production")
        return
    if scheme not in ("redis", "rediss"):
        errors.append("RATELIMIT_STORAGE_URI/REDIS_URL must use Redis in production")
        return
    password = _url_password(uri)
    if not password:
        errors.append("RATELIMIT_STORAGE_URI/REDIS_URL must include the Redis password")
    elif len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"RATELIMIT_STORAGE_URI/REDIS_URL password must be at least {MIN_PASSWORD_LENGTH} characters")
    elif _has_placeholder(password):
        errors.append("RATELIMIT_STORAGE_URI/REDIS_URL password still contains a placeholder value")


def _validate_named_password(errors, name, value):
    if not value:
        return
    _check_length(errors, name, value, MIN_PASSWORD_LENGTH)
    if value and not _URI_SAFE.match(value):
        errors.append(f"{name} must contain only URL-safe characters (A-Z, a-z, 0-9, '-', '_')")


def validate_secrets(environ=None, *, require_named_passwords=False, require_urls=True):
    """Validate the production secret contract.

    `require_named_passwords` additionally demands POSTGRES_PASSWORD and
    REDIS_PASSWORD, which compose passes to the database and Redis services.
    `require_urls=False` skips the "must be present" rule for DATABASE_URL and
    RATELIMIT_STORAGE_URI while still validating them when supplied; compose
    builds those URLs from the named passwords, so a plain `.env` omits them.
    """
    env = os.environ if environ is None else environ
    errors = []

    _check_length(errors, "NEXUS_SECRET_KEY", _clean(env, "NEXUS_SECRET_KEY"), MIN_SECRET_LENGTH)
    _validate_fernet(errors, _clean(env, "NEXUS_TOTP_KEY"))
    _validate_database(errors, _clean(env, "DATABASE_URL"), require_urls)
    limiter_uri = _clean(env, "RATELIMIT_STORAGE_URI") or _clean(env, "REDIS_URL")
    _validate_limiter(errors, limiter_uri, require_urls)
    _validate_named_password(errors, "POSTGRES_PASSWORD", _clean(env, "POSTGRES_PASSWORD"))
    _validate_named_password(errors, "REDIS_PASSWORD", _clean(env, "REDIS_PASSWORD"))

    if require_named_passwords:
        for name in ("POSTGRES_PASSWORD", "REDIS_PASSWORD"):
            if not _clean(env, name):
                errors.append(f"{name} is required")

    if errors:
        raise SecretPolicyError("; ".join(errors))


__all__ = ["MIN_PASSWORD_LENGTH", "MIN_SECRET_LENGTH", "SecretPolicyError", "validate_secrets"]
