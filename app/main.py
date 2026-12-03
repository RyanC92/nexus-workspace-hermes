"""NEXUS Day 1 identity-gated prototype with server-side authorization.

No remote transport is implemented yet: SSH, RDP and VNC launches are real
authorization gates with P2 transports. Every authenticated route runs through
the permission decorator; the browser never supplies its own role or device
ownership.
"""
import base64
import hashlib
import hmac
import logging
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import quote, urlencode

import pyotp
import redis
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from authlib.integrations.flask_client import OAuth
from flask import (
    Flask,
    abort,
    flash,
    has_request_context,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from werkzeug.middleware.proxy_fix import ProxyFix

from cryptography.fernet import Fernet

from app.authz import (
    ADMIN_ROLES,
    GROUP_ROLES,
    actor_group_role,
    is_admin,
    is_read_only_actor,
    require_group_perm,
    role_allows,
)
from app.egress import (
    is_host_allowed,
    resolve_validated_answers,
    validate_allowlist_config,
)
from app.sessions import (
    create_server_session,
    define_server_session,
    delete_user_sessions,
    lookup_session,
    revoke_session,
)
from app.totp_envelope import (
    decrypt_seed,
    encrypt_seed,
    generate_dek,
    hash_recovery,
    normalize_recovery,
    unwrap_dek,
    verify_recovery,
    wrap_dek,
)

from app.netguard import validate_device_host, _normalized as _normalized_host
from app.remote_gateway import (
    DEFAULT_MAX_SESSIONS_PER_USER,
    MAX_SESSION_CAP,
    MIN_SESSION_CAP,
    SESSION_CAP_SETTING_KEY,
    invalidate_session_cap_cache,
    register_remote_gateway,
    validate_session_store_uri,
)
from app.secret_checks import validate_secrets
from app.totp_crypto import InvalidToken, build_fernet, decrypt_secret, encrypt_secret
# Importing the package registers the built-in RDP/VNC providers (the
# registry is populated at import, never from a route).
from app import providers  # noqa: F401

PRODUCTION = os.environ.get('NEXUS_ENV') == 'production'


def _bounded_int_env(name, default, minimum):
    try:
        value = int((os.environ.get(name) or '').strip())
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


def trusted_proxy_hops():
    """Trusted reverse-proxy hop count. 0 ignores all X-Forwarded-* headers."""
    raw = (os.environ.get('NEXUS_TRUSTED_PROXY_HOPS')
           or os.environ.get('TRUSTED_PROXIES') or '0').strip().lower()
    if raw in ('', 'none', 'false', 'off'):
        return 0
    try:
        return max(int(raw), 0)
    except ValueError:
        return 0


def ratelimit_backend_uri():
    """Configured rate-limit backend URI.

    Outside production an unset backend falls back to in-process counters so a
    single container (or a development shell) never tries to reach Redis.
    Readiness reports memory:// as "disabled", not as a shared backend.
    """
    uri = (os.environ.get('RATELIMIT_STORAGE_URI') or os.environ.get('REDIS_URL') or 'memory://').strip()
    return uri or 'memory://'


def resolve_ratelimit_storage_uri():
    """Backend used to build the limiter, with the production policy applied.

    In production the memory fallback is refused at startup, so a missing or
    memory-only backend fails closed instead of silently using per-process
    counters. Kept as a named helper so startup and /readyz agree on policy.
    """
    uri = ratelimit_backend_uri()
    if os.environ.get('NEXUS_ENV') == 'production' and uri.startswith('memory://'):
        raise RuntimeError('RATELIMIT_STORAGE_URI/REDIS_URL must be a shared backend in production; memory:// is not allowed')
    return uri


if PRODUCTION:
    # Fail fast on a malformed egress allowlist, then on a per-worker
    # memory:// limiter, then on a non-Redis session-slot store, before the
    # secret/cookie policy checks.
    validate_allowlist_config()
    validate_session_store_uri(resolve_ratelimit_storage_uri())
if PRODUCTION and os.environ.get('NEXUS_SECURE_COOKIES') == '0':
    raise RuntimeError('NEXUS_SECURE_COOKIES=0 is refused in production')

if PRODUCTION:
    # Fail closed before the WSGI app exists; messages never echo values.
    validate_secrets(os.environ)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get('NEXUS_SECRET_KEY') or secrets.token_hex(32),
    SQLALCHEMY_DATABASE_URI=os.environ.get('DATABASE_URL', 'sqlite:////tmp/nexus-dev.sqlite'),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    # Production forces Secure even when the variable is unset; only an
    # explicit 0 (loopback HTTP development) disables it.
    SESSION_COOKIE_SECURE=(os.environ.get('NEXUS_SECURE_COOKIES', '1') != '0'),
    # Supplies the scheme for absolute URLs built outside a request (CLI,
    # background work, url_for(..., _external=True)) once a host is configured
    # (SERVER_NAME). Production sets no SERVER_NAME, so this has no runtime
    # effect today: out-of-request url_for raises rather than silently emitting
    # http://. In-request URLs - including the OIDC redirect in /oidc/start -
    # take request.scheme, which ProxyFix derives from X-Forwarded-Proto.
    # Development keeps Flask's http default: local sign-in has no cert.
    PREFERRED_URL_SCHEME='https' if PRODUCTION else 'http',
    PERMANENT_SESSION_LIFETIME=3600,
    SESSION_ABSOLUTE_TIMEOUT=_bounded_int_env('NEXUS_SESSION_ABSOLUTE_TIMEOUT', 43200, 1),
    WTF_CSRF_TIME_LIMIT=3600,
    RATELIMIT_HEADERS_ENABLED=True,  # expose X-RateLimit-* / Retry-After on 429
    # Flask-Sock bounds for GET /ws/remote/<protocol>/<device_id>: a single
    # inbound message is capped at 1 MiB (frames are far smaller), a protocol
    # ping every 25s detects dead peers and idle NAT mappings, and 64 KiB is
    # the read chunk.
    SOCK_SERVER_OPTIONS={
        'max_message_size': 1024 * 1024,
        'ping_interval': 25,
        'receive_bytes': 65536,
    },
)
# IronRDP / Devolutions Gateway (opt-in). Defaults keep Guacamole as the
# default RDP provider; these keys are only consulted when the gateway path
# is enabled.
app.config.setdefault('NEXUS_RDP_PROVIDER',
                      os.environ.get('NEXUS_RDP_PROVIDER', 'guacamole'))
app.config.setdefault('NEXUS_IRONRDP_GATEWAY_ID',
                      os.environ.get('NEXUS_IRONRDP_GATEWAY_ID', ''))
app.config.setdefault('NEXUS_IRONRDP_PROXY_URL',
                      os.environ.get('NEXUS_IRONRDP_PROXY_URL', ''))
app.config.setdefault('NEXUS_IRONRDP_PROVISIONER_KEY_FILE',
                      os.environ.get('NEXUS_IRONRDP_PROVISIONER_KEY_FILE', ''))
app.config.setdefault('NEXUS_IRONRDP_TOKEN_TTL_SECONDS',
                      int(os.environ.get('NEXUS_IRONRDP_TOKEN_TTL_SECONDS', '120')))
app.config.setdefault('NEXUS_IRONRDP_PREFLIGHT_URL',
                      os.environ.get('NEXUS_IRONRDP_PREFLIGHT_URL', ''))
app.config.setdefault('NEXUS_IRONRDP_PREFLIGHT_VERIFY',
                      os.environ.get('NEXUS_IRONRDP_PREFLIGHT_VERIFY', '1') not in ('0', 'false', 'no'))
db = SQLAlchemy(app)
migrate = Migrate(app, db)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=['120 per minute'], storage_uri=resolve_ratelimit_storage_uri())
# Authenticated WebSocket gateway for native RDP/VNC. Registered after the
# limiter and the global CSRFProtect exist; the GET-only route relies on both.
register_remote_gateway(app, limiter, csrf)


def rate_limit_storage_uri():
    """Shared counter store for Flask-Limiter (P0 spelling; see resolve_*)."""
    return resolve_ratelimit_storage_uri()


def rate_limit_identity():
    """Bucket authenticated abuse limits per user, anonymous ones per IP."""
    uid = session.get('uid')
    return 'user:%s' % uid if uid else 'ip:%s' % (request.remote_addr or 'unknown')


trusted_hops = trusted_proxy_hops()
if trusted_hops:
    # Only trust X-Forwarded-* when the deployment declares its proxy depth.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=trusted_hops, x_proto=trusted_hops,
                            x_host=trusted_hops, x_port=trusted_hops, x_prefix=trusted_hops)
TRUSTED_PROXY_HOPS = trusted_hops


def _resolve_totp_kek():
    """Resolve the TOTP envelope KEK from the environment (never the DB)."""
    configured = os.environ.get('NEXUS_TOTP_KEK', '').strip()
    if configured:
        return configured.encode()
    if os.environ.get('NEXUS_ENV') == 'production':
        raise RuntimeError(
            'NEXUS_TOTP_KEK required in production; generate one with: '
            'python -c "from cryptography.fernet import Fernet; '
            'print(Fernet.generate_key().decode())"')
    return base64.urlsafe_b64encode(
        hashlib.sha256(app.config['SECRET_KEY'].encode()).digest())


try:
    Fernet(_resolve_totp_kek())
except (ValueError, TypeError) as exc:
    raise RuntimeError(
        'NEXUS_TOTP_KEK is not a valid Fernet key; generate one with: '
        'python -c "from cryptography.fernet import Fernet; '
        'print(Fernet.generate_key().decode())"') from exc

# Fail fast in production on a malformed egress allowlist.
validate_allowlist_config()

ph = PasswordHasher()
totp_fernet = build_fernet(app.config['SECRET_KEY'])
oauth = OAuth(app)
def normalize_issuer(value):
    """Canonical Issuer Identifier: trimmed, without a trailing slash."""
    return str(value or '').strip().rstrip('/')


issuer = normalize_issuer(os.environ.get('OIDC_ISSUER', ''))
# IdP policy (P0): accept only this exact issuer, require email_verified (when
# the provider publishes it) and an administrator-bound (issuer, subject) pair.
OIDC_REQUIRE_VERIFIED_EMAIL = (
    os.environ.get('OIDC_REQUIRE_VERIFIED_EMAIL', '1').strip().lower()
    not in ('0', 'false', 'no', 'off'))
if issuer:
    oauth.register(name='external', client_id=os.environ['OIDC_CLIENT_ID'], client_secret=os.environ['OIDC_CLIENT_SECRET'],
                   server_metadata_url=issuer.rstrip('/') + '/.well-known/openid-configuration',
                   client_kwargs={'scope': 'openid email profile'})

VALID_ROLES = ('owner', 'admin', 'operator', 'auditor')
ROLE_PERMISSIONS = {
    'owner': frozenset({'*'}),
    'admin': frozenset({'workspace:use', 'account:self', 'device:read', 'device:write', 'device:control',
                        'device:share', 'admin:users', 'audit:read'}),
    'operator': frozenset({'workspace:use', 'account:self', 'device:read', 'device:write', 'device:control',
                           'device:share'}),
    'auditor': frozenset({'workspace:use', 'account:self', 'device:read', 'audit:read'}),
}
SHARE_PERMISSIONS = ('read', 'control')
DEVICE_PROTOCOLS = ('ssh', 'rdp', 'vnc', 'rustdesk')
PROTOCOLS = {'SSH': 'SSH', 'RDP': 'RDP', 'VNC': 'VNC', 'RUSTDESK': 'RustDesk',
             'GUACAMOLE': 'Guacamole', 'SFTP': 'SFTP'}
MAX_TAGS_PER_DEVICE = 20
MAX_TAG_LENGTH = 64
MAX_NOTES_LENGTH = 2000
GUAC_HTTP_TIMEOUT = 8
GUAC_DEFAULT_DATA_SOURCE = 'default'
GUAC_CONNECTION_ID_RE = re.compile(r'^[A-Za-z0-9_-]{1,128}$')
GUAC_PROTOCOLS = ('rdp', 'vnc')
# SSH Day1 broker settings. The transport itself is P2; these gates are real.
SSH_STRICT_VALUES = frozenset({'', '1', 'true', 'yes', 'on', 'strict'})
SSH_PERMISSIVE_VALUES = frozenset({'0', 'false', 'no', 'off', 'accept-new', 'permissive'})
SSH_FINGERPRINT_FIELDS = ('host_key', 'host_fingerprint', 'fingerprint', 'known_hosts_entry')
RUSTDESK_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')


def _utcnow():
    return datetime.now(timezone.utc)


def _as_utc(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.Text, nullable=True)
    role = db.Column(db.String(30), nullable=False, default='operator')
    # Legacy Fernet ciphertext (v1: prefix), never plaintext. New enrollments
    # also write the envelope columns below; _user_totp_secret reads both.
    totp_secret = db.Column(db.Text, nullable=True)
    # Envelope: per-user DEK ciphertext, with the DEK wrapped by NEXUS_TOTP_KEK.
    totp_envelope = db.Column(db.LargeBinary, nullable=True)
    totp_dek_wrapped = db.Column(db.LargeBinary, nullable=True)
    totp_enabled = db.Column(db.Boolean, nullable=False, default=False)
    oidc_issuer = db.Column(db.String(512), nullable=True)
    oidc_subject = db.Column(db.String(512), unique=True, nullable=True)
    active = db.Column(db.Boolean, nullable=False, default=True)
    session_version = db.Column(db.Integer, nullable=False, default=0)
    invite_token_hash = db.Column(db.String(128), nullable=True)
    invite_expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    email_verified_at = db.Column(db.DateTime(timezone=True), nullable=True)
    lifecycle_token_hash = db.Column(db.String(64), nullable=True, index=True)
    lifecycle_token_expires = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow)


class Audit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)
    event = db.Column(db.String(80), nullable=False)
    ip = db.Column(db.String(64), nullable=True)
    correlation_id = db.Column(db.String(64), nullable=True)
    detail = db.Column(db.String(255), nullable=True)
    # Redacted JSON context only (see log_redacted); never exposed by the API.
    meta_json = db.Column(db.Text, nullable=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=_utcnow)


class RecoveryCode(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    code_hash = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow)
    used_at = db.Column(db.DateTime(timezone=True), nullable=True)


class DeviceFolder(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow)

    shares = db.relationship('FolderShare', cascade='all, delete-orphan', backref='folder', lazy='selectin')


class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    protocol = db.Column(db.String(30), nullable=False, default='ssh')
    host = db.Column(db.String(255), nullable=True)
    validated_addresses = db.Column(db.Text, nullable=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    folder_id = db.Column(db.Integer, db.ForeignKey('device_folder.id'), nullable=True, index=True)
    notes = db.Column(db.Text, nullable=True)
    last_seen = db.Column(db.DateTime(timezone=True), nullable=True)
    # Server-managed Guacamole connection identifier. The browser never owns
    # this mapping (legacy localStorage mappings are not trusted).
    guac_connection_id = db.Column(db.String(128), nullable=True)
    # Encrypted-at-rest RDP credentials (IronRDP provider). Password is
    # stored with the TOTP kek; never returned to the browser.
    rdp_username = db.Column(db.String(120), nullable=True)
    rdp_password_enc = db.Column(db.Text, nullable=True)
    rdp_domain = db.Column(db.String(120), nullable=True)
    # JSON blob of RDP-specific options (desktop size, color depth, audio, ...).
    rdp_settings = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    tags = db.relationship('DeviceTag', cascade='all, delete-orphan', backref='device',
                           lazy='selectin', order_by='DeviceTag.tag')
    favorites = db.relationship('DeviceFavorite', cascade='all, delete-orphan', backref='device',
                                lazy='selectin')


class RemoteSession(db.Model):
    """Authorized remote-access session (server-side source of truth).

    guac_token_ref holds a SHA-256 reference to the opaque launch token; the
    token itself and the Guacamole admin credentials are never stored in the
    browser or echoed in an API response.
    """
    __tablename__ = 'remote_session'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'), nullable=False, index=True)
    protocol = db.Column(db.String(20), nullable=False, default='rdp')
    status = db.Column(db.String(20), nullable=False, default='active', index=True)
    started_at = db.Column(db.DateTime(timezone=True), default=_utcnow)
    ended_at = db.Column(db.DateTime(timezone=True), nullable=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    guac_token_ref = db.Column(db.String(128), nullable=True)


# Backwards-friendly name for code that refers to the session model directly.
Session = RemoteSession


class DeviceShare(db.Model):
    __table_args__ = (db.UniqueConstraint('device_id', 'user_id', name='uq_device_share_device_user'),)
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    permission = db.Column(db.String(20), nullable=False, default='read')
    protocols = db.Column(db.JSON, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow)


class DeviceTag(db.Model):
    __table_args__ = (db.UniqueConstraint('device_id', 'tag', name='uq_device_tag_device_tag'),)
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'), nullable=False, index=True)
    tag = db.Column(db.String(MAX_TAG_LENGTH), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow)


class DeviceFavorite(db.Model):
    __table_args__ = (db.UniqueConstraint('user_id', 'device_id', name='uq_device_favorite_user_device'),)
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow)


class FolderShare(db.Model):
    __table_args__ = (db.UniqueConstraint('folder_id', 'user_id', name='uq_folder_share_folder_user'),)
    id = db.Column(db.Integer, primary_key=True)
    folder_id = db.Column(db.Integer, db.ForeignKey('device_folder.id'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    permission = db.Column(db.String(20), nullable=False, default='read')
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow)


class Group(db.Model):
    __table_args__ = (db.UniqueConstraint('owner_id', 'name', name='uq_group_owner_name'),)
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)


class GroupMember(db.Model):
    __table_args__ = (db.UniqueConstraint('group_id', 'user_id', name='uq_group_member'),)
    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey('group.id'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    role = db.Column(db.String(30), nullable=False, default='operator')


class GroupDevice(db.Model):
    __table_args__ = (db.UniqueConstraint('group_id', 'device_id', name='uq_group_device'),)
    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey('group.id'), nullable=False, index=True)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'), nullable=False, index=True)


class AppSetting(db.Model):
    """One-row-per-key application setting (migration 0003).

    Reads of the native-remote session cap go through
    app.remote_gateway.max_sessions_per_user(), which falls back to the
    built-in default when the row is absent or unusable.
    """
    key = db.Column(db.Text, primary_key=True)
    value = db.Column(db.Text, nullable=False)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=True)
    updated_by = db.Column(db.Integer, nullable=True)


ServerSession = define_server_session(db)


def _current_correlation():
    if not has_request_context():
        return None
    value = session.get('corr')
    if not value:
        value = secrets.token_hex(12)
        session['corr'] = value
    return value


REDACTED = '[REDACTED]'
_SENSITIVE_KEY = r'(?:password|passwd|secret|totp|otp|token|api[_-]?key|authorization|recovery[_-]?code|session[_-]?id)'
_REDACTION_RE = re.compile(r'(?i)\b(' + _SENSITIVE_KEY + r')\b(\s*[:=]\s*)([^\s,;]+)')
_BEARER_RE = re.compile(r'(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+')


def redact_detail(detail):
    """Mask credential-shaped values before storage and stdout emission."""
    if detail is None:
        return None
    text = _BEARER_RE.sub('Bearer ' + REDACTED, str(detail))
    text = _REDACTION_RE.sub(lambda match: f'{match.group(1)}{match.group(2)}{REDACTED}', text)
    return text[:255]


# Key tokens that must never reach the audit row or the log stream. Token
# matching (not substring) keeps innocuous keys such as correlation_id.
_SENSITIVE_KEY_TOKENS = frozenset({
    'email', 'host', 'hostname', 'url', 'uri', 'address', 'addr', 'ip',
    'secret', 'token', 'password', 'passwd', 'pass', 'code', 'credential',
    'credentials', 'seed', 'kek', 'key', 'cookie', 'authorization', 'auth',
    'session',
})
_EMAIL_RE = re.compile(r'[^@\s]+@[^@\s]+\.[^@\s]+')
# Stricter, anchored form for lifecycle input.
EMAIL_PATTERN = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
MIN_PASSWORD_LENGTH = 12
LIFECYCLE_TOKEN_TTL = timedelta(hours=24)
RECOVERY_CODE_COUNT = 10


def _is_sensitive_key(name):
    spaced = re.sub(r'([a-z0-9])([A-Z])', r'\1 \2', str(name))
    tokens = re.split(r'[^A-Za-z0-9]+', spaced)
    return any(token.lower() in _SENSITIVE_KEY_TOKENS for token in tokens if token)


def _redacted_scalar(value):
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return '[redacted]' if _EMAIL_RE.search(value) else value[:200]
    return type(value).__name__


def redact_meta(meta, _depth=0):
    """Return audit metadata with email/host/secret keys and values dropped."""
    if not isinstance(meta, dict) or _depth > 2:
        return {}
    safe = {}
    for key, value in meta.items():
        name = str(key)
        if _is_sensitive_key(name):
            continue
        if isinstance(value, dict):
            safe[name] = redact_meta(value, _depth + 1)
        elif isinstance(value, (list, tuple)):
            safe[name] = [_redacted_scalar(item) for item in list(value)[:20]]
        else:
            safe[name] = _redacted_scalar(value)
    return safe


logger = logging.getLogger(__name__)
audit_logger = logging.getLogger('nexus.audit')
audit_logger.setLevel(logging.INFO)
if not audit_logger.handlers:
    # Own handler: audit records must reach stderr even when the root logger
    # is not configured. propagate=False avoids duplicate lines.
    audit_logger.addHandler(logging.StreamHandler())
audit_logger.propagate = False


def log_redacted(event, user_id=None, meta=None, correlation_id=None):
    """Write an audit row plus a structured JSON audit line; never secrets."""
    safe = redact_meta(meta)
    safe.pop('event', None)
    safe.pop('user_id', None)
    if correlation_id is not None:
        safe['correlation_id'] = str(correlation_id)[:64]
    elif 'correlation_id' in safe:
        safe['correlation_id'] = str(safe['correlation_id'])[:64]
    payload = {'event': str(event)[:80], 'user_id': user_id}
    payload.update(safe)
    db.session.add(Audit(event=payload['event'], user_id=user_id,
                         correlation_id=safe.get('correlation_id'),
                         meta_json=json.dumps(safe, sort_keys=True) if safe else None))
    db.session.commit()
    audit_logger.info(json.dumps(payload, sort_keys=True))


def log(event, user_id=None, correlation_id=None, detail=None, meta=None):
    """Record an audit event to the database and the audit logger.

    The third positional argument is the correlation id (P0 callers); P1
    callers pass detail= by keyword. Metadata, when supplied, is redacted by
    log_redacted() and stored in meta_json only.
    """
    if meta is not None:
        return log_redacted(event, user_id, meta=meta, correlation_id=correlation_id)
    safe_detail = redact_detail(detail)
    cid = correlation_id if correlation_id is not None else _current_correlation()
    ip = request.remote_addr if has_request_context() else None
    db.session.add(Audit(event=str(event)[:80], user_id=user_id, ip=ip,
                         correlation_id=(str(cid)[:64] if cid is not None else None),
                         detail=safe_detail))
    db.session.commit()
    # The P1 stdout contract always carries the full record shape (values may
    # be null); P0 redaction is applied to detail/meta before this point.
    payload = {'timestamp': _utcnow().isoformat(),
               'event': str(event)[:80],
               'user_id': user_id,
               'ip': ip,
               'correlation_id': str(cid)[:64] if cid is not None else None,
               'detail': safe_detail}
    # P1 reads structured audit lines from stdout; P0 consumers use the
    # dedicated logger. Emit both from the same redacted payload.
    sys.stdout.write(json.dumps(payload, separators=(',', ':'),
                                sort_keys=True) + chr(10))
    sys.stdout.flush()
    audit_logger.info(json.dumps(payload, sort_keys=True))


def current_user():
    uid = session.get('uid')
    return db.session.get(User, uid) if uid else None


def has_permission(user, permission):
    if not user or not user.active:
        return False
    perms = ROLE_PERMISSIONS.get(user.role, frozenset())
    return '*' in perms or permission in perms


def _session_is_current(user):
    """Whether the cookie still authenticates this user.

    Server-side sessions (P0) are authoritative when present; the
    session_version epoch still retires legacy cookies. The absolute timeout
    is enforced only for cookies that recorded login_at, so test/legacy
    cookies written with only uid+mfa_verified stay valid.
    """
    if not user or not user.active or not session.get('mfa_verified'):
        return False
    sid = session.get('sid')
    if sid:
        record = lookup_session(sid)
        if record is None or record.user_id != user.id:
            return False
    if (user.session_version or 0) != (session.get('sv') or 0):
        return False
    if 'login_at' in session:
        try:
            elapsed = time.time() - float(session.get('login_at'))
        except (TypeError, ValueError):
            return False
        return 0 <= elapsed <= app.config['SESSION_ABSOLUTE_TIMEOUT']
    return True


# --- no-auth mode (admin setting, migration 0003) -------------------------
#
# A single-admin escape hatch for testing and demos: when enabled, logins are
# disabled and every request is auto-authenticated as the main administrator.
# The flag lives in app_setting (key 'auth_noauth_enabled', values '0'/'1') so
# it survives restarts; NEXUS_TEST_NO_AUTH=1 force-enables it without a row.
# Production always resolves to False and the setter refuses there, so a
# mis-set environment variable cannot expose a production deployment.
#
# Reads use the same 5-second TTL cache as the native-remote session cap
# (app.remote_gateway.max_sessions_per_user): every request stays off the
# database, the admin route invalidates after its commit, and other workers
# converge inside the window.
NOAUTH_SETTING_KEY = 'auth_noauth_enabled'
NOAUTH_CACHE_SECONDS = 5.0
_noauth_cache = None
_noauth_cache_lock = threading.Lock()


def invalidate_noauth_cache():
    """Drop the cached no-auth flag so the next read hits the database."""
    global _noauth_cache
    with _noauth_cache_lock:
        _noauth_cache = None


def _read_stored_noauth():
    """Return the stored flag, or None when the row is absent/unreadable."""
    try:
        with db.session.no_autoflush:
            row = db.session.get(AppSetting, NOAUTH_SETTING_KEY)
    except Exception:
        # Missing table/column (pre-0003 database), database down or no app
        # context: roll back so the caller's session stays usable and fail
        # closed (mode off). Only the key name is logged.
        db.session.rollback()
        logger.warning('no-auth setting %s unreadable; treating as off',
                       NOAUTH_SETTING_KEY)
        return None
    if row is None:
        return None
    return str(row.value).strip() == '1'


def noauth_mode_enabled():
    """Effective no-auth flag: production always off, else env override or DB.

    Read live on every call (with the short cache) so turning the setting off
    takes effect at runtime; there is no import-time latch.
    """
    global _noauth_cache
    if os.environ.get('NEXUS_ENV') == 'production':
        return False
    if os.environ.get('NEXUS_TEST_NO_AUTH') == '1':
        return True

    now = time.monotonic()
    with _noauth_cache_lock:
        cached = _noauth_cache
        if cached is not None and cached[1] > now:
            return cached[0]

    try:
        stored = _read_stored_noauth()
    except Exception:
        # Backstop: any read failure must never authenticate anyone.
        logger.warning('no-auth setting %s unreadable; treating as off',
                       NOAUTH_SETTING_KEY)
        stored = None
    enabled = bool(stored)
    with _noauth_cache_lock:
        _noauth_cache = (enabled, time.monotonic() + NOAUTH_CACHE_SECONDS)
    return enabled


def lab_noauth_enabled():
    """Backward-compatible name for the no-auth resolver.

    The lab branch used this helper; the implementation now lives in
    noauth_mode_enabled() and this alias keeps any older caller working.
    """
    return noauth_mode_enabled()


def _noauth_principal():
    """The single main administrator used by no-auth mode.

    Prefer an active owner (the full '*' permission set), then the oldest
    active admin. Unlike the lab branch's ensure_labowner(), this does not
    create an account: if no administrator exists the mode falls through to
    the normal login flow rather than inventing credentials.
    """
    owner = (User.query.filter_by(role='owner', active=True)
             .order_by(User.id).first())
    if owner is not None:
        return owner
    return (User.query.filter_by(role='admin', active=True)
            .order_by(User.id).first())


def _establish_noauth_session(user):
    """Mint a real server session for the no-auth administrator.

    Mirrors _complete_login(): the browser gets uid/mfa_verified/sv and an
    opaque 'sid'. The server-side row matters: validate_remote_connect() reads
    it at handshake time, so no-auth auto-login still authorises remote
    sessions through the normal path.
    """
    correlation = session.get('corr') or secrets.token_hex(12)
    session.clear()
    session['sid'] = create_server_session(user.id)
    session['uid'] = user.id
    session['mfa_verified'] = True
    session['sv'] = user.session_version or 0
    session['corr'] = correlation
    session['login_at'] = int(time.time())
    session.permanent = True
    log('noauth_auto_login', user.id, correlation)


def _ensure_noauth_session():
    """Return the no-auth administrator, minting its session when needed."""
    user = _noauth_principal()
    if user is None:
        return None
    current = current_user()
    if current is not None and current.id == user.id and _session_is_current(current):
        return current
    _establish_noauth_session(user)
    return user


def _unauthenticated_response():
    if request.path.startswith('/api/'):
        return jsonify({'error': 'authentication required'}), 401
    return redirect(url_for('login'))


def require_permission(permission):
    def decorator(view):
        @wraps(view)
        def inner(*args, **kwargs):
            if noauth_mode_enabled():
                # Single-admin mode: mint (or reuse) the main administrator's
                # session before the normal checks, then still enforce the
                # permission itself. A deployment with no administrator falls
                # through to the ordinary login flow.
                noauth_user = _ensure_noauth_session()
                if noauth_user is not None:
                    if not has_permission(noauth_user, permission):
                        if request.path.startswith('/api/'):
                            return jsonify({'error': 'forbidden'}), 403
                        abort(403)
                    return view(*args, **kwargs)
            user = current_user()
            if not user or not user.active or not _session_is_current(user):
                if user and session.get('uid'):
                    session.clear()
                return _unauthenticated_response()
            if not has_permission(user, permission):
                if request.path.startswith('/api/'):
                    return jsonify({'error': 'forbidden'}), 403
                abort(403)
            return view(*args, **kwargs)
        return inner
    return decorator


def require_auth(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if noauth_mode_enabled():
            # No-auth mode intentionally bypasses the password/MFA checks but
            # not the server session: _ensure_noauth_session() still writes a
            # real 'sid' row, so remote handshakes authorise normally.
            noauth_user = _ensure_noauth_session()
            if noauth_user is not None:
                return view(*args, **kwargs)
        user = current_user()
        if not user or not user.active or not session.get('mfa_verified'):
            return redirect(url_for('login'))
        sid = session.get('sid')
        if sid:
            record = lookup_session(sid)
            if record is None or record.user_id != user.id:
                session.clear()
                return redirect(url_for('login'))
        if (user.session_version or 0) != (session.get('sv') or 0):
            # The epoch bump retires the cookie even when a server-side row
            # still exists (admin revoke, password/MFA reset).
            session.clear()
            return redirect(url_for('login'))
        if 'login_at' in session:
            try:
                elapsed = time.time() - float(session.get('login_at'))
            except (TypeError, ValueError):
                elapsed = None
            if elapsed is None or not 0 <= elapsed <= app.config['SESSION_ABSOLUTE_TIMEOUT']:
                session.clear()
                return redirect(url_for('login'))
        if (sid or 'sv' in session) and not user.totp_enabled:
            uid = user.id
            pending_sv = user.session_version or 0
            session.clear()
            session['pending_uid'] = uid
            session['pending_sv'] = pending_sv
            return redirect(url_for('mfa'))
        return view(*args, **kwargs)
    return inner

def _complete_login(user, method):
    """Finalize a pending authentication after password + second factor."""
    correlation = session.get('corr') or session.get('login_cid') or secrets.token_hex(12)
    first_enrollment = not user.totp_enabled
    user.totp_enabled = True
    db.session.commit()
    session.clear()
    session['sid'] = create_server_session(user.id)
    session['uid'] = user.id
    session['mfa_verified'] = True
    session['sv'] = user.session_version
    session['corr'] = correlation
    session['login_at'] = int(time.time())
    session.permanent = True
    log('login_success' if method == 'totp' else 'login_recovery', user.id,
        correlation_id=correlation)
    if first_enrollment:
        codes = issue_recovery_codes(user)
        return render_template('recovery_codes.html', codes=codes)
    return redirect(url_for('workspace'))

def _user_totp_secret(user):
    """Return the user's TOTP seed from the envelope or legacy column."""
    if user.totp_envelope and user.totp_dek_wrapped:
        try:
            dek = unwrap_dek(user.totp_dek_wrapped, totp_kek())
            return decrypt_seed(user.totp_envelope, dek)
        except InvalidToken:
            user.totp_envelope = None
            user.totp_dek_wrapped = None
            user.totp_enabled = False
            db.session.commit()
            return None
    if not user.totp_secret:
        return None
    try:
        return decrypt_secret(totp_fernet, user.totp_secret)
    except InvalidToken:
        user.totp_secret = None
        user.totp_enabled = False
        db.session.commit()
        return None

def _normalize_recovery_code(value):
    return ''.join(ch for ch in (value or '').lower() if ch.isalnum())


def _format_recovery_code(raw):
    return '-'.join(raw[i:i + 4] for i in range(0, len(raw), 4))


def issue_recovery_codes(user, count=8):
    """Replace all recovery codes and return the new plaintext codes once."""
    RecoveryCode.query.filter_by(user_id=user.id).delete()
    codes = []
    for _ in range(count):
        raw = secrets.token_hex(6)
        codes.append(_format_recovery_code(raw))
        db.session.add(RecoveryCode(user_id=user.id, code_hash=ph.hash(raw)))
    db.session.commit()
    return codes


def consume_recovery_code(user, code):
    """Verify and burn one unused recovery code (single use).

    P0-issued codes hash the normalized uppercase value and are checked with
    app.totp_envelope.verify_recovery; P1-issued codes hash the normalized
    lowercase value and are checked with the shared PasswordHasher. The burn
    itself is a conditional UPDATE so concurrent callers cannot both win.
    """
    if not code:
        return False
    lower = _normalize_recovery_code(code)
    upper = normalize_recovery(code)
    if not upper and not lower:
        return False
    candidates = RecoveryCode.query.filter_by(user_id=user.id, used_at=None).all()
    for candidate in candidates:
        matches = False
        if upper:
            matches = bool(verify_recovery(code, candidate.code_hash))
        if not matches and lower:
            try:
                matches = bool(ph.verify(candidate.code_hash, lower))
            except (VerifyMismatchError, VerificationError):
                matches = False
        if not matches:
            continue
        burned = (db.session.query(RecoveryCode)
                  .filter(RecoveryCode.id == candidate.id,
                          RecoveryCode.used_at.is_(None))
                  .update({RecoveryCode.used_at: _utcnow()},
                          synchronize_session=False))
        db.session.commit()
        if burned == 1:
            return True
    return False


def hash_lifecycle_token(token):
    """At-rest representation of an invite/password-reset token."""
    return hashlib.sha256(str(token).encode()).hexdigest()


def issue_lifecycle_token(user, ttl=LIFECYCLE_TOKEN_TTL):
    """Mint a single-use token for user and store only its digest."""
    token = secrets.token_urlsafe(32)
    user.lifecycle_token_hash = hash_lifecycle_token(token)
    user.lifecycle_token_expires = datetime.now(timezone.utc) + ttl
    return token


def oidc_identity_from_claims(claims):
    """Return the normalized (issuer, subject) accepted by the IdP policy."""
    if not isinstance(claims, dict):
        log('oidc_invalid_claims')
        abort(403, 'OIDC claims unavailable')
    claimed_issuer = normalize_issuer(claims.get('iss'))
    if claimed_issuer and claimed_issuer != issuer:
        log('oidc_issuer_mismatch')
        abort(403, 'OIDC issuer not accepted')
    if OIDC_REQUIRE_VERIFIED_EMAIL and claims.get('email_verified') is not True:
        log('oidc_email_unverified')
        abort(403, 'OIDC email is not verified')
    subject = str(claims.get('sub') or '').strip()
    if not subject:
        log('oidc_missing_subject')
        abort(403, 'OIDC subject missing')
    return (claimed_issuer or issuer), subject


def totp_kek():
    """Return the validated TOTP envelope KEK."""
    return _resolve_totp_kek()


def set_user_seed(user, seed):
    """Encrypt seed under a fresh per-user DEK, wrapping the DEK with the KEK."""
    dek = generate_dek()
    user.totp_envelope = encrypt_seed(seed, dek)
    user.totp_dek_wrapped = wrap_dek(dek, totp_kek())
    # Keep the legacy Fernet column in sync so older readers keep working.
    user.totp_secret = encrypt_secret(totp_fernet, seed)


def user_seed(user):
    """Decrypt a user's seed from the envelope, or the legacy column."""
    if user.totp_envelope and user.totp_dek_wrapped:
        dek = unwrap_dek(user.totp_dek_wrapped, totp_kek())
        return decrypt_seed(user.totp_envelope, dek)
    if user.totp_secret:
        return decrypt_secret(totp_fernet, user.totp_secret)
    return None


def clear_totp(user):
    """Forget the authenticator and every recovery code for the user."""
    user.totp_envelope = None
    user.totp_dek_wrapped = None
    user.totp_secret = None
    user.totp_enabled = False
    db.session.query(RecoveryCode).filter_by(user_id=user.id).delete(synchronize_session=False)


def verify_step_up(user, payload, correlation_id):
    """Re-authenticate a logged-in user for a sensitive authenticator action."""
    password = str(payload.get('password') or '')
    code = str(payload.get('code') or '')
    if user.password_hash:
        try:
            if not ph.verify(user.password_hash, password):
                return False, 'invalid credentials', 403
        except (VerifyMismatchError, VerificationError):
            return False, 'invalid credentials', 403
    try:
        seed = user_seed(user)
    except InvalidToken:
        log('totp_decrypt_failed', user.id, correlation_id)
        return (False,
                'authenticator data cannot be decrypted; an administrator must run recovery',
                409)
    proof = bool(seed) and pyotp.TOTP(seed).verify(code.replace(' ', ''), valid_window=1)
    if not proof and code:
        proof = consume_recovery_code(user, code)
    if not proof:
        return False, 'invalid authenticator or recovery code', 403
    return True, None, 200


# --- device authorization helpers -------------------------------------------------

def _shared_device_query(user_id):
    return select(DeviceShare.device_id).where(DeviceShare.user_id == user_id)


def _shared_folder_query(user_id):
    return select(FolderShare.folder_id).where(FolderShare.user_id == user_id)


def _group_device_query(user_id):
    return (select(GroupDevice.device_id)
            .join(GroupMember, GroupMember.group_id == GroupDevice.group_id)
            .where(GroupMember.user_id == user_id))


def visible_devices(user):
    """Devices the session may read.

    owner/admin/auditor see the whole inventory. Everyone else sees devices
    they own, devices shared with them directly, and devices inside a folder
    shared with them. This is the single source of truth for list/search.
    """
    if user.role in ('owner', 'admin', 'auditor'):
        return Device.query
    return Device.query.filter(or_(
        Device.owner_id == user.id,
        Device.id.in_(_shared_device_query(user.id)),
        Device.id.in_(_group_device_query(user.id)),
        and_(Device.folder_id.isnot(None), Device.folder_id.in_(_shared_folder_query(user.id))),
    ))


def can_manage_device(user, device):
    return user.role in ('owner', 'admin') or device.owner_id == user.id


def can_manage_folder(user, folder):
    return user.role in ('owner', 'admin') or folder.owner_id == user.id


def can_access_device(user, device, permission='read'):
    if not user or not user.active:
        return False
    if can_manage_device(user, device):
        return True
    if permission == 'read' and user.role == 'auditor':
        return True
    direct = DeviceShare.query.filter_by(device_id=device.id, user_id=user.id).first()
    folder = None
    if device.folder_id is not None:
        folder = FolderShare.query.filter_by(folder_id=device.folder_id, user_id=user.id).first()
    if permission == 'read' and (direct or folder):
        return True
    if permission == 'control' and any(
            share.permission == 'control' for share in (direct, folder) if share):
        return True
    # Group membership grants read on shared devices; the group owner/admin
    # additionally gets control. Operators only share devices they own.
    group_roles = [row[0] for row in
                   (db.session.query(GroupMember.role)
                    .join(GroupDevice, GroupDevice.group_id == GroupMember.group_id)
                    .filter(GroupDevice.device_id == device.id,
                            GroupMember.user_id == user.id).all())]
    if group_roles:
        if permission == 'read':
            return True
        return any(role in ('owner', 'admin') for role in group_roles)
    return False


def _favorite_ids(user_id):
    return {row.device_id for row in DeviceFavorite.query.filter_by(user_id=user_id).all()}


def _parse_rdp_settings(raw):
    if not raw:
        return {}
    try:
        import json
        val = json.loads(raw)
        return val if isinstance(val, dict) else {}
    except Exception:
        return {}

def _device_json(device, favorite_ids=None):
    payload = {
        'id': device.id,
        'name': device.name,
        'protocol': device.protocol,
        'host': device.host,
        'owner_id': device.owner_id,
        'folder_id': device.folder_id,
        'notes': device.notes,
        'tags': [tag.tag for tag in device.tags],
        'last_seen': _as_utc(device.last_seen).isoformat() if device.last_seen else None,
        'guac_connection_id': device.guac_connection_id,
        'has_credentials': bool(getattr(device, 'rdp_username', None)),
        'rdp_settings': _parse_rdp_settings(getattr(device, 'rdp_settings', None)),
        'rdp_domain': getattr(device, 'rdp_domain', None),
        'rdp_username': getattr(device, 'rdp_username', None),
    }
    if favorite_ids is not None:
        payload['favorite'] = device.id in favorite_ids
    owner = db.session.get(User, device.owner_id) if device.owner_id else None
    payload['owner'] = owner.email if owner else None
    return payload


def device_json(device):
    """P0-compatible device payload (superset of the P1 serializer)."""
    return _device_json(device, set())


def _parse_protocol(raw, default='ssh'):
    value = _normalize_protocol(raw) if raw is not None else default
    if not value:
        value = default
    if value not in DEVICE_PROTOCOLS:
        return None, 'protocol must be one of ' + ', '.join(DEVICE_PROTOCOLS)
    return value, None


def _normalize_protocol(raw):
    return str(raw or '').strip().lower()


def _validate_device_target(protocol, host):
    """Validate a saved host for its protocol.

    RustDesk stores a client-side peer ID, not a host the NEXUS server dials,
    so it must never be resolved or sent to netguard. Every server-dialled
    protocol still goes through validate_device_host.
    """
    if protocol == 'rustdesk':
        value = (host or '').strip()
        if not value or not RUSTDESK_ID_RE.match(value) or value in ('.', '..'):
            return False, 'rustdesk_invalid'
        return True, ''
    return validate_device_host(host)


def _normalize_tag(raw):
    return ' '.join(str(raw or '').strip().lower().split())


def _parse_tags(raw):
    """Accept a JSON array, a comma-separated string, or null."""
    if raw is None:
        return [], None
    if isinstance(raw, str):
        values = raw.split(',')
    elif isinstance(raw, (list, tuple)):
        values = []
        for item in raw:
            if not isinstance(item, str):
                return None, 'tags must be strings'
            values.extend(item.split(','))
    else:
        return None, 'tags must be a list or comma-separated string'
    tags, seen = [], set()
    for value in values:
        tag = _normalize_tag(value)
        if not tag:
            continue
        if len(tag) > MAX_TAG_LENGTH:
            return None, f'tags must be at most {MAX_TAG_LENGTH} characters'
        if tag not in seen:
            seen.add(tag)
            tags.append(tag)
    if len(tags) > MAX_TAGS_PER_DEVICE:
        return None, f'at most {MAX_TAGS_PER_DEVICE} tags are allowed'
    return tags, None


def _parse_notes(raw):
    if raw is None:
        return None, None
    if not isinstance(raw, str):
        return None, 'notes must be a string'
    notes = raw.strip()
    if len(notes) > MAX_NOTES_LENGTH:
        return None, f'notes must be at most {MAX_NOTES_LENGTH} characters'
    return notes or None, None


def _replace_tags(device, tags):
    """Reconcile tag rows in place so an unchanged tag is never deleted then
    re-inserted in the same flush (which would trip the unique constraint)."""
    existing = {tag.tag: tag for tag in list(device.tags)}
    wanted = set(tags)
    for tag in list(device.tags):
        if tag.tag not in wanted:
            device.tags.remove(tag)
    for tag in tags:
        if tag not in existing:
            device.tags.append(DeviceTag(tag=tag))


def _like_escape(value):
    return value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')


def _is_truthy(value):
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def _json_body():
    return request.get_json(silent=True) or request.form


def _api_error(message, status=400):
    return jsonify({'error': message}), status


# --- Guacamole gateway (server-side authorization) --------------------------------

def guac_config():
    """Read gateway settings at call time so tests and restarts see changes."""
    return {
        'api_url': (os.environ.get('GUAC_API_URL') or '').strip().rstrip('/'),
        'admin_user': (os.environ.get('GUAC_ADMIN_USER') or '').strip(),
        'admin_pass': os.environ.get('GUAC_ADMIN_PASS') or '',
        'ttl': _bounded_int_env('GUAC_TOKEN_TTL', 60, 15),
    }


def guac_configured():
    config = guac_config()
    return bool(config['api_url'] and config['admin_user'] and config['admin_pass'])


def ssh_known_hosts_mode():
    """Return the server-side SSH host-key policy: 'strict' or 'accept-new'.

    Strict is the default and also the fail-closed choice for an unrecognised
    value. In strict mode a browser-supplied host key is never trusted; the P2
    transport must verify the host against a server-managed known_hosts store.
    """
    raw = (os.environ.get('SSH_KNOWN_HOSTS_STRICT') or '').strip().lower()
    if raw in SSH_PERMISSIVE_VALUES:
        return 'accept-new'
    if raw in SSH_STRICT_VALUES:
        return 'strict'
    return 'strict'


def ssh_launch_ttl():
    return _bounded_int_env('SSH_LAUNCH_TTL', 3600, 60)


class GuacError(Exception):
    """Gateway failure with a stable, non-secret code for JSON responses."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _guac_request_json(config, path, *, method='GET', payload=None, form=None):
    data = None
    headers = {'Accept': 'application/json'}
    if form is not None:
        # Guacamole's /api/tokens endpoint reads form parameters, not JSON.
        data = urlencode(form).encode('utf-8')
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    elif payload is not None:
        data = json.dumps(payload).encode('utf-8')
        headers['Content-Type'] = 'application/json'
    request_obj = urllib.request.Request(config['api_url'] + path, data=data,
                                         method=method, headers=headers)
    try:
        # The base URL is operator-configured GUAC_API_URL, never user input.
        with urllib.request.urlopen(request_obj, timeout=GUAC_HTTP_TIMEOUT) as response:  # nosec B310
            raw = response.read(1024 * 1024)
    except urllib.error.HTTPError as error:
        # Never surface the response body: it may contain gateway internals.
        raise GuacError('guac_http_' + str(error.code)) from None
    except (urllib.error.URLError, OSError, ValueError):
        raise GuacError('guac_unreachable') from None
    try:
        parsed = json.loads(raw.decode('utf-8'))
    except (UnicodeError, ValueError):
        raise GuacError('guac_invalid_response') from None
    if not isinstance(parsed, dict):
        raise GuacError('guac_invalid_response')
    return parsed


def _guac_authenticate(config):
    try:
        payload = _guac_request_json(
            config, '/api/tokens', method='POST',
            form={'username': config['admin_user'], 'password': config['admin_pass']},
        )
    except GuacError:
        raise GuacError('guac_auth_failed') from None
    token = payload.get('authToken')
    if not isinstance(token, str) or not token:
        raise GuacError('guac_auth_failed')
    # Guacamole reports the active data source (for example "postgresql").
    data_source = payload.get('dataSource')
    if not isinstance(data_source, str) or not data_source:
        data_source = GUAC_DEFAULT_DATA_SOURCE
    return token, data_source


def _guac_fetch_connection(config, auth_token, data_source, connection_id):
    if not connection_id:
        return None
    path = f'/api/session/data/{quote(data_source, safe="")}/connections/{quote(connection_id, safe="")}'
    path += '?token=' + quote(auth_token, safe='')
    try:
        return _guac_request_json(config, path)
    except GuacError:
        raise GuacError('guac_connection_unavailable') from None


def _guac_client_url(config, auth_token, connection_id):
    query = 'token=' + quote(auth_token, safe='')
    if connection_id:
        query += '&id=' + quote(connection_id, safe='')
    return config['api_url'] + '/#/?' + query


def _guac_ref(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _parse_guac_connection_id(raw):
    if raw is None or raw == '':
        return None, None
    if not isinstance(raw, str):
        return None, 'guac_connection_id must be a string'
    value = raw.strip()
    if not value:
        return None, None
    if not GUAC_CONNECTION_ID_RE.match(value):
        return None, 'guac_connection_id is invalid'
    return value, None


def _session_json(remote):
    return {
        'id': remote.id,
        'user_id': remote.user_id,
        'device_id': remote.device_id,
        'protocol': remote.protocol,
        'status': remote.status,
        'started_at': _as_utc(remote.started_at).isoformat() if remote.started_at else None,
        'ended_at': _as_utc(remote.ended_at).isoformat() if remote.ended_at else None,
        'expires_at': _as_utc(remote.expires_at).isoformat() if remote.expires_at else None,
    }


def _audit_json(row):
    """Audit row safe for the workspace UI.

    Only canonical identity columns are exposed: meta_json, correlation_id,
    ip and detail never leave the server, so a redaction regression in
    log_redacted() cannot leak through the read API.
    """
    return {
        'id': row.id,
        'event': row.event,
        'user_id': row.user_id,
        'timestamp': _as_utc(row.timestamp).isoformat() if row.timestamp else None,
    }

def _guac_unconfigured_response():
    return jsonify({
        'error': 'guac_unconfigured',
        'detail': ('Remote desktop gateway is not configured. Set GUAC_API_URL, '
                   'GUAC_ADMIN_USER and GUAC_ADMIN_PASS on the NEXUS server.'),
        'instructions': ('Deploy the Guacamole stack independently, set the '
                         'GUAC_* variables, and assign guac_connection_id to the RDP or VNC device.'),
    }), 503


# --- request body guard -----------------------------------------------------------

@app.before_request
def _require_json_object():
    """Reject non-object JSON bodies before any handler runs."""
    if request.method in ('POST', 'PUT', 'PATCH') and request.is_json:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({'error': 'expected a JSON object'}), 400
    return None


# --- request security headers -----------------------------------------------------

@app.after_request
def headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Frame-Options'] = 'DENY'
    # 'wasm-unsafe-eval' compiles the pinned IronRDP module; it is not
    # 'unsafe-eval' and does not allow inline script or a CDN. It is added
    # only while the native viewer is enabled, so the default deployment keeps
    # the stricter script-src 'self'.
    script_src = "'self'"
    if native_remote_enabled():
        script_src += " 'wasm-unsafe-eval'"
    # Devolutions Gateway (IronRDP option b) is reached directly by the
    # browser, so its origin must be in connect-src when configured.
    connect_src = "'self'"
    proxy_url = (os.environ.get('NEXUS_IRONRDP_PROXY_URL') or '').strip()
    if proxy_url:
        try:
            from urllib.parse import urlparse as _up
            _parsed = _up(proxy_url)
            if _parsed.scheme and _parsed.netloc:
                connect_src += " %s://%s" % (_parsed.scheme, _parsed.netloc)
        except ValueError:
            pass
    response.headers['Content-Security-Policy'] = (
        f"default-src 'self'; script-src {script_src}; style-src 'self'; "
        f"img-src 'self' data:; connect-src {connect_src}; base-uri 'none'; "
        "object-src 'none'; frame-ancestors " + ("'self'" if request.path.startswith('/admin/settings') else "'none'") + "; form-action 'self'")
    response.headers['Cache-Control'] = 'no-store'
    if request.is_secure:
        # ProxyFix's x_proto makes this follow X-Forwarded-Proto from the
        # trusted TLS proxy; browsers ignore HSTS received over plain HTTP.
        response.headers['Strict-Transport-Security'] = (
            'max-age=31536000; includeSubDomains')
    return response


def _database_ready():
    """True when the app can open a connection and run a trivial query."""
    try:
        with db.engine.connect() as connection:
            connection.execute(select(1))
        return True
    except Exception:
        return False


def _redis_ready(uri):
    """Probe the shared rate-limit backend without ever echoing the URI.

    Returns 'ok', 'fail' or 'disabled'. memory:// is reported as disabled
    because per-process counters cannot answer for other replicas.
    """
    if not uri or uri.startswith('memory://'):
        return 'disabled'
    try:
        client = redis.Redis.from_url(uri, socket_connect_timeout=2, socket_timeout=2)
        return 'ok' if client.ping() else 'fail'
    except Exception:
        return 'fail'


@app.get('/healthz')
@limiter.exempt
def health():
    # Liveness must never depend on Redis or on request counters.
    return {'status': 'ok'}


@app.get('/readyz')
@limiter.exempt
def readyz():
    """Readiness: dependencies must be usable before traffic is routed here.

    Liveness stays on /healthz. This probe is exempt from the default limit so
    an orchestrator can poll it, and it never returns configured URIs or
    connection details.
    """
    database_ok = _database_ready()
    redis_state = _redis_ready(ratelimit_backend_uri())
    checks = {'db': 'ok' if database_ok else 'fail', 'redis': redis_state}
    ready = database_ok and redis_state in ('ok', 'disabled')
    return jsonify({'status': 'ok' if ready else 'unavailable', 'checks': checks}), (200 if ready else 503)


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('8 per minute')
def login():
    if noauth_mode_enabled():
        # No login screen while the single-admin escape hatch is on; any
        # visit to /login lands straight in the workspace as the principal.
        if _ensure_noauth_session() is not None:
            return redirect(url_for('workspace'))
    if request.method == 'POST':
        _current_correlation()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        user = db.session.query(User).filter_by(email=email, active=True).first()
        valid = False
        if user and user.password_hash:
            try:
                valid = ph.verify(user.password_hash, password)
            except (VerifyMismatchError, VerificationError):
                pass
        if valid:
            correlation = secrets.token_hex(8)
            session.clear()
            session['corr'] = correlation
            session['login_cid'] = correlation
            session['pending_uid'] = user.id
            session['pending_sv'] = user.session_version or 0
            log('password_valid', user.id, correlation)
            return redirect(url_for('mfa'))
        log('login_failed')
        flash('Invalid credentials')
    return render_template('auth.html', title='Sign in', action='login', oidc=bool(issuer))


@app.route('/mfa', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def mfa():
    if noauth_mode_enabled():
        if _ensure_noauth_session() is not None:
            return redirect(url_for('workspace'))
    user = db.session.get(User, session.get('pending_uid')) if session.get('pending_uid') else None
    if not user or not user.active:
        return redirect(url_for('login'))
    correlation_id = (session.get('corr') or session.get('login_cid')
                      or secrets.token_hex(8))
    if session.get('pending_sv') != (user.session_version or 0):
        # The account's session epoch moved after the password step
        # (admin MFA/password reset, role change, session revoke), so
        # this pending login is stale. Never mint or expose an
        # enrollment seed for it; make them prove the password again.
        # A missing pending_sv (pre-fix cookie) is treated as stale.
        log('mfa_pending_stale', user.id, correlation_id)
        session.clear()
        return redirect(url_for('login'))
    try:
        seed = user_seed(user)
    except InvalidToken:
        # KEK rotated/replaced or row corrupted: never 500, never re-enroll.
        log('totp_decrypt_failed', user.id, correlation_id)
        return render_template('auth.html', title='Authenticator recovery required',
                               action='admin_recovery',
                               correlation_id=correlation_id), 409
    if not user.totp_enabled:
        if seed is None:
            # First enrollment (or a reset that cleared it): mint the seed.
            seed = pyotp.random_base32()
            set_user_seed(user, seed)
            db.session.commit()
    elif seed is None:
        # Enabled but no readable seed: never mint a replacement silently.
        log('totp_envelope_missing', user.id, correlation_id)
        return render_template('auth.html', title='Authenticator recovery required',
                               action='admin_recovery',
                               correlation_id=correlation_id), 409
    uri = pyotp.TOTP(seed).provisioning_uri(name=user.email, issuer_name='NEXUS') if not user.totp_enabled else None
    qr_data_uri = None
    if uri:
        try:
            import base64, io
            import qrcode
            img = qrcode.make(uri)
            buf = io.BytesIO()
            img.save(buf, format='PNG')
            qr_data_uri = 'data:image/png;base64,' + base64.b64encode(buf.getvalue()).decode('ascii')
        except Exception:
            qr_data_uri = None
    if request.method == 'POST':
        code = request.form.get('code', '').replace(' ', '')
        recovery_code = request.form.get('recovery_code', '')
        if recovery_code:
            if user.totp_enabled and consume_recovery_code(user, recovery_code):
                log('recovery_code_used', user.id, correlation_id)
                return _complete_login(user, 'recovery')
        elif code and pyotp.TOTP(seed).verify(code, valid_window=1):
            first_enrollment = not user.totp_enabled
            user.totp_enabled = True
            db.session.commit()
            if first_enrollment:
                log('totp_enrolled', user.id, correlation_id)
            return _complete_login(user, 'totp')
        elif code and user.totp_enabled and consume_recovery_code(user, code):
            log('recovery_code_used', user.id, correlation_id)
            return _complete_login(user, 'recovery')
        log('mfa_failed', user.id, correlation_id)
        flash('Invalid authenticator or recovery code')
        if not recovery_code:
            # The P0 affordance treats a bad authenticator code as an
            # authentication failure; the legacy recovery_code field keeps
            # rendering the form so a mistyped recovery code can be retried.
            return render_template('auth.html', title='Authenticator verification',
                                   action='mfa',
                                   provisioning_uri=uri, secret=seed if uri else None,
                                   qr_data_uri=qr_data_uri), 401
    return render_template('auth.html', title='Authenticator verification', action='mfa',
                           provisioning_uri=uri, secret=seed if uri else None,
                           qr_data_uri=qr_data_uri)


@app.get('/oidc/start')
@limiter.limit('10 per minute')
def oidc_start():
    if noauth_mode_enabled():
        # No-auth mode disables every external sign-in path too.
        if _ensure_noauth_session() is not None:
            return redirect(url_for('workspace'))
    if not issuer:
        abort(404)
    return oauth.external.authorize_redirect(url_for('oidc_callback', _external=True))


@app.get('/oidc/callback')
@limiter.limit('10 per minute')
def oidc_callback():
    if noauth_mode_enabled():
        if _ensure_noauth_session() is not None:
            return redirect(url_for('workspace'))
    if not issuer:
        abort(404)
    token = oauth.external.authorize_access_token()
    claims = token.get('userinfo') or oauth.external.userinfo(token=token)
    token_issuer, sub = oidc_identity_from_claims(claims)
    # Identities are matched on the issuer + subject pair; email never links
    # accounts and JIT provisioning remains disabled.
    user = (db.session.query(User)
            .filter(func.rtrim(User.oidc_issuer, '/') == token_issuer,
                    User.oidc_subject == sub, User.active.is_(True))
            .first())
    if not user:
        log('oidc_unmapped')
        abort(403, 'OIDC identity not provisioned by administrator')
    correlation = _current_correlation() or secrets.token_hex(8)
    session.clear()
    session['corr'] = correlation
    session['login_cid'] = correlation
    session['pending_uid'] = user.id
    session['pending_sv'] = user.session_version or 0
    log('oidc_valid', user.id, correlation)
    return redirect(url_for('mfa'))


@app.post('/logout')
@require_auth
def logout():
    uid = current_user().id
    revoke_session(session.get('sid'))
    log('logout', uid)
    session.clear()
    return redirect(url_for('login'))


# Native viewer gate. Off by default: the IronRDP/noVNC bundles are pinned
# but not vendored, so the mount stays unreachable until an operator opts in.
NATIVE_REMOTE_FLAG_ENV = 'NEXUS_NATIVE_REMOTE_ENABLED'
NATIVE_REMOTE_TRUTHY = frozenset({'1', 'true', 'yes', 'on'})
IRONRDP_PIN = 'ironrdp-v0.17.0'
IRONRDP_PKG_URL = '/static/js/remote/ironrdp-pkg/'
IRONRDP_REAL_ASSETS = ('iron-remote-desktop.js', 'iron-remote-desktop-rdp.js')
IRONRDP_STUB_ASSETS = ('manifest.json', 'ironrdp-stub.js', 'ironrdp-stub.wasm')
NOVNC_PIN = 'v1.7.0'


def native_remote_enabled():
    """Whether the native viewer mount is enabled for this request."""
    return (os.environ.get(NATIVE_REMOTE_FLAG_ENV, '').strip().lower()
            in NATIVE_REMOTE_TRUTHY)


@app.post('/api/devices/<int:device_id>/rdp-preflight')
@require_auth
def rdp_preflight(device_id):
    """Issue a short-lived Devolutions Gateway launch for an RDP device.

    P2 option (b): the browser receives only a proxy credential and an
    association token; the real target credential is pushed to the Gateway
    preflight API and never leaves the server. Guacamole remains the default
    provider; this endpoint is only used when NEXUS_RDP_PROVIDER=ironrdp.
    """
    if (app.config.get('NEXUS_RDP_PROVIDER') or '').strip().lower() != 'ironrdp':
        return _api_error('IronRDP provider is not enabled', 404)
    user = current_user()
    device = db.session.get(Device, device_id)
    if device is None:
        return _api_error('device not found', 404)
    if str(device.protocol or '').strip().upper() != 'RDP':
        return _api_error('device is not an RDP device')
    if not can_access_device(user, device, 'read'):
        return _api_error('forbidden', 403)
    # Protocol-scoped share restriction (P3).
    share = DeviceShare.query.filter_by(device_id=device.id,
                                       user_id=user.id).first()
    if (share is not None and share.protocols is not None
            and 'rdp' not in [str(p).strip().lower() for p in share.protocols]):
        return _api_error('protocol_not_allowed', 403)

    from app.egress import resolve_validated_address
    from app.providers.rdp import load_credentials
    from app.ironrdp import TokenError, provision_credentials, sign_association

    proxy_url = (app.config.get('NEXUS_IRONRDP_PROXY_URL') or '').strip()
    if not proxy_url.startswith(('ws://', 'wss://')):
        return _api_error('IronRDP proxy URL is not configured', 503)

    from app.providers.rdp import _stored_addresses as _rdp_stored
    stored = _rdp_stored(device)
    ip_literal = resolve_validated_address(device.host, protocol='rdp',
                                           port=3389, stored=stored)
    if not ip_literal:
        return _api_error('target_not_allowed', 403)
    # Prefer credentials stored on the device (encrypted at rest); fall back
    # to the env-based store for backwards compatibility.
    creds = None
    if getattr(device, 'rdp_username', None):
        try:
            pw = ''
            if getattr(device, 'rdp_password_enc', None):
                pw = decrypt_secret(totp_fernet, device.rdp_password_enc)
            from app.providers.rdp import RDPCredentials
            creds = RDPCredentials(username=device.rdp_username, password=pw,
                                   domain=getattr(device, 'rdp_domain', '') or '',
                                   passwordless=False)
        except Exception:
            creds = None
    if creds is None:
        try:
            creds = load_credentials(int(device.id), device.host, ip_literal)
        except Exception:
            return _api_error('credential_required', 400)
    if creds is None or not creds.username or creds.passwordless:
        return _api_error('credential_required', 400)
    try:
        token = sign_association(app, ip_literal, 3389)
        proxy_user, proxy_password = provision_credentials(
            app, token, creds.username, creds.password)
    except TokenError:
        return _api_error('gateway_unavailable', 503)

    log_redacted('ironrdp_credentials_issued', user.id, meta={
        'device_id': int(device.id), 'outcome': 'success'})
    return jsonify({
        'kind': 'ironrdp',
        'token': token,
        'proxy_url': proxy_url,
        'destination': f'{ip_literal}:3389',
        'username': proxy_user,
        'password': proxy_password,
        'retryable': False,
    })


@app.get(IRONRDP_PKG_URL)
@limiter.exempt
def ironrdp_bundle_manifest():
    """Same-origin manifest for the pinned (stubbed) IronRDP bundle.

    A directory URL has no index in Flask's static route, so this names the
    pinned build and its assets. The global CSP still applies to the response.
    """
    base = IRONRDP_PKG_URL + IRONRDP_PIN + '/'
    return {
        'pin': IRONRDP_PIN,
        'status': 'stub',
        'base': base,
        'assets': {name: base + name for name in IRONRDP_STUB_ASSETS},
    }


def _workspace_device_id():
    """The ?device=<id> argument, or None when absent/malformed.

    Only a numeric id is read. The socket URL is built server-side, so a
    caller-supplied URL can never become the gateway endpoint.
    """
    raw = (request.args.get('device') or '').strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    return None


@app.get('/')
@require_auth
def workspace():
    device_id = _workspace_device_id()
    device = db.session.get(Device, device_id) if device_id else None
    # Mount only the viewer the saved device actually needs, and only when the
    # caller may read that device; the gateway re-checks on the handshake.
    protocol = None
    if device is not None and can_access_device(current_user(), device, 'read'):
        protocol = _normalize_protocol(device.protocol)
    user = current_user()
    return render_template(
        'workspace.html', signed_in_email=user.email,
        # Only global admins may open /admin/settings; the route re-checks with
        # require_permission('admin:users'), so the link is a convenience only.
        can_admin_users=has_permission(user, 'admin:users'),
        rdp_provider=(app.config.get('NEXUS_RDP_PROVIDER') or 'guacamole').strip().lower(),
        native_remote_enabled=native_remote_enabled(),
        native_remote_protocol=protocol,
        native_remote_device_id=device_id or '',
        ironrdp_pin=IRONRDP_PIN,
        novnc_pin=NOVNC_PIN,
        novnc_socket_url=(f'/ws/remote/vnc/{device_id}'
                          if device_id and protocol == 'vnc' else ''))


# --- account lifecycle ------------------------------------------------------------

@app.get('/api/me')
@require_permission('account:self')
def api_me():
    user = current_user()
    perms = ROLE_PERMISSIONS.get(user.role, frozenset())
    return jsonify({
        'id': user.id,
        'email': user.email,
        'role': user.role,
        'active': user.active,
        'mfa_enabled': user.totp_enabled,
        'permissions': sorted(perms),
    })


@app.post('/account/password')
@require_permission('account:self')
def change_password():
    user = current_user()
    body = _json_body()
    current_password = body.get('current_password', '')
    new_password = body.get('new_password', '')
    if not user.password_hash:
        return _api_error('password login is not configured for this account', 400)
    try:
        if not ph.verify(user.password_hash, current_password):
            return _api_error('current password is incorrect', 403)
    except (VerifyMismatchError, VerificationError):
        return _api_error('current password is incorrect', 403)
    if len(new_password) < 12:
        return _api_error('new password must be at least 12 characters', 400)
    user.password_hash = ph.hash(new_password)
    user.session_version += 1
    db.session.commit()
    session['sv'] = user.session_version
    log('password_changed', user.id)
    return jsonify({'status': 'ok', 'sessions_revoked': True})


@app.post('/account/mfa/reset')
@require_permission('account:self')
def reset_own_mfa():
    """Verified self-service TOTP reset: current password required."""
    user = current_user()
    password = _json_body().get('current_password', '')
    try:
        valid = bool(user.password_hash) and ph.verify(user.password_hash, password)
    except (VerifyMismatchError, VerificationError):
        valid = False
    if not valid:
        return _api_error('current password is incorrect', 403)
    user.totp_secret = None
    user.totp_enabled = False
    RecoveryCode.query.filter_by(user_id=user.id).delete()
    user.session_version += 1
    db.session.commit()
    session.clear()
    log('mfa_reset_self', user.id)
    return jsonify({'status': 'ok', 're_enroll': True})


@app.post('/account/recovery-codes')
@require_permission('account:self')
def regenerate_recovery_codes():
    user = current_user()
    password = _json_body().get('current_password', '')
    try:
        valid = bool(user.password_hash) and ph.verify(user.password_hash, password)
    except (VerifyMismatchError, VerificationError):
        valid = False
    if not valid:
        return _api_error('current password is incorrect', 403)
    codes = issue_recovery_codes(user)
    log('recovery_codes_issued', user.id)
    return jsonify({'status': 'ok', 'codes': codes})


@app.post('/account/logout-all')
@require_permission('account:self')
def logout_all():
    user = current_user()
    user.session_version += 1
    db.session.commit()
    log('sessions_revoked_self', user.id)
    session.clear()
    return redirect(url_for('login'))


# --- device API (server-side authorization) ---------------------------------------

@app.get('/api/devices')
@require_permission('device:read')
def list_devices():
    """Inventory search. Filters compose and always run inside visible_devices()."""
    user = current_user()
    query = visible_devices(user)

    q = (request.args.get('q') or '').strip()
    if q:
        if len(q) > 200:
            return _api_error('q is too long')
        pattern = '%' + _like_escape(q.lower()) + '%'
        tag_ids = select(DeviceTag.device_id).where(func.lower(DeviceTag.tag).like(pattern, escape='\\'))
        query = query.filter(or_(
            func.lower(Device.name).like(pattern, escape='\\'),
            func.lower(func.coalesce(Device.host, '')).like(pattern, escape='\\'),
            func.lower(func.coalesce(Device.notes, '')).like(pattern, escape='\\'),
            Device.id.in_(tag_ids),
        ))

    raw_protocol = request.args.get('protocol')
    if raw_protocol is not None:
        protocol, error = _parse_protocol(raw_protocol)
        if error:
            return _api_error(error)
        query = query.filter(Device.protocol == protocol)

    raw_tag = request.args.get('tag')
    if raw_tag is not None and raw_tag.strip():
        tag = _normalize_tag(raw_tag)
        if len(tag) > MAX_TAG_LENGTH:
            return _api_error(f'tag must be at most {MAX_TAG_LENGTH} characters')
        query = query.filter(Device.id.in_(select(DeviceTag.device_id).where(DeviceTag.tag == tag)))

    raw_folder = request.args.get('folder')
    if raw_folder is not None and raw_folder.strip():
        try:
            folder_id = int(raw_folder)
        except (TypeError, ValueError):
            return _api_error('folder must be an integer')
        query = query.filter(Device.folder_id == folder_id)

    raw_favorite = request.args.get('favorite')
    if raw_favorite is not None and raw_favorite.strip():
        favorite_ids = select(DeviceFavorite.device_id).where(DeviceFavorite.user_id == user.id)
        if _is_truthy(raw_favorite):
            query = query.filter(Device.id.in_(favorite_ids))
        elif raw_favorite.strip().lower() in ('0', 'false', 'no', 'off'):
            query = query.filter(~Device.id.in_(favorite_ids))
        else:
            return _api_error('favorite must be 0 or 1')

    favorites = _favorite_ids(user.id)
    return jsonify({'devices': [_device_json(d, favorites) for d in query.order_by(Device.id).all()]})


@app.post('/api/devices')
@require_permission('device:write')
@limiter.limit('20 per minute', key_func=rate_limit_identity)
def create_device():
    user = current_user()
    body = _json_body()
    raw_name = body.get('name')
    name = raw_name.strip() if isinstance(raw_name, str) else ''
    if not name:
        return _api_error('name is required')
    protocol, error = _parse_protocol(body.get('protocol'), 'ssh')
    if error:
        return _api_error(error)
    tags, error = _parse_tags(body.get('tags'))
    if error:
        return _api_error(error)
    notes, error = _parse_notes(body.get('notes'))
    if error:
        return _api_error(error)
    guac_connection_id, error = _parse_guac_connection_id(body.get('guac_connection_id'))
    if error:
        return _api_error(error)
    folder_id = body.get('folder_id')
    if folder_id is not None:
        try:
            folder_id = int(folder_id)
        except (TypeError, ValueError):
            return _api_error('folder_id must be an integer')
        folder = db.session.get(DeviceFolder, folder_id)
        if not folder or not can_manage_folder(user, folder):
            return _api_error('folder not found or not owned by you', 403)
    host = (body.get('host') or '').strip() or None
    if host:
        host = _normalized_host(host)
    validated_addresses = None
    if host:
        if protocol == 'rustdesk':
            # RustDesk stores a peer id, never a host the server dials.
            allowed, reason = _validate_device_target(protocol, host)
            if not allowed:
                log('device_host_rejected', user.id, detail=reason)
                return _api_error('RustDesk ID is invalid')
        else:
            # Netguard refuses link-local/metadata names outright; an
            # explicitly allowlisted host skips it so the egress policy (and
            # its two-lookup rebinding check) owns the destination.
            if not is_host_allowed(host):
                allowed, reason = _validate_device_target(protocol, host)
                if not allowed:
                    log('device_host_rejected', user.id, detail=reason)
                    return _api_error('host is not a permitted destination', 400)
            answers = resolve_validated_answers(host, protocol=protocol)
            if answers is None:
                # Deny-by-default egress policy (app/egress.py): no intranet,
                # loopback, link-local, CGNAT or metadata destinations unless
                # explicitly allowlisted; no DNS answers that change under us.
                log('device_host_rejected', user.id, detail='egress')
                return _api_error('host is not a permitted destination', 400)
            validated_addresses = json.dumps(list(answers)) if answers else None
    # Optional RDP credentials / settings supplied at creation time.
    _create_username = None
    _create_password_enc = None
    _create_domain = None
    _create_rdp_settings = None
    if isinstance(body.get('credentials'), dict):
        c = body.get('credentials')
        _create_username = (c.get('username') or '').strip() or None
        _create_domain = (c.get('domain') or '').strip() or None
        if isinstance(c.get('password'), str):
            _create_password_enc = encrypt_secret(totp_fernet, c.get('password')) if c.get('password') != '' else None
    if isinstance(body.get('rdp_settings'), dict):
        import json as _j
        _create_rdp_settings = _j.dumps(body.get('rdp_settings'))
    # Ownership is always derived from the authenticated session.
    device = Device(name=name, protocol=protocol, host=host, owner_id=user.id, folder_id=folder_id,
                    notes=notes, guac_connection_id=guac_connection_id,
                    validated_addresses=validated_addresses,
                    rdp_username=_create_username, rdp_password_enc=_create_password_enc,
                    rdp_domain=_create_domain, rdp_settings=_create_rdp_settings)
    _replace_tags(device, tags)
    db.session.add(device)
    db.session.commit()
    log('device_created', user.id, detail=protocol)
    return jsonify(_device_json(device, set())), 201


@app.patch('/api/devices/<int:device_id>')
@app.put('/api/devices/<int:device_id>')
@require_permission('device:write')
def update_device(device_id):
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_manage_device(user, device):
        return _api_error('forbidden', 403)
    body = _json_body()
    # Validate every supplied field before touching the record so a rejected
    # value never leaves a half-applied row in the session.
    name = None
    if 'name' in body:
        raw_name = body.get('name')
        name = raw_name.strip() if isinstance(raw_name, str) else ''
        if not name:
            return _api_error('name cannot be empty')
    protocol = None
    if 'protocol' in body:
        protocol, error = _parse_protocol(body.get('protocol'), 'ssh')
        if error:
            return _api_error(error)
    tags = None
    if 'tags' in body:
        tags, error = _parse_tags(body.get('tags'))
        if error:
            return _api_error(error)
    notes = None
    if 'notes' in body:
        notes, error = _parse_notes(body.get('notes'))
        if error:
            return _api_error(error)
    guac_connection_id = None
    if 'guac_connection_id' in body:
        guac_connection_id, error = _parse_guac_connection_id(body.get('guac_connection_id'))
        if error:
            return _api_error(error)
    host = None
    if 'host' in body:
        host = (body.get('host') or '').strip() or None
        if host:
            host = _normalized_host(host)
        if host:
            target_protocol = protocol if protocol is not None else device.protocol
            allowed, reason = _validate_device_target(target_protocol, host)
            if not allowed:
                log('device_host_rejected', user.id, detail=reason)
                if reason == 'rustdesk_invalid':
                    return _api_error('RustDesk ID is invalid')
                return _api_error('host is not a permitted destination', 400)

    if name is not None:
        device.name = name
    if protocol is not None:
        device.protocol = protocol
    if tags is not None:
        _replace_tags(device, tags)
    if notes is not None:
        device.notes = notes
    if 'host' in body:
        device.host = host
    if 'guac_connection_id' in body:
        device.guac_connection_id = guac_connection_id
    if 'rdp_settings' in body:
        import json
        val = body.get('rdp_settings')
        if isinstance(val, dict):
            device.rdp_settings = json.dumps(val)
        elif val is None:
            device.rdp_settings = None
    if 'credentials' in body:
        creds = body.get('credentials')
        if isinstance(creds, dict):
            if 'username' in creds:
                device.rdp_username = (creds.get('username') or '').strip() or None
            if 'domain' in creds:
                device.rdp_domain = (creds.get('domain') or '').strip() or None
            if 'password' in creds and isinstance(creds.get('password'), str):
                pw = creds.get('password')
                device.rdp_password_enc = encrypt_secret(totp_fernet, pw) if pw != '' else None
    db.session.commit()
    log('device_updated', user.id)
    return jsonify(_device_json(device, _favorite_ids(user.id)))


@app.delete('/api/devices/<int:device_id>')
@require_permission('device:write')
def delete_device(device_id):
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_manage_device(user, device):
        return _api_error('forbidden', 403)
    DeviceShare.query.filter_by(device_id=device.id).delete()
    DeviceFavorite.query.filter_by(device_id=device.id).delete()
    DeviceTag.query.filter_by(device_id=device.id).delete()
    db.session.delete(device)
    db.session.commit()
    log('device_deleted', user.id)
    return jsonify({'status': 'ok'})


@app.get('/api/devices/<int:device_id>')
@require_permission('device:read')
def get_device(device_id):
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_access_device(user, device, 'read'):
        return _api_error('forbidden', 403)
    return jsonify(_device_json(device, _favorite_ids(user.id)))


@app.post('/api/devices/<int:device_id>/favorite')
@require_permission('device:write')
def favorite_device(device_id):
    """Favorites are personal, but auditors stay strictly read-only."""
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_access_device(user, device, 'read'):
        return _api_error('forbidden', 403)
    existing = DeviceFavorite.query.filter_by(user_id=user.id, device_id=device.id).first()
    if not existing:
        db.session.add(DeviceFavorite(user_id=user.id, device_id=device.id))
        db.session.commit()
        log('device_favorited', user.id)
    return jsonify({'status': 'ok', 'favorite': True})


@app.delete('/api/devices/<int:device_id>/favorite')
@require_permission('device:write')
def unfavorite_device(device_id):
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_access_device(user, device, 'read'):
        return _api_error('forbidden', 403)
    DeviceFavorite.query.filter_by(user_id=user.id, device_id=device.id).delete()
    db.session.commit()
    log('device_unfavorited', user.id)
    return jsonify({'status': 'ok', 'favorite': False})


@app.get('/api/devices/<int:device_id>/shares')
@require_permission('device:share')
def list_device_shares(device_id):
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_manage_device(user, device):
        return _api_error('forbidden', 403)
    shares = DeviceShare.query.filter_by(device_id=device.id).all()
    return jsonify({'shares': [{'user_id': s.user_id, 'permission': s.permission,
                                'protocols': s.protocols} for s in shares]})


@app.post('/api/devices/<int:device_id>/shares')
@require_permission('device:share')
def share_device(device_id):
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_manage_device(user, device):
        return _api_error('forbidden', 403)
    body = _json_body()
    try:
        target_id = int(body.get('user_id'))
    except (TypeError, ValueError):
        return _api_error('user_id must be an integer')
    target = db.session.get(User, target_id)
    permission = (body.get('permission') or 'read').strip().lower()
    if not target or not target.active:
        return _api_error('target user not found or disabled', 404)
    if target.id == user.id:
        return _api_error('cannot share a device with yourself')
    if target.id == device.owner_id:
        return _api_error('the device owner already has full access')
    if permission not in SHARE_PERMISSIONS:
        return _api_error('permission must be read or control')
    if permission == 'control' and not has_permission(user, 'device:control'):
        return _api_error('forbidden', 403)
    # Protocol-scoped grants (P3): optional list of allowed protocols.
    protocols = body.get('protocols', None)
    if protocols is not None:
        if not isinstance(protocols, list) or not protocols:
            return _api_error('protocols must be a non-empty list')
        normalised = sorted({str(p).strip().lower() for p in protocols})
        if any(p not in DEVICE_PROTOCOLS for p in normalised):
            return _api_error('unknown protocol in protocols')
        protocols = normalised
    share = DeviceShare.query.filter_by(device_id=device.id, user_id=target.id).first()
    if share:
        share.permission = permission
        if protocols is not None:
            share.protocols = protocols
    else:
        db.session.add(DeviceShare(device_id=device.id, user_id=target.id,
                                  permission=permission, protocols=protocols))
    db.session.commit()
    log('device_shared', user.id, detail=permission)
    return jsonify({'status': 'ok', 'user_id': target.id, 'permission': permission,
                    'protocols': share.protocols if share else protocols})


@app.delete('/api/devices/<int:device_id>/shares/<int:user_id>')
@require_permission('device:share')
def unshare_device(device_id, user_id):
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_manage_device(user, device):
        return _api_error('forbidden', 403)
    share = DeviceShare.query.filter_by(device_id=device.id, user_id=user_id).first()
    if not share:
        return _api_error('share not found', 404)
    db.session.delete(share)
    db.session.commit()
    log('device_unshared', user.id)
    return jsonify({'status': 'ok', 'user_id': user_id})


@app.get('/api/folders')
@require_permission('device:read')
def list_folders():
    user = current_user()
    if user.role in ('owner', 'admin'):
        query = DeviceFolder.query
    else:
        query = DeviceFolder.query.filter(or_(
            DeviceFolder.owner_id == user.id,
            DeviceFolder.id.in_(_shared_folder_query(user.id)),
        ))
    return jsonify({'folders': [{'id': f.id, 'name': f.name, 'owner_id': f.owner_id} for f in query.order_by(DeviceFolder.id)]})


@app.post('/api/folders')
@require_permission('device:write')
def create_folder():
    user = current_user()
    name = (_json_body().get('name') or '').strip()
    if not name:
        return _api_error('name is required')
    folder = DeviceFolder(name=name, owner_id=user.id)
    db.session.add(folder)
    db.session.commit()
    log('folder_created', user.id)
    return jsonify({'id': folder.id, 'name': folder.name, 'owner_id': folder.owner_id}), 201


@app.get('/api/folders/<int:folder_id>/shares')
@require_permission('device:read')
def list_folder_shares(folder_id):
    user = current_user()
    folder = db.session.get(DeviceFolder, folder_id)
    if not folder:
        return _api_error('folder not found', 404)
    if not can_manage_folder(user, folder):
        return _api_error('forbidden', 403)
    shares = FolderShare.query.filter_by(folder_id=folder.id).all()
    return jsonify({'shares': [{'user_id': s.user_id, 'permission': s.permission} for s in shares]})


@app.post('/api/folders/<int:folder_id>/shares')
@require_permission('device:share')
def share_folder(folder_id):
    user = current_user()
    folder = db.session.get(DeviceFolder, folder_id)
    if not folder:
        return _api_error('folder not found', 404)
    if not can_manage_folder(user, folder):
        return _api_error('forbidden', 403)
    body = _json_body()
    try:
        target_id = int(body.get('user_id'))
    except (TypeError, ValueError):
        return _api_error('user_id must be an integer')
    target = db.session.get(User, target_id)
    permission = (body.get('permission') or 'read').strip().lower()
    if not target or not target.active:
        return _api_error('target user not found or disabled', 404)
    if target.id == user.id:
        return _api_error('cannot share a folder with yourself')
    if target.id == folder.owner_id:
        return _api_error('the folder owner already has full access')
    if permission not in SHARE_PERMISSIONS:
        return _api_error('permission must be read or control')
    if permission == 'control' and not has_permission(user, 'device:control'):
        return _api_error('forbidden', 403)
    share = FolderShare.query.filter_by(folder_id=folder.id, user_id=target.id).first()
    if share:
        share.permission = permission
    else:
        db.session.add(FolderShare(folder_id=folder.id, user_id=target.id, permission=permission))
    db.session.commit()
    log('folder_shared', user.id, detail=permission)
    return jsonify({'status': 'ok', 'user_id': target.id, 'permission': permission})


@app.delete('/api/folders/<int:folder_id>/shares/<int:user_id>')
@require_permission('device:share')
def unshare_folder(folder_id, user_id):
    user = current_user()
    folder = db.session.get(DeviceFolder, folder_id)
    if not folder:
        return _api_error('folder not found', 404)
    if not can_manage_folder(user, folder):
        return _api_error('forbidden', 403)
    share = FolderShare.query.filter_by(folder_id=folder.id, user_id=user_id).first()
    if not share:
        return _api_error('share not found', 404)
    db.session.delete(share)
    db.session.commit()
    log('folder_unshared', user.id)
    return jsonify({'status': 'ok', 'user_id': user_id})


# --- native RDP/VNC sessions (Guacamole) ------------------------------------------

def _guac_launch_device(device_id, protocol):
    """Authorize a gateway launch before any Guacamole session exists.

    Ordering matters: NEXUS permissions, device access, protocol and host
    validation all pass before the gateway is contacted. The Guacamole admin
    credentials stay in this process and are never returned to the browser.
    """
    if protocol not in GUAC_PROTOCOLS:
        raise ValueError('unsupported Guacamole protocol')
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_access_device(user, device, 'control'):
        return _api_error('forbidden', 403)
    if device.protocol != protocol:
        return _api_error(f'{protocol}-launch requires a {protocol} device')
    host = (device.host or '').strip()
    if not host:
        return _api_error('device has no host configured')
    # Re-validate immediately before dialling: DNS may have changed since the
    # device record was saved (DNS rebinding).
    allowed, reason = validate_device_host(host)
    if not allowed:
        log(f'{protocol}_launch_rejected', user.id, detail=reason)
        return _api_error('host is not permitted', 400)
    if not guac_configured():
        return _guac_unconfigured_response()
    connection_id = device.guac_connection_id
    if not connection_id:
        return _api_error('device has no Guacamole connection configured', 409)

    config = guac_config()
    ttl = config['ttl']
    launch_token = secrets.token_urlsafe(32)
    now = _utcnow()
    remote = RemoteSession(
        user_id=user.id,
        device_id=device.id,
        protocol=device.protocol,
        status='active',
        started_at=now,
        expires_at=now + timedelta(seconds=ttl),
        guac_token_ref=_guac_ref(launch_token),
    )
    db.session.add(remote)
    db.session.commit()
    log('session_start', user.id, detail=f'session={remote.id} device={device.id} protocol={protocol}')

    try:
        auth_token, data_source = _guac_authenticate(config)
        _guac_fetch_connection(config, auth_token, data_source, connection_id)
    except GuacError as error:
        # The authorization existed only for this attempt; revoke it now.
        remote.status = 'closed'
        remote.ended_at = _utcnow()
        remote.guac_token_ref = None
        db.session.commit()
        log(f'{protocol}_launch_failed', user.id, detail=f'session={remote.id} {error.code}')
        return jsonify({
            'error': 'guac_unavailable',
            'detail': f'The {protocol.upper()} gateway could not validate the session.',
        }), 502

    return jsonify({
        'launch_url': url_for('guac_launch', session_id=remote.id, t=launch_token),
        'session_id': remote.id,
        'expires_in': ttl,
        'expires_at': _session_json(remote)['expires_at'],
    })


@app.post('/api/devices/<int:device_id>/rdp-launch')
@require_permission('device:control')
def rdp_launch(device_id):
    """Authorize an RDP launch through the server-side Guacamole gateway."""
    return _guac_launch_device(device_id, 'rdp')


@app.post('/api/devices/<int:device_id>/vnc-launch')
@require_permission('device:control')
def vnc_launch(device_id):
    """Authorize a VNC launch through the same Guacamole gateway path.

    VNC and RDP share the server-side token broker; the browser still never
    sees a Guacamole credential or owns the endpoint mapping.
    """
    return _guac_launch_device(device_id, 'vnc')


# --- SSH broker (Day1 authorization stub; transport is P2) -----------------------

@app.post('/api/devices/<int:device_id>/ssh-launch')
@require_permission('device:control')
def ssh_launch(device_id):
    """Authorize an SSH session and return the browser attach stub.

    The real transport (paramiko/asyncssh plus a browser WebSocket terminal) is
    P2. Everything before the transport is real: NEXUS permissions, control
    access, protocol, host validation, known-host policy, the persisted
    RemoteSession row and audit events.
    """
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_access_device(user, device, 'control'):
        return _api_error('forbidden', 403)
    if device.protocol != 'ssh':
        return _api_error('ssh-launch requires an ssh device')
    host = (device.host or '').strip()
    if not host:
        return _api_error('device has no host configured')
    # Re-validate immediately before dialling: DNS may have changed since the
    # device record was saved (DNS rebinding).
    allowed, reason = validate_device_host(host)
    if not allowed:
        log('ssh_launch_rejected', user.id, detail=reason)
        return _api_error('host is not permitted', 400)

    mode = ssh_known_hosts_mode()
    body = _json_body()
    if not hasattr(body, 'get'):
        body = {}
    if mode == 'strict':
        supplied = [field for field in SSH_FINGERPRINT_FIELDS if body.get(field)]
        if supplied:
            log('ssh_launch_rejected', user.id, detail='browser_host_key')
            return _api_error('browser-supplied host keys are not accepted in strict known-host mode')

    ttl = ssh_launch_ttl()
    now = _utcnow()
    remote = RemoteSession(
        user_id=user.id,
        device_id=device.id,
        protocol='ssh',
        status='active',
        started_at=now,
        expires_at=now + timedelta(seconds=ttl),
        guac_token_ref=None,
    )
    db.session.add(remote)
    db.session.commit()
    log('session_start', user.id,
        detail=f'session={remote.id} device={device.id} protocol=ssh known_hosts={mode}')

    return jsonify({
        'session_id': remote.id,
        'websocket_url': url_for('ssh_attach', session_id=remote.id),
        'protocol': 'ssh',
        'transport': 'pending',
        'known_hosts_mode': mode,
        'expires_in': ttl,
        'expires_at': _session_json(remote)['expires_at'],
    })


@app.get('/ssh/<int:session_id>')
@require_auth
def ssh_attach(session_id):
    """Authorized attach stub for the future WebSocket terminal.

    The same live-login, owner, active and expiry gates as the Guacamole proxy
    apply before any transport can be opened. Until P2 lands the endpoint
    returns 501 instead of pretending to stream a shell.
    """
    user = current_user()
    remote = db.session.get(RemoteSession, session_id)
    if not remote or remote.protocol != 'ssh':
        abort(404)
    if remote.user_id != user.id and user.role not in ('owner', 'admin'):
        abort(404)
    if remote.status != 'active':
        return jsonify({'error': 'session_closed',
                        'detail': 'This SSH session is already closed.'}), 410
    if remote.expires_at and _as_utc(remote.expires_at) < _utcnow():
        remote.status = 'closed'
        remote.ended_at = _utcnow()
        db.session.commit()
        log('session_expired', user.id, detail=f'session={remote.id}')
        return jsonify({'error': 'session_expired',
                        'detail': 'This SSH session authorization has expired. Launch it again.'}), 410
    return jsonify({
        'error': 'ssh_transport_pending',
        'detail': ('The SSH transport is not implemented yet (P2). This stub proves the '
                   'authorization and session lifecycle only.'),
    }), 501


# --- RustDesk native-client launch -------------------------------------------------

@app.post('/api/devices/<int:device_id>/rustdesk-launch')
@require_permission('device:control')
def rustdesk_launch(device_id):
    """Return a native RustDesk client URI; NEXUS never embeds the stream.

    RustDesk is not proxied by NEXUS in Day 1. The response is a client-side
    deep link and operator instructions only: no password, relay key or token
    is ever placed in the browser.
    """
    user = current_user()
    device = db.session.get(Device, device_id)
    if not device:
        return _api_error('device not found', 404)
    if not can_access_device(user, device, 'control'):
        return _api_error('forbidden', 403)
    if device.protocol != 'rustdesk':
        return _api_error('rustdesk-launch requires a rustdesk device')
    remote_id = (device.host or '').strip()
    if not remote_id:
        return _api_error('device has no RustDesk ID configured')
    if not RUSTDESK_ID_RE.match(remote_id) or remote_id in ('.', '..'):
        return _api_error('RustDesk ID is invalid')

    log('rustdesk_launch', user.id, detail=f'device={device.id}')
    return jsonify({
        'client_url': 'rustdesk://' + quote(remote_id, safe=''),
        'protocol': 'rustdesk',
        'instructions': ('Open this link on a workstation with the RustDesk client installed. '
                         'The client connects through the operator-configured relay; NEXUS does '
                         'not proxy the stream and never receives the RustDesk password.'),
    })


@app.delete('/api/sessions/<int:session_id>/close')
@require_permission('workspace:use')
def close_session(session_id):
    user = current_user()
    remote = db.session.get(RemoteSession, session_id)
    if not remote:
        return _api_error('session not found', 404)
    if remote.user_id != user.id and user.role not in ('owner', 'admin'):
        return _api_error('forbidden', 403)
    if remote.status != 'closed':
        remote.status = 'closed'
        remote.ended_at = _utcnow()
        remote.guac_token_ref = None
        db.session.commit()
        log('session_end', user.id, detail=f'session={remote.id}')
    return jsonify(_session_json(remote))


@app.get('/api/sessions')
@require_permission('device:read')
def list_sessions():
    user = current_user()
    query = RemoteSession.query
    if user.role not in ('owner', 'admin'):
        query = query.filter(RemoteSession.user_id == user.id)
    rows = query.order_by(RemoteSession.id.desc()).limit(200).all()
    return jsonify({'sessions': [_session_json(row) for row in rows]})


# --- workspace audit feed ---------------------------------------------------------

@app.get('/api/audit')
@require_permission('workspace:use')
def api_audit():
    """Paginated audit feed for the workspace.

    Every authenticated user can read their own events. Roles with audit:read
    (owner, admin, auditor) see the whole workspace, matching /admin/audit and
    never widening visibility beyond what RBAC already grants.
    """
    user = current_user()
    try:
        limit = int(request.args.get('limit', '50'))
        offset = int(request.args.get('offset', '0'))
    except (TypeError, ValueError):
        return _api_error('limit and offset must be integers')
    if limit < 1 or limit > 200:
        return _api_error('limit must be between 1 and 200')
    if offset < 0:
        return _api_error('offset must be zero or greater')

    query = Audit.query
    if not has_permission(user, 'audit:read'):
        query = query.filter(Audit.user_id == user.id)
    rows = query.order_by(Audit.id.desc()).offset(offset).limit(limit + 1).all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    return jsonify({
        'events': [_audit_json(row) for row in rows],
        'pagination': {'limit': limit, 'offset': offset, 'count': len(rows), 'has_more': has_more},
    })


@app.get('/guac/<int:session_id>')
@require_auth
def guac_launch(session_id):
    """Authorized launch stub.

    Full bidirectional WebSocket tunneling is P2. This endpoint is the real
    authorization gate: a live NEXUS login, an active non-expired Session and
    the opaque launch token are all required before a gateway token is minted.
    """
    user = current_user()
    remote = db.session.get(RemoteSession, session_id)
    if not remote:
        abort(404)
    if remote.user_id != user.id and user.role not in ('owner', 'admin'):
        abort(404)
    if remote.status != 'active':
        return jsonify({'error': 'session_closed', 'detail': 'This remote session is already closed.'}), 410
    if remote.expires_at and _as_utc(remote.expires_at) < _utcnow():
        remote.status = 'closed'
        remote.ended_at = _utcnow()
        remote.guac_token_ref = None
        db.session.commit()
        log('session_expired', user.id, detail=f'session={remote.id}')
        return jsonify({'error': 'session_expired',
                        'detail': 'This remote session authorization has expired. Launch it again.'}), 410

    supplied = request.args.get('t', '')
    if not remote.guac_token_ref or not supplied or not hmac.compare_digest(remote.guac_token_ref, _guac_ref(supplied)):
        return jsonify({'error': 'invalid_launch_token',
                        'detail': 'The launch link is invalid or has already been replaced.'}), 403
    if not guac_configured():
        return _guac_unconfigured_response()

    device = db.session.get(Device, remote.device_id)
    if (remote.protocol not in GUAC_PROTOCOLS or not device
            or device.protocol != remote.protocol or not device.guac_connection_id):
        return jsonify({'error': 'guac_connection_unmapped',
                        'detail': 'The device has no server-managed Guacamole connection id.'}), 409

    config = guac_config()
    try:
        auth_token, data_source = _guac_authenticate(config)
        _guac_fetch_connection(config, auth_token, data_source, device.guac_connection_id)
    except GuacError as error:
        log('rdp_proxy_failed', user.id, detail=f'session={remote.id} {error.code}')
        return jsonify({'error': 'guac_unavailable',
                        'detail': 'The RDP gateway could not authorize the session.'}), 502
    return redirect(_guac_client_url(config, auth_token, device.guac_connection_id), code=302)


# --- administration ---------------------------------------------------------------

def _can_assign_role(actor, role):
    if role not in VALID_ROLES:
        return False
    if role in ('owner', 'admin'):
        return actor.role == 'owner'
    return True


def _owner_count():
    return User.query.filter_by(role='owner', active=True).count()


def _can_manage_target(actor, target):
    """Admins may not modify owner accounts; only owners manage owners/admins."""
    if target.role == 'owner':
        return actor.role == 'owner'
    if target.role == 'admin':
        return actor.role == 'owner'
    return True


@app.get('/admin/users')
@require_permission('admin:users')
def admin_list_users():
    users = User.query.order_by(User.id).all()
    return jsonify({'users': [
        {'id': u.id, 'email': u.email, 'role': u.role, 'active': u.active,
         'mfa_enabled': u.totp_enabled, 'oidc_bound': bool(u.oidc_subject)}
        for u in users
    ]})


@app.post('/admin/users')
@require_permission('admin:users')
def admin_create_user():
    actor = current_user()
    body = _json_body()
    email = (body.get('email') or '').strip().lower()
    role = (body.get('role') or 'operator').strip().lower()
    password = body.get('password') or ''
    if not email or '@' not in email:
        return _api_error('a valid email is required')
    if db.session.query(User).filter_by(email=email).first():
        return _api_error('user already exists', 409)
    if not _can_assign_role(actor, role):
        return _api_error('role assignment not permitted', 403)
    user = User(email=email, role=role, active=True)
    invite_token = None
    if password:
        if len(password) < 12:
            return _api_error('password must be at least 12 characters')
        user.password_hash = ph.hash(password)
    else:
        invite_token = secrets.token_urlsafe(32)
        user.invite_token_hash = hashlib.sha256(invite_token.encode('utf-8')).hexdigest()
        user.invite_expires_at = _utcnow() + timedelta(hours=48)
    db.session.add(user)
    db.session.commit()
    log('user_created', actor.id, detail=role)
    response = {'id': user.id, 'email': user.email, 'role': user.role, 'active': True}
    if invite_token:
        response['invite_token'] = invite_token
        response['invite_url'] = url_for('accept_invite', token=invite_token, _external=True)
    return jsonify(response), 201


def _target_user_or_error(user_id):
    target = db.session.get(User, user_id)
    if not target:
        return None, _api_error('user not found', 404)
    return target, None


@app.post('/admin/users/<int:user_id>/disable')
@require_permission('admin:users')
def admin_disable_user(user_id):
    actor = current_user()
    target, error = _target_user_or_error(user_id)
    if error:
        return error
    if target.id == actor.id:
        return _api_error('cannot disable your own account', 400)
    if not _can_manage_target(actor, target):
        return _api_error('not permitted to manage this account', 403)
    if target.role == 'owner' and _owner_count() <= 1:
        return _api_error('cannot disable the last owner', 400)
    target.active = False
    target.session_version += 1
    db.session.commit()
    log('user_disabled', actor.id, detail=target.email)
    return jsonify({'status': 'ok'})


@app.post('/admin/users/<int:user_id>/enable')
@require_permission('admin:users')
def admin_enable_user(user_id):
    actor = current_user()
    target, error = _target_user_or_error(user_id)
    if error:
        return error
    if not _can_manage_target(actor, target):
        return _api_error('not permitted to manage this account', 403)
    target.active = True
    db.session.commit()
    log('user_enabled', actor.id, detail=target.email)
    return jsonify({'status': 'ok'})


@app.post('/admin/users/<int:user_id>/role')
@require_permission('admin:users')
def admin_set_role(user_id):
    actor = current_user()
    target, error = _target_user_or_error(user_id)
    if error:
        return error
    role = (_json_body().get('role') or '').strip().lower()
    if not _can_manage_target(actor, target) or not _can_assign_role(actor, role):
        return _api_error('role assignment not permitted', 403)
    if target.role == 'owner' and role != 'owner' and _owner_count() <= 1:
        return _api_error('cannot demote the last owner', 400)
    target.role = role
    target.session_version += 1
    db.session.commit()
    log('user_role_changed', actor.id, detail=role)
    return jsonify({'status': 'ok', 'role': role})


@app.post('/admin/users/<int:user_id>/reset-mfa')
@require_permission('admin:users')
def admin_reset_mfa(user_id):
    actor = current_user()
    target, error = _target_user_or_error(user_id)
    if error:
        return error
    if not _can_manage_target(actor, target):
        return _api_error('not permitted to manage this account', 403)
    target.totp_secret = None
    target.totp_enabled = False
    RecoveryCode.query.filter_by(user_id=target.id).delete()
    target.session_version += 1
    db.session.commit()
    log('mfa_reset_admin', actor.id, detail=target.email)
    return jsonify({'status': 'ok', 're_enroll': True})


@app.post('/admin/users/<int:user_id>/revoke-sessions')
@require_permission('admin:users')
def admin_revoke_sessions(user_id):
    actor = current_user()
    target, error = _target_user_or_error(user_id)
    if error:
        return error
    if not _can_manage_target(actor, target):
        return _api_error('not permitted to manage this account', 403)
    target.session_version += 1
    db.session.commit()
    log('sessions_revoked_admin', actor.id, detail=target.email)
    return jsonify({'status': 'ok'})


@app.post('/admin/users/<int:user_id>/reset-password')
@require_permission('admin:users')
def admin_reset_password(user_id):
    actor = current_user()
    target, error = _target_user_or_error(user_id)
    if error:
        return error
    if not _can_manage_target(actor, target):
        return _api_error('not permitted to manage this account', 403)
    temporary_password = secrets.token_urlsafe(18)
    target.password_hash = ph.hash(temporary_password)
    target.session_version += 1
    db.session.commit()
    log('password_reset_admin', actor.id, detail=target.email)
    return jsonify({'status': 'ok', 'temporary_password': temporary_password})


def _remote_session_cap_error():
    return _api_error('value must be an integer between %d and %d'
                      % (MIN_SESSION_CAP, MAX_SESSION_CAP))


@app.get('/admin/settings')
@require_permission('admin:users')
def admin_settings():
    """HTML admin settings page; its form calls the JSON cap endpoint below.

    The page renders the effective cap so the form is correct before scripts
    run; the JS then refreshes it from /admin/settings/remote-session-cap and
    submits changes back to the same JSON route. Style and script live in
    app/static so the CSP can stay at 'self'.
    """
    from app.remote_gateway import max_sessions_per_user, invalidate_session_cap_cache
    invalidate_session_cap_cache()
    invalidate_noauth_cache()
    return render_template(
        'admin_settings.html',
        value=max_sessions_per_user(),
        min_value=MIN_SESSION_CAP,
        max_value=MAX_SESSION_CAP,
        signed_in_email=current_user().email,
        noauth_enabled=noauth_mode_enabled(),
        noauth_production=os.environ.get('NEXUS_ENV') == 'production',
    )


@app.get('/admin/settings/remote-session-cap')
@require_permission('admin:users')
def admin_get_remote_session_cap():
    from app.remote_gateway import max_sessions_per_user
    return jsonify({
        'key': SESSION_CAP_SETTING_KEY,
        'value': max_sessions_per_user(),
        'min': MIN_SESSION_CAP,
        'max': MAX_SESSION_CAP,
        'default': DEFAULT_MAX_SESSIONS_PER_USER,
    })


@app.post('/admin/settings/remote-session-cap')
@require_permission('admin:users')
def admin_set_remote_session_cap():
    """Set the global native-remote concurrent-session cap (1..10).

    JSON admin API consumed by the HTML page at GET /admin/settings as well
    as by API clients. The value is stored in app_setting and read by
    app.remote_gateway.max_sessions_per_user(), the single read path.
    """
    actor = current_user()
    raw = _json_body().get('value')
    if isinstance(raw, bool):
        return _remote_session_cap_error()
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return _remote_session_cap_error()
    if not MIN_SESSION_CAP <= value <= MAX_SESSION_CAP:
        return _remote_session_cap_error()

    from app.remote_gateway import max_sessions_per_user
    # Force a fresh read so the audited old value is the effective cap, not a
    # stale cache entry (this also repopulates the cache with the old value).
    invalidate_session_cap_cache()
    old_value = max_sessions_per_user()

    row = db.session.get(AppSetting, SESSION_CAP_SETTING_KEY)
    if row is None:
        db.session.add(AppSetting(key=SESSION_CAP_SETTING_KEY,
                                  value=str(value),
                                  updated_at=_utcnow(),
                                  updated_by=actor.id))
    else:
        row.value = str(value)
        row.updated_at = _utcnow()
        row.updated_by = actor.id
    db.session.commit()
    # This worker honours the new cap on the next admission; other workers
    # converge when their short cache expires.
    invalidate_session_cap_cache()
    log('remote_session_cap_update', actor.id,
        meta={'old': old_value, 'new': value})
    return jsonify({'status': 'ok', 'key': SESSION_CAP_SETTING_KEY,
                    'value': value, 'old': old_value})


@app.get('/admin/settings/no-auth')
@require_permission('admin:users')
def admin_get_no_auth():
    """Effective no-auth mode flag (never true in production)."""
    return jsonify({'enabled': bool(noauth_mode_enabled())})


@app.post('/admin/settings/no-auth')
@require_permission('admin:users')
def admin_set_no_auth():
    """Enable/disable single-admin no-auth mode (testing only).

    JSON admin API consumed by the HTML page at GET /admin/settings. The
    flag lives in app_setting under 'auth_noauth_enabled' and is read only
    through noauth_mode_enabled(); production refuses the write outright so
    the setting can never turn a production deployment into no-auth.
    """
    if os.environ.get('NEXUS_ENV') == 'production':
        return _api_error('no-auth mode is not available in production', 403)
    actor = current_user()
    raw = _json_body().get('enabled')
    if not isinstance(raw, bool):
        return _api_error('enabled must be a boolean')

    # Force a fresh read so the audited old value is the effective mode, not
    # a stale cache entry (this also repopulates the cache with the old value).
    invalidate_noauth_cache()
    old_value = noauth_mode_enabled()

    row = db.session.get(AppSetting, NOAUTH_SETTING_KEY)
    value = '1' if raw else '0'
    if row is None:
        db.session.add(AppSetting(key=NOAUTH_SETTING_KEY,
                                  value=value,
                                  updated_at=_utcnow(),
                                  updated_by=actor.id))
    else:
        row.value = value
        row.updated_at = _utcnow()
        row.updated_by = actor.id
    db.session.commit()
    # This worker honours the new mode on the next request; other workers
    # converge when their short cache expires.
    invalidate_noauth_cache()
    # Audit the effective mode before and after (the env override can hold it
    # on while the stored row changes) plus the stored value that was written.
    new_value = noauth_mode_enabled()
    log('auth_noauth_update', actor.id,
        meta={'old': old_value, 'new': new_value, 'stored': raw})
    return jsonify({'enabled': new_value})


@app.get('/admin/audit')
@require_permission('audit:read')
def admin_audit():
    limit = min(max(request.args.get('limit', 100, type=int), 1), 500)
    rows = Audit.query.order_by(Audit.id.desc()).limit(limit).all()
    return jsonify({'events': [
        {'id': a.id, 'event': a.event, 'user_id': a.user_id, 'ip': a.ip,
         'correlation_id': a.correlation_id, 'detail': a.detail,
         'timestamp': _as_utc(a.timestamp).isoformat() if a.timestamp else None}
        for a in rows
    ]})


# --- invitation acceptance --------------------------------------------------------

@app.route('/accept-invite/<token>', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def accept_invite(token):
    token_hash = hashlib.sha256(token.encode('utf-8')).hexdigest()
    user = db.session.query(User).filter_by(invite_token_hash=token_hash, active=True).first()
    if not user or not user.invite_expires_at or _as_utc(user.invite_expires_at) < _utcnow():
        abort(404)
    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        if len(password) < 12:
            flash('Password must be at least 12 characters')
        elif password != confirm:
            flash('Passwords do not match')
        else:
            user.password_hash = ph.hash(password)
            user.invite_token_hash = None
            user.invite_expires_at = None
            db.session.commit()
            log('invite_accepted', user.id)
            flash('Password set. Sign in to enroll your authenticator.')
            return redirect(url_for('login'))
    return render_template('auth.html', title='Accept invitation', action='accept')


# --- CLI --------------------------------------------------------------------------

@app.cli.command('create-user')
def create_user():
    import getpass
    email = input('Email: ').strip().lower()
    role = input('Role [owner/admin/operator/auditor]: ').strip().lower() or 'operator'
    if role not in VALID_ROLES:
        raise ValueError('Invalid role')
    password = getpass.getpass('Password (minimum 12 characters): ')
    if len(password) < 12:
        raise ValueError('Password too short')
    if db.session.query(User).filter_by(email=email).first():
        raise ValueError('User already exists')
    user = User(email=email, password_hash=ph.hash(password), role=role)
    db.session.add(user)
    db.session.commit()
    print('User created. TOTP enrollment required on first login.')


@app.cli.command('bind-oidc')
def bind_oidc():
    email = input('Existing user email: ').strip().lower()
    sub = input('Verified provider subject (sub): ').strip()
    provider_issuer = normalize_issuer(input('Provider issuer URL: ')) or issuer
    if not provider_issuer or not sub:
        raise ValueError('Issuer and subject are required')
    if issuer and provider_issuer != issuer:
        raise ValueError('Issuer does not match OIDC_ISSUER configuration')
    user = db.session.query(User).filter_by(email=email).first()
    if not user:
        raise ValueError('User not found')
    conflict = db.session.query(User).filter(User.oidc_subject == sub, User.id != user.id).first()
    if conflict:
        raise ValueError('Subject already bound to another account')
    user.oidc_issuer = provider_issuer
    user.oidc_subject = sub
    db.session.commit()
    print('OIDC issuer+subject pair linked.')


# --- group inventory (P0 scoping, served on the P1 envelope) --------------

def group_json(group, uid):
    owner = db.session.get(User, group.owner_id)
    members = []
    actor_role = actor_group_role(group, uid)
    if actor_role == 'none':
        actor_role = None
    for row in db.session.query(GroupMember).filter_by(group_id=group.id).order_by(GroupMember.id).all():
        member_user = db.session.get(User, row.user_id)
        members.append({'user_id': row.user_id,
                        'email': member_user.email if member_user else None,
                        'role': row.role})
    devices = (db.session.query(Device).join(GroupDevice, GroupDevice.device_id == Device.id)
               .filter(GroupDevice.group_id == group.id).all())
    devices.sort(key=lambda d: (d.name.lower(), d.id))
    return {'id': group.id, 'name': group.name, 'owner': owner.email if owner else None,
            'role': actor_role, 'members': members,
            'devices': [device_json(d) for d in devices]}


@app.get('/api/groups')
@require_auth
def api_list_groups():
    uid = current_user().id
    rows = (db.session.query(Group)
            .outerjoin(GroupMember, GroupMember.group_id == Group.id)
            .filter(or_(Group.owner_id == uid, GroupMember.user_id == uid)).all())
    unique = {group.id: group for group in rows}
    return [group_json(g, uid) for g in sorted(unique.values(), key=lambda g: (g.name.lower(), g.id))]


@app.post('/api/groups')
@require_auth
def api_create_group():
    user = current_user()
    if is_read_only_actor(user):
        return {'error': 'auditors have read-only access'}, 403
    uid = user.id
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return {'error': 'expected a JSON object'}, 400
    name = str(payload.get('name') or '').strip()
    if not name or len(name) > 80:
        return {'error': 'name is required and must be at most 80 characters'}, 400
    if db.session.query(Group.id).filter_by(owner_id=uid, name=name).first():
        return {'error': 'a group with that name already exists'}, 409
    group = Group(name=name, owner_id=uid)
    db.session.add(group)
    try:
        db.session.flush()
        db.session.add(GroupMember(group_id=group.id, user_id=uid, role='owner'))
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return {'error': 'a group with that name already exists'}, 409
    log('group_created', uid)
    return group_json(group, uid), 201


@app.post('/api/groups/<int:group_id>/members')
@require_auth
def api_add_group_member(group_id):
    user = current_user()
    if is_read_only_actor(user):
        return {'error': 'auditors have read-only access'}, 403
    uid = user.id
    group = require_group_perm(group_id, uid, 'manage_members')
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return {'error': 'expected a JSON object'}, 400
    role = str(payload.get('role') or 'operator').strip().lower()
    if role not in GROUP_ROLES:
        return {'error': 'role must be one of ' + ', '.join(GROUP_ROLES)}, 400
    member = None
    if payload.get('user_id') is not None:
        try:
            member = db.session.get(User, int(payload['user_id']))
        except (TypeError, ValueError):
            return {'error': 'user_id must be an integer'}, 400
    elif payload.get('email'):
        member = (db.session.query(User)
                  .filter_by(email=str(payload['email']).strip().lower(), active=True).first())
    if not member or not member.active:
        return {'error': 'user not found'}, 404
    exists = db.session.query(GroupMember.id).filter_by(group_id=group.id, user_id=member.id).first()
    if exists:
        return {'error': 'user is already a member'}, 409
    db.session.add(GroupMember(group_id=group.id, user_id=member.id, role=role))
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return {'error': 'user is already a member'}, 409
    log('group_member_added', uid)
    return group_json(group, uid)


@app.post('/api/groups/<int:group_id>/devices')
@require_auth
def api_add_group_device(group_id):
    user = current_user()
    if is_read_only_actor(user):
        return {'error': 'auditors have read-only access'}, 403
    uid = user.id
    group = require_group_perm(group_id, uid, 'share_device')
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return {'error': 'expected a JSON object'}, 400
    try:
        device_id = int(payload.get('device_id'))
    except (TypeError, ValueError):
        return {'error': 'device_id must be an integer'}, 400
    device = db.session.get(Device, device_id)
    if not device:
        return {'error': 'device not found'}, 404
    if device.owner_id != uid:
        role = actor_group_role(group, uid)
        if (not role_allows(role, 'share_any_device')
                or actor_group_role(group, device.owner_id) == 'none'):
            return {'error': 'device not found'}, 404
    exists = db.session.query(GroupDevice.id).filter_by(group_id=group.id, device_id=device.id).first()
    if exists:
        return {'error': 'device is already in the group'}, 409
    db.session.add(GroupDevice(group_id=group.id, device_id=device.id))
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return {'error': 'device is already in the group'}, 409
    log('group_device_added', uid)
    return group_json(group, uid)


@app.delete('/api/groups/<int:group_id>/members/<int:user_id>')
@require_auth
def api_remove_group_member(group_id, user_id):
    user = current_user()
    uid = user.id
    if is_read_only_actor(user) and user_id != uid:
        return {'error': 'auditors have read-only access'}, 403
    group = require_group_perm(group_id, uid, 'read')
    member = db.session.query(GroupMember).filter_by(group_id=group.id, user_id=user_id).first()
    if not member:
        return {'error': 'not found'}, 404
    role = actor_group_role(group, uid)
    if user_id != uid and not role_allows(role, 'manage_members'):
        return {'error': 'only the group owner or the member can remove membership'}, 403
    if user_id == group.owner_id:
        return {'error': 'group owner cannot be removed'}, 400
    removed_user_id = member.user_id
    db.session.delete(member)
    revoked = (db.session.query(GroupDevice)
               .filter(GroupDevice.group_id == group.id,
                       GroupDevice.device_id.in_(
                           db.session.query(Device.id).filter_by(owner_id=removed_user_id)))
               .delete(synchronize_session=False))
    db.session.commit()
    log('group_member_removed', uid)
    if revoked:
        log('group_devices_revoked', uid)
    return {'ok': True}


@app.delete('/api/groups/<int:group_id>/devices/<int:device_id>')
@require_auth
def api_remove_group_device(group_id, device_id):
    user = current_user()
    if is_read_only_actor(user):
        return {'error': 'auditors have read-only access'}, 403
    uid = user.id
    group = db.session.get(Group, group_id)
    if not group:
        return {'error': 'not found'}, 404
    link = db.session.query(GroupDevice).filter_by(group_id=group.id, device_id=device_id).first()
    if not link:
        return {'error': 'not found'}, 404
    device = db.session.get(Device, device_id)
    if not device:
        return {'error': 'not found'}, 404
    if device.owner_id != uid:
        role = actor_group_role(group, uid)
        if role == 'none':
            return {'error': 'not found'}, 404
        if not role_allows(role, 'revoke_any_device'):
            return {'error': 'only the group owner, an admin or the device owner can remove this device'}, 403
    db.session.delete(link)
    db.session.commit()
    log('group_device_removed', uid)
    return {'ok': True}



# --- account lifecycle (P0.4) --------------------------------------------

def _lifecycle_body():
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else {}


def _iso_utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


@app.post('/api/auth/recovery-codes')
@require_auth
@limiter.limit('5 per minute')
def api_issue_recovery_codes():
    user = current_user()
    if not user.totp_enabled:
        return {'error': 'enroll an authenticator before generating recovery codes'}, 400
    payload = _lifecycle_body()
    if payload is None:
        return {'error': 'expected a JSON object'}, 400
    correlation_id = secrets.token_hex(8)
    ok, error, status = verify_step_up(user, payload, correlation_id)
    if not ok:
        log('recovery_codes_step_up_failed', user.id, correlation_id)
        return {'error': error, 'correlation_id': correlation_id}, status
    db.session.query(RecoveryCode).filter_by(user_id=user.id).delete(synchronize_session=False)
    codes = [secrets.token_hex(8).upper() for _ in range(RECOVERY_CODE_COUNT)]
    for code in codes:
        db.session.add(RecoveryCode(user_id=user.id, code_hash=hash_recovery(code)))
    db.session.commit()
    log('recovery_codes_issued', user.id, correlation_id)
    return {'codes': codes, 'correlation_id': correlation_id}


def revoke_caller_sessions():
    user = current_user()
    user.session_version = (user.session_version or 0) + 1
    revoked = delete_user_sessions(user.id)
    db.session.commit()
    log('sessions_revoked', user.id)
    session.clear()
    return {'ok': True, 'revoked': revoked}


@app.post('/api/auth/revoke-sessions')
@require_auth
def api_revoke_sessions():
    return revoke_caller_sessions()


@app.delete('/api/auth/sessions')
@require_auth
def api_revoke_all_sessions():
    return revoke_caller_sessions()


@app.post('/api/auth/totp/reset')
@require_auth
@limiter.limit('5 per minute')
def api_totp_verified_reset():
    user = current_user()
    payload = _lifecycle_body()
    if payload is None:
        return {'error': 'expected a JSON object'}, 400
    correlation_id = secrets.token_hex(8)
    ok, error, status = verify_step_up(user, payload, correlation_id)
    if not ok:
        log('totp_reset_failed', user.id, correlation_id)
        return {'error': error, 'correlation_id': correlation_id}, status
    clear_totp(user)
    user.session_version = (user.session_version or 0) + 1
    delete_user_sessions(user.id)
    db.session.commit()
    log('totp_reset_verified', user.id, correlation_id)
    session.clear()
    return {'ok': True, 'reenroll_required': True, 'correlation_id': correlation_id}


@app.post('/api/admin/users/<int:user_id>/totp-recovery')
@require_auth
def api_admin_totp_recovery(user_id):
    actor = current_user()
    correlation_id = secrets.token_hex(8)
    if actor.role != 'admin':
        log('totp_admin_recovery_failed', actor.id, correlation_id)
        log('totp_admin_recovery_failed_target', user_id, correlation_id)
        return {'error': 'admin access required', 'correlation_id': correlation_id}, 403
    target = db.session.get(User, user_id)
    if not target:
        log('totp_admin_recovery_failed', actor.id, correlation_id)
        log('totp_admin_recovery_failed_target', user_id, correlation_id)
        return {'error': 'not found', 'correlation_id': correlation_id}, 404
    clear_totp(target)
    target.session_version = (target.session_version or 0) + 1
    delete_user_sessions(target.id)
    db.session.commit()
    log('totp_admin_recovery', actor.id, correlation_id)
    log('totp_admin_recovery_applied', target.id, correlation_id)
    return {'ok': True, 'correlation_id': correlation_id}


@app.post('/api/users/invite')
@require_auth
@limiter.limit('20 per minute')
def api_invite_user():
    actor = current_user()
    correlation_id = secrets.token_hex(8)
    if not is_admin(actor):
        log('user_invite_failed', actor.id, correlation_id)
        return {'error': 'admin access required',
                'correlation_id': correlation_id}, 403
    payload = _lifecycle_body()
    if payload is None:
        return {'error': 'expected a JSON object'}, 400
    email = str(payload.get('email') or '').strip().lower()
    if (not email or len(email) > 255
            or not EMAIL_PATTERN.match(email)):
        return {'error': 'a valid email address is required'}, 400
    role = str(payload.get('role') or 'operator').strip().lower()
    if role not in GROUP_ROLES:
        return {'error': 'role must be one of ' + ', '.join(GROUP_ROLES)}, 400

    created = False
    user = db.session.query(User).filter_by(email=email).first()
    if user is None:
        user = User(email=email, password_hash=None, role=role, active=True)
        db.session.add(user)
        try:
            db.session.flush()
        except IntegrityError:
            db.session.rollback()
            return {'error': 'a user with that email already exists'}, 409
        created = True
    token = issue_lifecycle_token(user)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return {'error': 'a user with that email already exists'}, 409
    log_redacted('user_invited', actor.id, correlation_id=correlation_id,
                 meta={'target_user_id': user.id, 'role': user.role,
                       'created': created})
    return {'user_id': user.id, 'email': user.email, 'role': user.role,
            'invite_token': token,
            'expires_at': _iso_utc(user.lifecycle_token_expires),
            'created': created,
            'correlation_id': correlation_id}, (201 if created else 200)


@app.post('/api/users/<int:user_id>/disable')
@require_auth
@limiter.limit('20 per minute')
def api_disable_user(user_id):
    actor = current_user()
    correlation_id = secrets.token_hex(8)
    if not is_admin(actor):
        log('user_disable_failed', actor.id, correlation_id)
        return {'error': 'admin access required',
                'correlation_id': correlation_id}, 403
    target = db.session.get(User, user_id)
    if target is None:
        return {'error': 'not found'}, 404
    if target.id == actor.id:
        return {'error': 'administrators cannot disable their own account',
                'correlation_id': correlation_id}, 400
    remaining_admins = None
    if target.active and target.role in ADMIN_ROLES:
        others = (db.session.query(User)
                  .filter(User.role.in_(ADMIN_ROLES), User.active.is_(True),
                          User.id != target.id)
                  .count())
        if others == 0:
            return {'error': 'cannot disable the last active administrator',
                    'correlation_id': correlation_id}, 400
        remaining_admins = others
    target.active = False
    target.session_version = (target.session_version or 0) + 1
    target.lifecycle_token_hash = None
    target.lifecycle_token_expires = None
    revoked = delete_user_sessions(target.id)
    db.session.commit()
    log_redacted('user_disabled', actor.id, correlation_id=correlation_id,
                 meta={'target_user_id': target.id,
                       'remaining_active_admins': remaining_admins})
    log('user_disabled_target', target.id, correlation_id)
    return {'ok': True, 'user_id': target.id, 'active': False,
            'revoked_sessions': revoked,
            'remaining_active_admins': remaining_admins,
            'correlation_id': correlation_id}


@app.post('/api/auth/change-password')
@require_auth
@limiter.limit('5 per minute')
def api_change_password():
    user = current_user()
    correlation_id = secrets.token_hex(8)
    payload = _lifecycle_body()
    if payload is None:
        return {'error': 'expected a JSON object'}, 400
    current_password = str(payload.get('current_password') or '')
    new_password = str(payload.get('new_password') or '')
    if len(new_password) < MIN_PASSWORD_LENGTH:
        return {'error': 'new password must be at least %d characters'
                         % MIN_PASSWORD_LENGTH}, 400
    if user.password_hash:
        try:
            valid = ph.verify(user.password_hash, current_password)
        except (VerifyMismatchError, VerificationError):
            valid = False
        if not valid:
            log('password_change_failed', user.id, correlation_id)
            return {'error': 'current password is incorrect',
                    'correlation_id': correlation_id}, 403
    else:
        ok, error, status = verify_step_up(
            user, {'password': current_password,
                   'code': payload.get('code', '')}, correlation_id)
        if not ok:
            log('password_change_failed', user.id, correlation_id)
            return {'error': error, 'correlation_id': correlation_id}, status
    user.password_hash = ph.hash(new_password)
    user.lifecycle_token_hash = None
    user.lifecycle_token_expires = None
    user.session_version = (user.session_version or 0) + 1
    revoked = delete_user_sessions(user.id)
    db.session.commit()
    log('password_changed', user.id, correlation_id)
    session.clear()
    return {'ok': True, 'reauthenticate': True, 'revoked_sessions': revoked,
            'correlation_id': correlation_id}


@app.post('/api/auth/reset-password')
@limiter.limit('5 per minute')
def api_reset_password():
    correlation_id = secrets.token_hex(8)
    payload = _lifecycle_body()
    if payload is None:
        return {'error': 'expected a JSON object'}, 400
    token = str(payload.get('token') or '').strip()
    new_password = str(payload.get('new_password') or '')
    if len(new_password) < MIN_PASSWORD_LENGTH:
        return {'error': 'new password must be at least %d characters'
                         % MIN_PASSWORD_LENGTH}, 400
    if not token:
        log('password_reset_failed', correlation_id=correlation_id)
        return {'error': 'invalid or expired token'}, 400
    token_hash = hash_lifecycle_token(token)
    user = (db.session.query(User)
            .filter_by(lifecycle_token_hash=token_hash).first())
    now = datetime.now(timezone.utc)
    expires = user.lifecycle_token_expires if user is not None else None
    if expires is not None and expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if (user is None or not user.active or expires is None or expires < now):
        log('password_reset_failed', correlation_id=correlation_id)
        return {'error': 'invalid or expired token'}, 400
    updated = (db.session.query(User)
               .filter(User.id == user.id,
                       User.active.is_(True),
                       User.lifecycle_token_hash == token_hash)
               .update({
                   'password_hash': ph.hash(new_password),
                   'email_verified_at': now,
                   'lifecycle_token_hash': None,
                   'lifecycle_token_expires': None,
                   'session_version': User.session_version + 1,
               }, synchronize_session=False))
    if updated != 1:
        db.session.rollback()
        log('password_reset_failed', correlation_id=correlation_id)
        return {'error': 'invalid or expired token'}, 400
    revoked = delete_user_sessions(user.id)
    db.session.commit()
    log('password_reset', user.id, correlation_id)
    return {'ok': True, 'reauthenticate': True, 'revoked_sessions': revoked,
            'correlation_id': correlation_id}


@app.post('/api/credentials/rotate')
@require_auth
@limiter.limit('5 per minute')
def api_rotate_credentials():
    user = current_user()
    correlation_id = secrets.token_hex(8)
    payload = _lifecycle_body()
    if payload is None:
        return {'error': 'expected a JSON object'}, 400
    if not user.totp_envelope or not user.totp_dek_wrapped:
        return {'error': 'no stored authenticator credential to rotate',
                'correlation_id': correlation_id}, 400
    ok, error, status = verify_step_up(user, payload, correlation_id)
    if not ok:
        log('credential_rotation_failed', user.id, correlation_id)
        return {'error': error, 'correlation_id': correlation_id}, status
    try:
        seed = user_seed(user)
    except InvalidToken:
        log('totp_decrypt_failed', user.id, correlation_id)
        return {'error': 'authenticator data cannot be decrypted; an '
                         'administrator must run recovery',
                'correlation_id': correlation_id}, 409
    set_user_seed(user, seed)
    db.session.commit()
    log('credential_rotated', user.id, correlation_id)
    return {'ok': True, 'rotated': True, 'correlation_id': correlation_id}
