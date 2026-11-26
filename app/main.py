"""NEXUS Day 1 identity-gated prototype with server-side authorization.

No remote transport is implemented yet: SSH, RDP and VNC launches are real
authorization gates with P2 transports. Every authenticated route runs through
the permission decorator; the browser never supplies its own role or device
ownership.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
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
from werkzeug.middleware.proxy_fix import ProxyFix

from app.netguard import validate_device_host
from app.secret_checks import validate_secrets
from app.totp_crypto import InvalidToken, build_fernet, decrypt_secret, encrypt_secret

PRODUCTION = os.environ.get('NEXUS_ENV') == 'production'


def _bounded_int_env(name, default, minimum):
    try:
        value = int((os.environ.get(name) or '').strip())
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


def trusted_proxy_hops():
    """Trusted reverse-proxy hop count. 0 ignores all X-Forwarded-* headers."""
    raw = (os.environ.get('TRUSTED_PROXIES') or '0').strip().lower()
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


if PRODUCTION and os.environ.get('NEXUS_SECURE_COOKIES') != '1':
    raise RuntimeError('NEXUS_SECURE_COOKIES=1 required in production')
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
    SESSION_COOKIE_SECURE=os.environ.get('NEXUS_SECURE_COOKIES', '1') == '1',
    PERMANENT_SESSION_LIFETIME=3600,
    SESSION_ABSOLUTE_TIMEOUT=_bounded_int_env('NEXUS_SESSION_ABSOLUTE_TIMEOUT', 43200, 1),
    WTF_CSRF_TIME_LIMIT=3600,
)
db = SQLAlchemy(app)
migrate = Migrate(app, db)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=['120 per minute'], storage_uri=resolve_ratelimit_storage_uri())
trusted_hops = trusted_proxy_hops()
if trusted_hops:
    # Only trust X-Forwarded-* when the deployment declares its proxy depth.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=trusted_hops, x_proto=trusted_hops,
                            x_host=trusted_hops, x_port=trusted_hops, x_prefix=trusted_hops)
ph = PasswordHasher()
totp_fernet = build_fernet(app.config['SECRET_KEY'])
oauth = OAuth(app)
issuer = os.environ.get('OIDC_ISSUER', '').strip()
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
    # Fernet ciphertext (v1: prefix), never plaintext.
    totp_secret = db.Column(db.Text, nullable=True)
    totp_enabled = db.Column(db.Boolean, nullable=False, default=False)
    oidc_issuer = db.Column(db.String(512), nullable=True)
    oidc_subject = db.Column(db.String(512), unique=True, nullable=True)
    active = db.Column(db.Boolean, nullable=False, default=True)
    session_version = db.Column(db.Integer, nullable=False, default=0)
    invite_token_hash = db.Column(db.String(128), nullable=True)
    invite_expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=_utcnow)


class Audit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)
    event = db.Column(db.String(80), nullable=False)
    ip = db.Column(db.String(64), nullable=True)
    correlation_id = db.Column(db.String(64), nullable=True)
    detail = db.Column(db.String(255), nullable=True)
    timestamp = db.Column(db.DateTime(timezone=True), default=_utcnow)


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
    protocol = db.Column(db.String(20), nullable=False, default='ssh')
    host = db.Column(db.String(255), nullable=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False, index=True)
    folder_id = db.Column(db.Integer, db.ForeignKey('device_folder.id'), nullable=True, index=True)
    notes = db.Column(db.Text, nullable=True)
    last_seen = db.Column(db.DateTime(timezone=True), nullable=True)
    # Server-managed Guacamole connection identifier. The browser never owns
    # this mapping (legacy localStorage mappings are not trusted).
    guac_connection_id = db.Column(db.String(128), nullable=True)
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


def log(event, user_id=None, detail=None):
    """Record a structured audit event to the database and stdout.

    Callers must pass identifiers, not credentials; redact_detail() is a
    defence in depth, not permission to log secrets.
    """
    safe_detail = redact_detail(detail)
    record = {
        'timestamp': _utcnow().isoformat(),
        'event': event,
        'user_id': user_id,
        'ip': request.remote_addr if has_request_context() else None,
        'correlation_id': _current_correlation(),
        'detail': safe_detail,
    }
    sys.stdout.write(json.dumps(record, separators=(',', ':'), sort_keys=True) + '\n')
    sys.stdout.flush()
    db.session.add(Audit(
        event=event,
        user_id=user_id,
        ip=record['ip'],
        correlation_id=record['correlation_id'],
        detail=safe_detail,
    ))
    db.session.commit()


def current_user():
    uid = session.get('uid')
    return db.session.get(User, uid) if uid else None


def has_permission(user, permission):
    if not user or not user.active:
        return False
    perms = ROLE_PERMISSIONS.get(user.role, frozenset())
    return '*' in perms or permission in perms


def _session_is_current(user):
    if not session.get('mfa_verified') or session.get('sv') != user.session_version:
        return False
    try:
        elapsed = time.time() - float(session.get('login_at'))
    except (TypeError, ValueError):
        return False
    return 0 <= elapsed <= app.config['SESSION_ABSOLUTE_TIMEOUT']


def _unauthenticated_response():
    if request.path.startswith('/api/'):
        return jsonify({'error': 'authentication required'}), 401
    return redirect(url_for('login'))


def require_permission(permission):
    def decorator(view):
        @wraps(view)
        def inner(*args, **kwargs):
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
    return require_permission('workspace:use')(view)


def _complete_login(user, method):
    """Finalize a pending authentication after password + second factor."""
    correlation = session.get('corr') or secrets.token_hex(12)
    first_enrollment = not user.totp_enabled
    user.totp_enabled = True
    db.session.commit()
    session.clear()
    session['uid'] = user.id
    session['mfa_verified'] = True
    session['sv'] = user.session_version
    session['corr'] = correlation
    session['login_at'] = int(time.time())
    session.permanent = True
    log('login_success' if method == 'totp' else 'login_recovery', user.id)
    if first_enrollment:
        codes = issue_recovery_codes(user)
        return render_template('recovery_codes.html', codes=codes)
    return redirect(url_for('workspace'))


def _user_totp_secret(user):
    if not user.totp_secret:
        return None
    try:
        return decrypt_secret(totp_fernet, user.totp_secret)
    except InvalidToken:
        # Legacy plaintext (or undecryptable) seeds are discarded and the user
        # is forced to re-enroll instead of trusting unreadable material.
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
    normalized = _normalize_recovery_code(code)
    if not normalized:
        return False
    candidates = RecoveryCode.query.filter_by(user_id=user.id, used_at=None).all()
    for candidate in candidates:
        try:
            matches = ph.verify(candidate.code_hash, normalized)
        except (VerifyMismatchError, VerificationError):
            continue
        if matches:
            candidate.used_at = _utcnow()
            db.session.commit()
            return True
    return False


# --- device authorization helpers -------------------------------------------------

def _shared_device_query(user_id):
    return select(DeviceShare.device_id).where(DeviceShare.user_id == user_id)


def _shared_folder_query(user_id):
    return select(FolderShare.folder_id).where(FolderShare.user_id == user_id)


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
    if permission == 'read':
        return bool(direct or folder)
    return any(share.permission == 'control' for share in (direct, folder) if share)


def _favorite_ids(user_id):
    return {row.device_id for row in DeviceFavorite.query.filter_by(user_id=user_id).all()}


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
    }
    if favorite_ids is not None:
        payload['favorite'] = device.id in favorite_ids
    return payload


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
    """Audit row safe for the workspace UI (identifiers, never credentials)."""
    return {
        'id': row.id,
        'event': row.event,
        'user_id': row.user_id,
        'ip': row.ip,
        'correlation_id': row.correlation_id,
        'detail': row.detail,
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


# --- request security headers -----------------------------------------------------

@app.after_request
def headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'"
    response.headers['Cache-Control'] = 'no-store'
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
            correlation = session.get('corr')
            session.clear()
            session['corr'] = correlation
            session['pending_uid'] = user.id
            log('password_valid', user.id)
            return redirect(url_for('mfa'))
        log('login_failed')
        flash('Invalid credentials')
    return render_template('auth.html', title='Sign in', action='login', oidc=bool(issuer))


@app.route('/mfa', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def mfa():
    user = db.session.get(User, session.get('pending_uid')) if session.get('pending_uid') else None
    if not user or not user.active:
        return redirect(url_for('login'))
    secret = _user_totp_secret(user)
    if not secret:
        secret = pyotp.random_base32()
        user.totp_secret = encrypt_secret(totp_fernet, secret)
        db.session.commit()
    if request.method == 'POST':
        code = request.form.get('code', '').replace(' ', '')
        recovery_code = request.form.get('recovery_code', '')
        if recovery_code:
            if user.totp_enabled and consume_recovery_code(user, recovery_code):
                return _complete_login(user, 'recovery')
        elif code and pyotp.TOTP(secret).verify(code, valid_window=1):
            return _complete_login(user, 'totp')
        log('mfa_failed', user.id)
        flash('Invalid authenticator or recovery code')
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name='NEXUS') if not user.totp_enabled else None
    return render_template('auth.html', title='Authenticator verification', action='mfa',
                           provisioning_uri=uri, secret=secret if uri else None)


@app.get('/oidc/start')
@limiter.limit('10 per minute')
def oidc_start():
    if not issuer:
        abort(404)
    return oauth.external.authorize_redirect(url_for('oidc_callback', _external=True))


@app.get('/oidc/callback')
@limiter.limit('10 per minute')
def oidc_callback():
    if not issuer:
        abort(404)
    token = oauth.external.authorize_access_token()
    claims = token.get('userinfo') or oauth.external.userinfo(token=token)
    provider_issuer = str(claims.get('iss', '')).rstrip('/')
    sub = str(claims.get('sub', ''))
    if not sub or provider_issuer != issuer.rstrip('/'):
        log('oidc_issuer_mismatch')
        abort(403, 'OIDC issuer is not trusted')
    # Identities are matched on the issuer + subject pair; email never links
    # accounts and JIT provisioning remains disabled.
    user = db.session.query(User).filter_by(oidc_issuer=provider_issuer, oidc_subject=sub, active=True).first()
    if not user:
        log('oidc_unmapped')
        abort(403, 'OIDC identity not provisioned by administrator')
    correlation = _current_correlation()
    session.clear()
    session['corr'] = correlation
    session['pending_uid'] = user.id
    log('oidc_valid', user.id)
    return redirect(url_for('mfa'))


@app.post('/logout')
@require_auth
def logout():
    log('logout', current_user().id)
    session.clear()
    return redirect(url_for('login'))


@app.get('/')
@require_auth
def workspace():
    return render_template('workspace.html', signed_in_email=current_user().email)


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
        allowed, reason = _validate_device_target(protocol, host)
        if not allowed:
            log('device_host_rejected', user.id, detail=reason)
            if reason == 'rustdesk_invalid':
                return _api_error('RustDesk ID is invalid')
            return _api_error('host is not permitted', 400)
    # Ownership is always derived from the authenticated session.
    device = Device(name=name, protocol=protocol, host=host, owner_id=user.id, folder_id=folder_id,
                    notes=notes, guac_connection_id=guac_connection_id)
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
            target_protocol = protocol if protocol is not None else device.protocol
            allowed, reason = _validate_device_target(target_protocol, host)
            if not allowed:
                log('device_host_rejected', user.id, detail=reason)
                if reason == 'rustdesk_invalid':
                    return _api_error('RustDesk ID is invalid')
                return _api_error('host is not permitted', 400)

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
    return jsonify({'shares': [{'user_id': s.user_id, 'permission': s.permission} for s in shares]})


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
    share = DeviceShare.query.filter_by(device_id=device.id, user_id=target.id).first()
    if share:
        share.permission = permission
    else:
        db.session.add(DeviceShare(device_id=device.id, user_id=target.id, permission=permission))
    db.session.commit()
    log('device_shared', user.id, detail=permission)
    return jsonify({'status': 'ok', 'user_id': target.id, 'permission': permission})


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
    provider_issuer = input('Provider issuer URL: ').strip() or issuer
    sub = input('Verified provider subject (sub): ').strip()
    if not provider_issuer or not sub:
        raise ValueError('Issuer and subject are required')
    if issuer and provider_issuer.rstrip('/') != issuer.rstrip('/'):
        raise ValueError('Issuer does not match OIDC_ISSUER configuration')
    user = db.session.query(User).filter_by(email=email).first()
    if not user:
        raise ValueError('User not found')
    conflict = db.session.query(User).filter(User.oidc_subject == sub, User.id != user.id).first()
    if conflict:
        raise ValueError('Subject already bound to another account')
    user.oidc_issuer = provider_issuer.rstrip('/')
    user.oidc_subject = sub
    db.session.commit()
    print('OIDC issuer+subject pair linked.')
