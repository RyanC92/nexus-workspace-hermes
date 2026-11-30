"""Authenticated WebSocket gateway for native remote-desktop sessions.

This module is the only bridge between a browser WebSocket and a remote TCP
endpoint. It adds no authentication, role model or credential store of its own:

* the session comes from the existing server-side store (app/sessions.py), so
  the cookie alone is never enough and revocation applies immediately;
* authorisation goes through `require_group_perm` (app/authz.py); a
  non-member is reported as not-found, never as forbidden, so device
  existence is not leaked;
* the destination is resolved through app/egress.py at connect time and the
  returned literal is the only address dialed, so a hostname that rebinds
  between device creation and connection is refused;
* `remote.connect` / `remote.disconnect` audit rows are written for every
  outcome through app.main.log_redacted, which strips host/address keys.

Task 3 F7 contract (decided here, consumed by Tasks 5/7)
---------------------------------------------------------
`validate_remote_connect` returns a :class:`ValidatedTarget` that carries the
provider's :class:`~app.providers.base.ProviderTarget` **and** the
authorisation ids (group_id, uid). The provider resolves the device host to a
dial-ready literal inside `build_target` as its ABC requires, but the gateway
does **not** trust that literal for dialing: it calls
`resolve_validated_address(host, target.protocol, target.port, stored)` again
at use time and dials *that* answer. The call is made with keyword arguments
because the correct signature is `(host, protocol=None, port=None, stored=None)`;
the plan sketch `resolve_validated_address("rdp-host.local", target.port)` is
wrong (the port would land in the `protocol` parameter) and must not be
copied.

The gateway deliberately has no protocol framing of its own: providers own
session negotiation, and Tasks 5/7 will add it behind `ProviderTarget`.
Until then the route proxies bytes only.

Transport: Flask-Sock (simple-websocket). The route is GET-only; the global
CSRFProtect instance therefore does not require a token on the handshake and
the route is *not* exempted from it. The handshake response does **not** pass
through Flask's after_request middleware: simple-websocket writes the
`101 Switching Protocols` bytes directly to the socket before Flask produces
a response. The global self-only CSP in app.main is therefore unchanged for
normal HTTP responses only; whether a browser accepts the same-origin
`wss://` socket under `connect-src 'self'` is proven in Task 6, not here.

Session revocation applies on the next handshake: a live connection keeps
streaming until one side closes. End-to-end revocation of an active stream is
a Task 9 runbook/operational decision, per the PM ruling. The proxy loop's
only periodic work is the session-slot TTL heartbeat, which renews admission
accounting; it never re-checks the session or revokes the stream.

Deployment prerequisite for the origin check (Task 9 runbook): the TLS proxy
must forward the public Host header and `X-Forwarded-Proto` (ProxyFix is
configured with `x_proto=1`). Without them `request.host_url` will not match
the browser's Origin and every handshake closes 4403.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import socket
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlparse

from simple_websocket import ConnectionClosed
from werkzeug.exceptions import HTTPException

from .authz import require_group_perm
from .egress import resolve_validated_address
from .providers import RemoteProvider, get_provider
from .providers.base import (
    AUDIT_REMOTE_CONNECT,
    AUDIT_REMOTE_DISCONNECT,
    ProviderConfigurationError,
    ProviderTarget,
)
from .sessions import lookup_session

# WebSocket close codes. 4403/4404 are the application-level codes the plan
# pins (4403 forbidden, 4404 not found); anything unexpected is treated as
# forbidden rather than leaking a 500 over an upgraded socket.
CLOSE_FORBIDDEN = 4403
CLOSE_NOT_FOUND = 4404

DIAL_TIMEOUT_SECONDS = 10.0
PROXY_CHUNK_BYTES = 65536
PROXY_RECEIVE_TIMEOUT = 0.5
PROXY_JOIN_TIMEOUT = 2.0
WEBSOCKET_INTERNAL_ERROR = 1011
WEBSOCKET_RATE_LIMITED = 4429

# The only other limit on this route is 20 handshakes/minute *per address*,
# which is not per account: one authenticated user could otherwise open an
# unbounded number of proxied sessions, each with its own reader thread.
DEFAULT_MAX_SESSIONS_PER_USER = 2

# The cap is a global admin setting in the app_setting table (migration 0003).
# This key is the only row this module reads; MIN/MAX bound both the admin
# write and the read, so a hand-edited value can never widen admission.
SESSION_CAP_SETTING_KEY = 'remote_max_sessions_per_user'
MIN_SESSION_CAP = 1
MAX_SESSION_CAP = 10
# A few seconds of cache keeps every admission from hitting the database; the
# admin route invalidates it after its commit, so a change in this worker is
# immediate and other workers converge within this window.
SESSION_CAP_CACHE_SECONDS = 5.0

# Concurrent-session slots live in the same shared store as the limiter, not
# in module state: production runs gunicorn with two workers, so a per-process
# dict would let one user hold twice the cap. Admission and release are each a
# single Lua script, so the count + its TTL (and the underflow cleanup) are one
# atomic operation on that store: no interleaving can lose or strand a slot.
SESSION_SLOT_KEY_PREFIX = 'nexus:remote:session-slots'
# A crashed worker cannot release its slots, so the key is bounded in time: it
# expires one hour after the last heartbeat. A live session refreshes its own
# key every SESSION_SLOT_HEARTBEAT_SECONDS, so a long session keeps counting
# while a dead worker's slots disappear within one TTL.
SESSION_SLOT_TTL_SECONDS = 3600
# Well under the TTL: three missed heartbeats still leave the slot counted.
SESSION_SLOT_HEARTBEAT_SECONDS = 60

# Admission is INCR + EXPIRE + the refusal/cleanup compensation in one EVAL.
# Doing them as separate round trips leaves a counted key with no TTL when
# EXPIRE fails after INCR and the compensating DECR also fails.
#
# Return value: the admitted count (> 0), -1 when the cap is already reached
# (the speculative increment is undone), or -2 when the TTL could not be set
# (only this attempt's increment is undone, so a sibling session's slot
# survives and the caller still refuses the uncounted session).
SESSION_SLOT_ADMIT_SCRIPT = """
-- nexus:admit-session-slot
local count = redis.call('INCR', KEYS[1])
local cap = tonumber(ARGV[1])
if count > cap then
    redis.call('DECR', KEYS[1])
    return -1
end
local ttl = tonumber(ARGV[2])
if redis.call('EXPIRE', KEYS[1], ttl) == 0 then
    -- Undo only this attempt's increment. Another session of the same user
    -- may already hold a slot, so the key is removed only when the count
    -- reaches zero; a bare DEL here would erase sibling slots and let the
    -- user exceed the cap.
    local left = redis.call('DECR', KEYS[1])
    if left <= 0 then
        redis.call('DEL', KEYS[1])
    end
    return -2
end
return count
"""

# Release is atomic too. A separate DECR then DELETE lets an admit slip in
# between: DECR at TTL expiry reaches -1, a concurrent INCR reaches 0 and is
# admitted, then the DELETE erases that just-admitted slot (cap + 1). In one
# script the key is only removed while the value is still negative.
SESSION_SLOT_RELEASE_SCRIPT = """
-- nexus:release-session-slot
local count = redis.call('DECR', KEYS[1])
if count < 0 then
    redis.call('DEL', KEYS[1])
    return 0
end
return count
"""

logger = logging.getLogger(__name__)

# The Redis client is built lazily from the limiter's configured URI (never a
# second service/config knob) and cached per URI under this lock.
_session_store_client = None
_session_store_uri = None
_session_store_lock = threading.Lock()

# (value, monotonic_expiry) of the last resolved cap; None means "read again".
_session_cap_cache = None
_session_cap_cache_lock = threading.Lock()


class SessionStoreUnavailable(RuntimeError):
    """The shared session-slot store cannot enforce the cap.

    Raised instead of falling back to per-process counters: a session the
    gateway cannot count must be refused, not admitted uncounted.
    """


def invalidate_session_cap_cache():
    """Drop the cached cap so the next admission re-reads the setting.

    The admin route calls this after its commit (an in-process change is
    immediate); tests call it after writing the row directly.
    """
    global _session_cap_cache
    with _session_cap_cache_lock:
        _session_cap_cache = None


def _read_stored_session_cap():
    """Return the stored cap, or None when absent, invalid or unreadable."""
    from .main import AppSetting, db

    try:
        with db.session.no_autoflush:
            row = db.session.get(AppSetting, SESSION_CAP_SETTING_KEY)
    except Exception:
        # Missing table/column (pre-0003 database), database down or no app
        # context: roll back so the caller's session stays usable and fall
        # back to the built-in default. Only the key name is logged.
        db.session.rollback()
        logger.warning('remote session cap setting %s unreadable; '
                       'using default %d', SESSION_CAP_SETTING_KEY,
                       DEFAULT_MAX_SESSIONS_PER_USER)
        return None
    if row is None:
        return None
    try:
        value = int(str(row.value).strip())
    except (TypeError, ValueError):
        logger.warning('remote session cap setting %s is not an integer; '
                       'using default %d', SESSION_CAP_SETTING_KEY,
                       DEFAULT_MAX_SESSIONS_PER_USER)
        return None
    if not MIN_SESSION_CAP <= value <= MAX_SESSION_CAP:
        logger.warning('remote session cap setting %s is outside %d..%d; '
                       'using default %d', SESSION_CAP_SETTING_KEY,
                       MIN_SESSION_CAP, MAX_SESSION_CAP,
                       DEFAULT_MAX_SESSIONS_PER_USER)
        return None
    return value


def max_sessions_per_user():
    """Return the concurrent native-remote session cap for one user.

    This is the single read path for the limit: it resolves the admin setting
    'remote_max_sessions_per_user' (app_setting, migration 0003) and falls
    back to DEFAULT_MAX_SESSIONS_PER_USER when the row is missing, invalid or
    unreadable. The value is cached for SESSION_CAP_CACHE_SECONDS to keep the
    admit path off the database; invalidate_session_cap_cache() resets it.
    """
    global _session_cap_cache

    now = time.monotonic()
    with _session_cap_cache_lock:
        cached = _session_cap_cache
        if cached is not None and cached[1] > now:
            return cached[0]

    try:
        value = _read_stored_session_cap()
    except Exception:
        # Backstop: any read failure must never block admission accounting.
        logger.warning('remote session cap setting %s unreadable; '
                       'using default %d', SESSION_CAP_SETTING_KEY,
                       DEFAULT_MAX_SESSIONS_PER_USER)
        value = None
    if value is None:
        value = DEFAULT_MAX_SESSIONS_PER_USER
    with _session_cap_cache_lock:
        _session_cap_cache = (value, time.monotonic() + SESSION_CAP_CACHE_SECONDS)
    return value


def _session_slot_key(uid):
    """Shared-store key holding uid's admitted-session count."""
    return '%s:%s' % (SESSION_SLOT_KEY_PREFIX, int(uid))


def _session_store():
    """Return the shared Redis client the cap is counted in.

    The URI is the one Flask-Limiter already uses (RATELIMIT_STORAGE_URI /
    REDIS_URL, resolved by app.main), so no new service or setting exists.
    memory:// is the app's explicit single-process development backend and
    production refuses it at startup, but it still cannot answer for another
    worker, so this fails closed rather than pretending to enforce the cap.
    """
    global _session_store_client, _session_store_uri

    from .main import rate_limit_storage_uri

    try:
        uri = rate_limit_storage_uri()
    except Exception as exc:  # e.g. the production memory:// policy refusal
        raise SessionStoreUnavailable('session store is not configured') from exc
    try:
        uri = validate_session_store_uri(uri)
    except RuntimeError as exc:
        raise SessionStoreUnavailable('session store is not shared') from exc
    with _session_store_lock:
        if _session_store_client is None or _session_store_uri != uri:
            import redis

            _session_store_client = redis.Redis.from_url(
                uri, socket_connect_timeout=1, socket_timeout=1,
                decode_responses=True)
            _session_store_uri = uri
        return _session_store_client


REDIS_URI_SCHEMES = ('redis', 'rediss')


def validate_session_store_uri(uri=None):
    """Fail closed unless the session-slot store is a shared Redis.

    The concurrent-session cap is only authoritative if every worker reads the
    same store. A single-process `memory://` backend cannot answer for another
    worker, and a non-Redis URI (`memcached://`, `unix://`, an HTTP backend)
    is not the store this module speaks. Called at startup next to the
    production memory:// refusal; returning the URI keeps the caller's resolved
    value in one place.

    The failure message names only the scheme, never the URI (it may carry a
    password).
    """
    if uri is None:
        from .main import rate_limit_storage_uri

        uri = rate_limit_storage_uri()
    raw = str(uri or '').strip()
    scheme = raw.split('://', 1)[0].lower() if '://' in raw else ''
    if scheme not in REDIS_URI_SCHEMES:
        raise RuntimeError(
            'session store must be a redis:// or rediss:// URI; got %r'
            % (scheme or 'no scheme'))
    return raw


def _read_slot_count(store, key):
    """Current admitted count for key, or 0 when the key is absent."""
    raw = store.get(key)
    return int(raw) if raw is not None else 0


def active_sessions_for_user(uid):
    """Return how many admitted sessions uid holds in the shared store."""
    key = _session_slot_key(uid)
    try:
        return _read_slot_count(_session_store(), key)
    except SessionStoreUnavailable:
        raise
    except Exception as exc:
        raise SessionStoreUnavailable(
            'session store is unavailable') from exc


def _acquire_session_slot(uid):
    """Reserve one concurrent-session slot for uid in the shared store.

    INCR is atomic across workers, so two gunicorn workers cannot both admit
    the last free slot: only the call whose INCR result is within
    max_sessions_per_user() is admitted. Every admitted session refreshes the
    key TTL, so a worker that dies mid-session leaks its slots for at most
    SESSION_SLOT_TTL_SECONDS.

    Returns False when uid is already at the cap (the increment is undone).
    Raises SessionStoreUnavailable when the store cannot be reached or is not
    a shared backend, so the caller refuses the session instead of admitting
    it uncounted.
    """
    key = _session_slot_key(uid)
    try:
        store = _session_store()
        result = int(store.eval(
            SESSION_SLOT_ADMIT_SCRIPT, 1, key,
            max_sessions_per_user(), SESSION_SLOT_TTL_SECONDS))
    except SessionStoreUnavailable:
        raise
    except Exception as exc:
        raise SessionStoreUnavailable(
            'session store is unavailable') from exc
    if result == -1:
        return False
    if result < 1:
        # The script could not attach the TTL and deleted its own increment:
        # refuse rather than run uncounted.
        raise SessionStoreUnavailable('session slot TTL could not be set')
    return True


def _release_session_slot(uid):
    """Release one slot for uid in one atomic script.

    The script decrements and only deletes the key while the value is still
    negative, so a release at TTL expiry can never erase a concurrently
    admitted slot. A store failure here must never escape into the websocket
    close path; the slot then expires with the key's TTL instead of leaking
    forever.
    """
    key = _session_slot_key(uid)
    try:
        _session_store().eval(SESSION_SLOT_RELEASE_SCRIPT, 1, key)
    except Exception:
        logger.warning('remote session slot release failed', exc_info=True)


def _refresh_session_slot(uid):
    """Renew the slot key TTL while uid's session is live.

    Called from the proxy loop's existing tick (no extra thread). Only EXPIRE
    is needed: one command is already atomic, and a missing key means the
    session was already released or expired, so there is nothing to renew.
    """
    key = _session_slot_key(uid)
    _session_store().expire(key, SESSION_SLOT_TTL_SECONDS)


class RemoteGatewayError(Exception):
    """Base class for connect-time refusals mapped to a close code.

    `uid` carries the authenticated principal when one was established (so
    the denial is audited against the actor); it stays None when the session
    itself failed.
    """

    def __init__(self, message='', uid=None):
        super().__init__(message)
        self.uid = uid


class RemoteNotAuthenticated(RemoteGatewayError):
    """No live server-side session for the presented token."""


class RemoteNotFound(RemoteGatewayError):
    """Unknown device, protocol/provider, or non-member (404-not-403)."""


class RemoteForbidden(RemoteGatewayError):
    """A group member whose role does not grant read access."""


class RemoteMfaRequired(RemoteGatewayError):
    """Remote access requires an enrolled and verified MFA session."""


class RemoteProtocolNotAllowed(RemoteGatewayError):
    """The granted protocols do not include the device's protocol."""


class EgressRefused(RemoteGatewayError):
    """The destination was refused by the egress policy at connect time."""


class ProviderMisconfigured(RemoteGatewayError):
    """Provider configuration (for example the credential store) is invalid.

    Kept distinct from EgressRefused so an operator can tell a destination
    policy refusal from a broken/mis-pinned credential entry. Both close the
    WebSocket 4403; only the audited reason differs.
    """


@dataclass(frozen=True)
class ValidatedTarget:
    """Authorised, use-time-resolved destination for one connection.

    `ip_literal` is the address the gateway must dial. `provider_target`
    is the provider's own target (for session parameters and cleanup) and is
    deliberately not used as the dial address. `group_id` is 0 for a device
    the actor owns directly; otherwise it is the group that granted read.
    """

    ip_literal: str
    port: int
    group_id: int
    uid: int
    protocol: str = ''
    provider_target: ProviderTarget | None = None
    provider: RemoteProvider | None = None


def same_origin(origin, host_url):
    """Whether a WebSocket Origin matches the request host.

    Browsers send Origin on every WebSocket handshake; a cross-site page must
    not be able to ride the user's session cookie. A missing Origin is accepted
    for non-browser clients, which still need the server-side session cookie.
    """
    if not origin:
        return True
    try:
        parsed = urlparse(str(origin))
        expected = urlparse(str(host_url or ''))
    except ValueError:
        return False
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        return False
    return (parsed.scheme == expected.scheme
            and parsed.netloc.lower() == expected.netloc.lower())


def _load_user(uid):
    from .main import User, db

    return db.session.get(User, uid) if uid is not None else None


def _stored_addresses(device, uid=None):
    """Return the create-time validated answers, or None when unpinned."""
    raw = device.validated_addresses
    if raw is None or raw == '':
        return None
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError) as exc:
        # Corrupt pin data must fail closed, not silently re-resolve.
        raise EgressRefused('stored destination data is invalid', uid=uid) from exc
    if not isinstance(parsed, (list, tuple)):
        raise EgressRefused('stored destination data is invalid', uid=uid)
    return tuple(str(item) for item in parsed)


def _authorize_device(device, uid):
    """Return the group id granting read (0 for a directly owned device).

    Connect uses the existing group "read" permission, the same rule the
    inventory API applies in `shared_device_ids()` / `GET /api/devices`:
    every group role (owner/admin/operator/auditor) may read a shared device.
    An auditor group member can therefore open a viewer connection; letting
    them control it is accepted and audited as intentional for this task (no
    new permission or write gate is introduced here -- PM ruling, Task 6/7
    own input gating).
    """
    from .main import GroupDevice, GroupMember, db

    if device.owner_id == uid:
        return 0
    # A directly shared device (DeviceShare) also grants remote access,
    # subject to any protocol restriction applied at the gateway.
    from .main import DeviceShare as _DeviceShare
    direct_share = _DeviceShare.query.filter_by(device_id=device.id,
                                              user_id=uid).first()
    if direct_share is not None and direct_share.permission in ('read', 'control'):
        return 0
    group_ids = [row[0] for row in (
        db.session.query(GroupDevice.group_id)
        .filter_by(device_id=device.id)
        .order_by(GroupDevice.id).all())]
    denied = False
    for group_id in group_ids:
        try:
            require_group_perm(group_id, uid, 'read')
            return group_id
        except HTTPException as exc:
            if exc.code == 403:
                denied = True
            elif exc.code == 404 and (
                    db.session.query(GroupMember.id)
                    .filter_by(group_id=group_id, user_id=uid).first()
                    is not None):
                # The membership row exists but authz accepted no role from
                # it (a stored role outside GROUP_ROLES). Report forbidden
                # rather than pretending the actor is a non-member.
                denied = True
            # 404 without a row: not a member; keep looking at other groups.
            continue
    if denied:
        raise RemoteForbidden('role does not grant remote access', uid=uid)
    # Non-member: indistinguishable from a device that does not exist.
    raise RemoteNotFound('device not available to this principal', uid=uid)


def validate_remote_connect(session_token, device_id, protocol):
    """Authorise and resolve one remote connection.

    Order is deliberate: server session -> active user -> device -> group RBAC
    -> provider lookup -> use-time egress resolution. No bytes are dialed here.
    Raises RemoteNotAuthenticated, RemoteNotFound, RemoteForbidden or
    EgressRefused.
    """
    from .main import Device, db

    # Revocation is checked here, at handshake time only: an already-open
    # session keeps streaming until one side closes. Terminating active
    # streams on revoke is a Task 9 runbook/operational decision; the proxy
    # loop's heartbeat only renews the slot TTL, it does not re-check auth.
    record = lookup_session(session_token)
    if record is None:
        raise RemoteNotAuthenticated('no live server session')
    uid = record.user_id
    user = _load_user(uid)
    if user is None or not user.active:
        raise RemoteNotAuthenticated('session principal is not active')
    # Remote access requires an enrolled MFA (P3). A user without TOTP
    # enrolled cannot open a remote session; the browser is told to enrol
    # first. (Full session-MFA verification requires a verified_at column
    # on the server session; tracked as a follow-up.)
    if not getattr(user, 'totp_enabled', False):
        raise RemoteMfaRequired('MFA enrollment required for remote access',
                                uid=uid)

    try:
        numeric_device_id = int(device_id)
    except (TypeError, ValueError) as exc:
        raise RemoteNotFound('unknown device', uid=uid) from exc
    device = db.session.get(Device, numeric_device_id)
    if device is None:
        raise RemoteNotFound('unknown device', uid=uid)

    # Authorise before touching the provider: an unauthorised principal must
    # not cause provider work or learn whether a protocol is implemented.
    group_id = _authorize_device(device, uid)

    # Protocol-scoped grants (P3): a shared DeviceShare may restrict the
    # protocols the recipient may launch. Owners and group members without an
    # explicit share row are unrestricted.
    from .main import DeviceShare
    share = DeviceShare.query.filter_by(device_id=device.id,
                                       user_id=uid).first()
    if (share is not None and getattr(share, 'protocols', None) is not None
            and str(device.protocol or '').strip().lower()
            not in [str(p).strip().lower() for p in share.protocols]):
        raise RemoteProtocolNotAllowed(
            'protocol not allowed by this share', uid=uid)

    # Task 3 F5: registry._key raises TypeError/ValueError for malformed path
    # segments, not only KeyError. Map all three to 4404, never a 500.
    try:
        provider = get_provider(protocol)
    except (KeyError, TypeError, ValueError) as exc:
        raise RemoteNotFound('unknown protocol', uid=uid) from exc
    if not isinstance(protocol, str) or not protocol.strip():
        raise RemoteNotFound('unknown protocol', uid=uid)
    if str(device.protocol or '').strip().upper() != provider.name.upper():
        raise RemoteNotFound('protocol does not match the device', uid=uid)

    try:
        # Pass the row the gateway already loaded: a provider that also needs
        # it (RDP credential host pinning) must not re-read it or re-resolve
        # DNS a second time. The default ABC method delegates to build_target.
        provider_target = provider.build_target_for_device(device)
    except ProviderConfigurationError as exc:
        # Credential store malformed or pinned to a different host/address:
        # a configuration failure, not an egress policy refusal.
        raise ProviderMisconfigured(
            'provider configuration is invalid', uid=uid) from exc
    except KeyError as exc:
        raise RemoteNotFound('provider could not resolve the device', uid=uid) from exc
    except (TypeError, ValueError) as exc:
        # Providers refuse a target that fails the egress policy at build time.
        raise EgressRefused('provider refused the destination', uid=uid) from exc
    if (not isinstance(provider_target, ProviderTarget)
            or provider_target.device_id != device.id
            or str(provider_target.protocol).strip().lower() != provider.name):
        raise RemoteNotFound('provider returned an inconsistent target', uid=uid)

    stored = _stored_addresses(device, uid)
    # Authoritative use-time resolution. Keyword arguments are intentional:
    # the signature is (host, protocol, port, stored), not (host, port).
    ip_literal = resolve_validated_address(
        device.host, protocol=provider_target.protocol,
        port=provider_target.port, stored=stored)
    if not ip_literal:
        raise EgressRefused('destination refused by egress policy', uid=uid)

    # Providers that pin credential material to a destination get one final
    # check against the literal the gateway is about to dial (not the
    # provider's own build-time lookup, which may be a different round-robin
    # answer). RDP uses this to verify its optional address pin.
    try:
        verify = getattr(provider, 'verify_dial_literal', None)
        if verify is not None:
            verify(provider_target, device, ip_literal)
    except ProviderConfigurationError as exc:
        raise ProviderMisconfigured(
            'provider configuration is invalid', uid=uid) from exc

    return ValidatedTarget(
        ip_literal=ip_literal,
        port=int(provider_target.port),
        group_id=group_id,
        uid=uid,
        protocol=provider.name,
        provider_target=provider_target,
        provider=provider,
    )


def _audit(uid, protocol, device_id, event, outcome, reason=None):
    """Write one redacted audit row (host/address keys never leave the server)."""
    from .main import log_redacted

    meta = {'device_id': int(device_id) if isinstance(device_id, int) else None,
            'protocol': protocol if isinstance(protocol, str) else None,
            'outcome': outcome}
    if reason:
        meta['reason'] = reason
    log_redacted(event, uid, meta=meta)


def _dial_tcp(ip_literal, port):
    """Open the already-validated literal. Never resolve a hostname here."""
    try:
        literal = str(ipaddress.ip_address(str(ip_literal)))
    except ValueError as exc:
        # Defense in depth: a provider bug must not turn the dial into a
        # second, rebindable DNS lookup.
        raise OSError('gateway destination is not an IP literal') from exc
    remote_socket = socket.create_connection(
        (literal, int(port)), timeout=DIAL_TIMEOUT_SECONDS)
    # The connect timeout must never become the read timeout: a static RDP or
    # VNC session may legitimately send nothing for minutes. Leaving the
    # socket in timeout mode makes recv raise socket.timeout, which the proxy
    # would misread as EOF.
    remote_socket.settimeout(None)
    return remote_socket


def _proxy_connections(ws, remote_socket, *, heartbeat=None,
                       heartbeat_interval=SESSION_SLOT_HEARTBEAT_SECONDS,
                       clock=time.monotonic):
    """Pump bytes both ways until either side closes.

    One reader thread for remote->browser, main loop for browser->remote. Only
    one thread writes to each side, so no write interleaving is possible.

    `heartbeat` is invoked from this loop's existing tick (no extra thread) at
    most once per `heartbeat_interval`: it renews the session-slot TTL so a
    session that outlives the TTL is still counted. A heartbeat failure is
    logged, never fatal: losing one renewal is not worth the connection.
    `clock`/`heartbeat_interval` are seams for a deterministic test.
    """
    stop = threading.Event()
    last_heartbeat = clock()

    def remote_to_ws():
        try:
            while not stop.is_set():
                data = remote_socket.recv(PROXY_CHUNK_BYTES)
                if not data:
                    break
                ws.send(data)
        except (OSError, ConnectionClosed, RuntimeError):
            pass
        finally:
            stop.set()

    reader = threading.Thread(target=remote_to_ws, name='remote-gateway-reader',
                              daemon=True)
    reader.start()
    try:
        while not stop.is_set():
            data = ws.receive(timeout=PROXY_RECEIVE_TIMEOUT)
            if heartbeat is not None and clock() - last_heartbeat >= heartbeat_interval:
                last_heartbeat = clock()
                try:
                    heartbeat()
                except Exception:
                    logger.warning('remote session slot heartbeat failed',
                                   exc_info=True)
            if data is None:
                continue
            if data == '' or data == b'':
                # An empty WebSocket frame is not an EOF. Ignore it; only
                # ConnectionClosed (or a socket error) ends the session.
                continue
            if isinstance(data, str):
                data = data.encode()
            remote_socket.sendall(data)
    except (ConnectionClosed, OSError, RuntimeError):
        pass
    finally:
        stop.set()
        try:
            remote_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        reader.join(timeout=PROXY_JOIN_TIMEOUT)


def _safe_close(ws, code, message):
    """Close a WebSocket without letting a transport error escape."""
    try:
        ws.close(code, message)
    except Exception:  # pragma: no cover - transport already gone
        logger.debug('websocket close failed', exc_info=True)


def handle_remote_session(ws, protocol, device_id, session_token, *,
                          origin=None, host_url=None, dial=None, proxy=None):
    """Authenticate, authorise, dial and proxy one WebSocket session.

    Kept transport-agnostic (it only uses ws.send/receive/close) so the core
    can be tested without a live upgrade. `dial`/`proxy` are seams for tests.

    The body is wrapped so a bug in a Task 5/7 provider or in the proxy can
    never escape over an already-upgraded socket: HTTPErrors close 4429
    (the route rate limit or the per-user concurrent-session cap; the route's
    limiter usually rejects before the upgrade, this is defense in depth) or
    1011, and any other exception is logged and closes 1011.

    4429 on the wire therefore means either "rate limited" or "too many active
    sessions" -- the client shows a terminal session-cap message for it and
    does not reconnect. An unavailable shared session store closes 1011 and is
    audited as session_store_unavailable, because that is a server fault, not
    a per-user limit.
    """
    try:
        _run_remote_session(ws, protocol, device_id, session_token,
                            origin=origin, host_url=host_url, dial=dial,
                            proxy=proxy)
    except HTTPException as exc:
        code = (WEBSOCKET_RATE_LIMITED if exc.code == 429
                else WEBSOCKET_INTERNAL_ERROR)
        _safe_close(ws, code, 'rate limited' if exc.code == 429
                    else 'internal error')
    except Exception:
        logger.exception('remote gateway session failed')
        _safe_close(ws, WEBSOCKET_INTERNAL_ERROR, 'internal error')


def _run_remote_session(ws, protocol, device_id, session_token, *,
                        origin=None, host_url=None, dial=None, proxy=None):
    """Body of handle_remote_session; always called behind its error boundary."""
    if not same_origin(origin, host_url):
        _audit(None, protocol, device_id, AUDIT_REMOTE_CONNECT, 'denied',
               reason='origin')
        _safe_close(ws, CLOSE_FORBIDDEN, 'forbidden')
        return

    try:
        target = validate_remote_connect(session_token, device_id, protocol)
    except RemoteNotAuthenticated:
        _audit(None, protocol, device_id, AUDIT_REMOTE_CONNECT, 'denied',
               reason='unauthenticated')
        _safe_close(ws, CLOSE_FORBIDDEN, 'forbidden')
        return
    except RemoteNotFound as exc:
        _audit(exc.uid, protocol, device_id, AUDIT_REMOTE_CONNECT, 'denied',
               reason='not_found')
        _safe_close(ws, CLOSE_NOT_FOUND, 'not found')
        return
    except RemoteForbidden as exc:
        _audit(exc.uid, protocol, device_id, AUDIT_REMOTE_CONNECT, 'denied',
               reason='forbidden')
        _safe_close(ws, CLOSE_FORBIDDEN, 'forbidden')
        return
    except RemoteMfaRequired as exc:
        _audit(exc.uid, protocol, device_id, AUDIT_REMOTE_CONNECT, 'denied',
               reason='mfa_required')
        _safe_close(ws, CLOSE_FORBIDDEN, 'mfa_required')
        return
    except RemoteProtocolNotAllowed as exc:
        _audit(exc.uid, protocol, device_id, AUDIT_REMOTE_CONNECT, 'denied',
               reason='protocol_not_allowed')
        _safe_close(ws, CLOSE_FORBIDDEN, 'protocol_not_allowed')
        return
    except EgressRefused as exc:
        _audit(exc.uid, protocol, device_id, AUDIT_REMOTE_CONNECT, 'denied',
               reason='egress_refused')
        _safe_close(ws, CLOSE_FORBIDDEN, 'forbidden')
        return
    except ProviderMisconfigured as exc:
        # Distinct from egress_refused: the destination policy may be fine and
        # the deployment's credential entry is the thing that needs fixing.
        _audit(exc.uid, protocol, device_id, AUDIT_REMOTE_CONNECT, 'denied',
               reason='provider_misconfigured')
        _safe_close(ws, CLOSE_FORBIDDEN, 'misconfigured')
        return

    # Admission control: cap concurrent sessions per authenticated user
    # *before* dialing, so an over-limit handshake costs no connection and no
    # reader thread. The count lives in the limiter's shared store, so the cap
    # holds across gunicorn workers. The slot is released by the outer finally
    # below on every exit (normal close, proxy error, dial failure).
    try:
        admitted = _acquire_session_slot(target.uid)
    except SessionStoreUnavailable:
        # Fail closed: if the cap cannot be counted it is not enforced, so the
        # session is refused rather than admitted uncounted. 1011 (not 4429)
        # because this is a server-side store fault, not a per-user cap hit.
        _audit(target.uid, target.protocol, device_id, AUDIT_REMOTE_CONNECT,
               'denied', reason='session_store_unavailable')
        _safe_close(ws, WEBSOCKET_INTERNAL_ERROR, 'session store unavailable')
        return
    if not admitted:
        _audit(target.uid, target.protocol, device_id, AUDIT_REMOTE_CONNECT,
               'denied', reason='too_many_sessions')
        _safe_close(ws, WEBSOCKET_RATE_LIMITED, 'too many sessions')
        return

    try:
        try:
            remote_socket = (dial or _dial_tcp)(target.ip_literal, target.port)
        except OSError:
            _audit(target.uid, target.protocol, device_id,
                   AUDIT_REMOTE_CONNECT, 'dial_failed')
            _safe_close(ws, CLOSE_FORBIDDEN, 'unavailable')
            return

        _audit(target.uid, target.protocol, device_id, AUDIT_REMOTE_CONNECT,
               'allowed')
        try:
            if proxy is not None:
                proxy(ws, remote_socket)
            else:
                # The real loop owns the live-session heartbeat: the slot TTL
                # is refreshed on its existing tick so a session outliving
                # SESSION_SLOT_TTL_SECONDS stays counted.
                _proxy_connections(
                    ws, remote_socket,
                    heartbeat=lambda: _refresh_session_slot(target.uid))
        finally:
            try:
                remote_socket.close()
            except OSError:
                pass
            if target.provider is not None and target.provider_target is not None:
                target.provider.close_target(target.provider_target)
            _audit(target.uid, target.protocol, device_id,
                   AUDIT_REMOTE_DISCONNECT, 'closed')
    finally:
        _release_session_slot(target.uid)


def register_remote_gateway(app, limiter, csrf):
    """Register GET /ws/remote/<protocol>/<int:device_id> on app.

    The registered view fails closed unless NEXUS_NATIVE_REMOTE_ENABLED opts
    in (default off): a disabled deployment gets a plain 403 before the
    socket upgrade, with a reason='disabled' audit denial, and never
    authenticates, resolves or dials.

    Uses the existing limiter and the global CSRFProtect: the route is
    GET-only (no state-changing handshake) and is not added to the CSRF
    exemption list. The plain HTTP response (for example the limiter's
    pre-upgrade 429) inherits app.main's self-only CSP; the upgraded 101 is
    written by simple-websocket directly to the socket and bypasses Flask's
    after_request middleware, so whether a browser accepts the same-origin
    wss:// under connect-src 'self' is proven in Task 6, not here.
    """
    if app.extensions.get('csrf') is not csrf:
        raise RuntimeError('CSRFProtect must be initialised before the gateway')

    from flask import request, session
    from flask_sock import Sock

    sock = Sock(app)

    def remote_websocket(ws, protocol, device_id):
        handle_remote_session(
            ws, protocol, device_id, session.get('sid'),
            origin=request.headers.get('Origin'),
            host_url=request.host_url,
        )

    def flag_gated_view(*args, **kwargs):
        # Fail closed when the native viewer is not opted in (default off).
        # The check runs before Sock, so a disabled deployment never upgrades
        # the socket, touches the session store, resolves a destination or
        # dials. The route stays registered only so the GET-only/CSRF
        # invariants remain testable; it is functionally unreachable.
        from .main import native_remote_enabled

        if not native_remote_enabled():
            view_args = request.view_args or {}
            _audit(None, view_args.get('protocol'), view_args.get('device_id'),
                   AUDIT_REMOTE_CONNECT, 'denied', reason='disabled')
            return 'native remote gateway disabled', 403
        return sock_view(*args, **kwargs)

    flag_gated_view.__name__ = 'remote_websocket'

    # Sock registers its own wrapper, which performs the HTTP Upgrade (writes
    # 101 directly to the socket) before calling the inner function. Wrapping
    # that function with the limiter inside Sock would therefore raise a 429
    # only after the upgrade, leaking the socket and its thread. Register the
    # route first, then replace the registered view with the limiter wrapper:
    # the limit is then evaluated by Flask before Sock runs, so an over-limit
    # handshake gets a plain HTTP 429 with no upgrade, auth or dial.
    endpoint = 'remote_websocket'
    sock.route('/ws/remote/<protocol>/<int:device_id>', methods=['GET'],
               endpoint=endpoint)(remote_websocket)
    # Sock.route() registers its own upgrade view; capture it so the gate
    # delegates to that wrapper, not to the inner handler that expects an
    # already-upgraded ws argument.
    sock_view = app.view_functions[endpoint]
    # The flag gate wraps Sock's upgrade wrapper, so the limiter (outermost)
    # still rejects an over-limit handshake before anything else runs, while
    # a flag-off deployment is refused with a plain 403 before the upgrade.
    app.view_functions[endpoint] = limiter.limit('20 per minute')(
        flag_gated_view)

    # Deployment prerequisite (Task 9 runbook): the TLS proxy must forward
    # the public Host and X-Forwarded-Proto so ProxyFix (x_proto=1) makes
    # request.host_url match the browser Origin. Otherwise same_origin()
    # rejects every handshake with 4403.
    return sock
