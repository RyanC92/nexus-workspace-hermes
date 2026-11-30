"""noVNC provider and viewer tests (Task 7).

Scope: the VNC provider contract (same ABC as RDP), the viewer slice behind
the existing flag, and a disposable-fixture VNC suite that drives the real
gateway/provider pair over a socketpair (connect, auth-fail, input, resize,
disconnect). No VNC server and no noVNC bundle are required: the viewer slice
sends the same UTF-8 JSON event frames as the RDP slice and the gateway
forwards them verbatim.

Environment/DB isolation mirrors tests/test_remote_rdp.py: DATABASE_URL is
forced to an isolated tmp SQLite DB (or an explicitly named loopback
*_test/*_parity database) before app.main is imported, so drop_all() in the
fixtures can never touch a real deployment.
"""
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

_TEST_DIR = tempfile.mkdtemp(prefix='nexus-vnc-tests-')
_TEST_DATABASE_URL = os.environ.get('NEXUS_TEST_DATABASE_URL', '').strip()
if _TEST_DATABASE_URL:
    _parsed = urlparse(_TEST_DATABASE_URL)
    _db_name = _parsed.path.lstrip('/')
    if not (_parsed.scheme.startswith('sqlite')
            or (_parsed.hostname in ('127.0.0.1', 'localhost', '::1')
                and _db_name.endswith(('_test', '_parity')))):
        raise RuntimeError(
            'NEXUS_TEST_DATABASE_URL must be sqlite or a loopback database '
            'named *_test/*_parity; got %r' % _TEST_DATABASE_URL)
    os.environ['DATABASE_URL'] = _TEST_DATABASE_URL
else:
    os.environ['DATABASE_URL'] = 'sqlite:///' + os.path.join(_TEST_DIR, 'test.sqlite')
os.environ['NEXUS_SECRET_KEY'] = 'test-secret-key-not-for-production'
os.environ['NEXUS_SECURE_COOKIES'] = '0'
os.environ.pop('OIDC_ISSUER', None)

import pytest  # noqa: E402

from app.egress import resolve_validated_address  # noqa: E402
from app.main import Device, User, app as flask_app, db  # noqa: E402
from app.providers import get_provider  # noqa: E402
from app.providers.base import (  # noqa: E402
    ProviderCapabilities,
    ProviderTarget,
    RemoteProvider,
)
from app.remote_gateway import (  # noqa: E402
    ProviderMisconfigured,
    handle_remote_session,
    validate_remote_connect,
)
from app.sessions import create_server_session  # noqa: E402
from remote_support import RecordingWebSocket, recv_exact  # noqa: E402

# Imported inside tests that need them so this module stays collectable during
# the red phase, when app.providers.vnc does not exist yet. The red assertion
# is get_provider('vnc') raising KeyError, not a collection error.
CREDENTIALS_ENV = 'NEXUS_VNC_CREDENTIALS'

STATIC_ROOT = Path(flask_app.static_folder)
RDP_VIEWER_JS = STATIC_ROOT / 'js' / 'remote' / 'ironrdp-viewer.js'
VNC_VIEWER_JS = STATIC_ROOT / 'js' / 'remote' / 'novnc-viewer.js'
CORE_JS = STATIC_ROOT / 'js' / 'remote' / 'remote-viewer-core.js'

NODE_CORE_TEST = (Path(__file__).resolve().parents[1]
                  / 'tests' / 'js' / 'remote-viewer-core.test.mjs')
VIEWER_EVENTS_RE = re.compile(
    r"var EVENTS = Object\.freeze\(\{\s*"
    r"key: '([^']+)',\s*pointer: '([^']+)',\s*resize: '([^']+)'\s*\}\);")


def viewer_events(path=CORE_JS):
    """Read a viewer's exported event kinds so tests cannot drift from it."""
    match = VIEWER_EVENTS_RE.search(Path(path).read_text(encoding='utf-8'))
    assert match, 'viewer EVENTS export not found in %s' % path
    return dict(zip(('key', 'pointer', 'resize'), match.groups(),
                    strict=False))


def both_viewers_share_ws_framing():
    """True when both slices share one transport implementation.

    The framing (UTF-8 JSON text frames with key/pointer/resize kinds, the
    bufferedAmount gate, the same-origin socket guard and reconnect policy)
    now lives once in remote-viewer-core.js; each slice names only its
    protocol. This asserts both slices actually use that core.
    """
    try:
        core_source = CORE_JS.read_text(encoding='utf-8')
        rdp_source = RDP_VIEWER_JS.read_text(encoding='utf-8')
        vnc_source = VNC_VIEWER_JS.read_text(encoding='utf-8')
        events = viewer_events()
    except (OSError, AssertionError):
        return False

    if set(events) != {'key', 'pointer', 'resize'}:
        return False

    for token in (
            'new WebSocket(socketPath)',
            'var body = JSON.stringify(payload);',
            'ws.send(body)',
            'bufferedAmount',
            'OUTBOUND_HIGH_WATER',
            'kind: EVENTS.key',
            'kind: EVENTS.pointer',
            'kind: EVENTS.resize',
    ):
        if token not in core_source:
            return False

    return ("protocol: 'rdp'" in rdp_source
            and "protocol: 'vnc'" in vnc_source
            and 'core.mount(' in rdp_source
            and 'core.mount(' in vnc_source)


@pytest.fixture()
def app_ctx():
    with flask_app.app_context():
        db.drop_all()
        db.create_all()
        yield
        db.session.remove()
        db.drop_all()


def make_device(host='localhost', protocol='VNC', stored=None):
    user = User(email='vnc-owner@example.com', password_hash='not-a-real-hash',
                role='operator', active=True, totp_enabled=True)
    db.session.add(user)
    db.session.commit()
    device = Device(
        name='vnc-box',
        host=host,
        protocol=protocol,
        owner_id=user.id,
        validated_addresses=(json.dumps(list(stored)) if stored is not None else None),
    )
    db.session.add(device)
    db.session.commit()
    return device.id


def make_user_for_login(email):
    user = User(email=email, password_hash='not-a-real-hash',
                role='operator', active=True, totp_enabled=True)
    db.session.add(user)
    db.session.commit()
    return user.id


def sign_in(client, uid):
    with client.session_transaction() as sess:
        sess['uid'] = uid
        sess['mfa_verified'] = True
        sess.permanent = True


@pytest.fixture()
def client(app_ctx):
    return flask_app.test_client()


def audit_rows(event, device_id):
    from app.main import Audit

    matched = []
    for row in db.session.query(Audit).filter_by(event=event).all():
        meta = json.loads(row.meta_json) if row.meta_json else {}
        if meta.get('device_id') == device_id:
            matched.append(meta)
    return matched


# ===========================================================================
# Provider contract (same ABC as the RDP provider)
# ===========================================================================

def test_vnc_provider_registered():
    provider = get_provider('vnc')
    assert provider.name == 'vnc'
    assert isinstance(provider, RemoteProvider)
    # The registry normalises case, so a VNC device row and a route segment
    # with different casing resolve to the same provider.
    assert get_provider('VNC') is provider


def test_vnc_capabilities_are_static_declarations(app_ctx):
    provider = get_provider('vnc')
    caps = provider.capabilities()
    # Resize is a static client-side offer with runtime best-effort
    # negotiation, not a per-target pre-connect probe; VNC has no audio.
    assert caps == ProviderCapabilities(
        protocol='vnc',
        supports_resize=True,
        supports_clipboard=True,
        supports_audio=False,
    )
    provider.build_target(make_device())
    assert provider.capabilities() == caps


def test_vnc_build_target_uses_egress_literal(app_ctx):
    device_id = make_device('localhost')
    target = get_provider('vnc').build_target(device_id)
    assert isinstance(target, ProviderTarget)
    assert (target.device_id, target.protocol) == (device_id, 'vnc')
    assert target.port == 5900
    expected = resolve_validated_address(
        'localhost', protocol='vnc', port=target.port, stored=None)
    assert target.ip_literal == expected


def test_vnc_build_target_uses_keyword_egress_arguments(app_ctx, monkeypatch):
    """Pins the egress call to keywords so port can never land in protocol."""
    import app.providers.vnc as vnc_module

    calls = []

    def spy(host, protocol=None, port=None, stored=None):
        calls.append({'host': host, 'protocol': protocol, 'port': port,
                      'stored': stored})
        return '93.184.216.34'

    monkeypatch.setattr(vnc_module, 'resolve_validated_address', spy)
    device_id = make_device('localhost')
    target = get_provider('vnc').build_target(device_id)

    assert calls == [{'host': 'localhost', 'protocol': 'vnc', 'port': 5900,
                      'stored': None}]
    assert (target.ip_literal, target.port) == ('93.184.216.34', 5900)


def test_vnc_build_target_forwards_stored_answers(app_ctx, monkeypatch):
    import app.providers.vnc as vnc_module

    calls = []

    def spy(host, protocol=None, port=None, stored=None):
        calls.append((host, protocol, port, stored))
        return '10.0.0.7'

    monkeypatch.setattr(vnc_module, 'resolve_validated_address', spy)
    device_id = make_device('10.0.0.7', stored=('10.0.0.7',))
    get_provider('vnc').build_target(device_id)

    assert calls == [('10.0.0.7', 'vnc', 5900, ('10.0.0.7',))]


def test_vnc_password_entry_is_refused_without_leaking(app_ctx, monkeypatch):
    """DEF-1: password VNC has no auth bridge, and refusal leaks nothing.

    A provisioned password entry means RFB Authentication, which the byte
    proxy cannot perform. The provider must refuse it (ProviderConfigurationError)
    rather than hand material to the gateway, and neither the target nor the
    error may carry the value.
    """
    device_id = make_device('localhost')
    secret = 'super-secret-vnc-password'
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'password': secret, 'host': 'localhost'},
    }))
    provider = get_provider('vnc')
    target = provider.build_target(device_id)

    # Neither auth bytes nor a password-shaped field may ride on the target
    # returned to the gateway/viewer boundary.
    target_dict = target.__dict__
    assert not any(k in target_dict for k in
                   ('password', 'vnc_auth', 'auth', 'credential'))
    assert secret not in repr(target_dict)
    assert secret not in repr(target)

    # The gateway-only seam refuses to return unusable material.
    device = db.session.get(Device, device_id)
    with pytest.raises(ValueError) as raised:
        provider.credentials_for(target, device, target.ip_literal)
    assert 'RFB authentication bridge' in str(raised.value)
    assert secret not in str(raised.value)


def test_vnc_credentials_absent_by_default(app_ctx, monkeypatch):
    monkeypatch.delenv(CREDENTIALS_ENV, raising=False)
    device_id = make_device('localhost')
    provider = get_provider('vnc')
    device = db.session.get(Device, device_id)
    target = provider.build_target(device_id)
    assert provider.credentials_for(target, device, target.ip_literal) is None


def test_vnc_malformed_credential_store_fails_closed(app_ctx, monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, '{not-json')
    with pytest.raises(ValueError):
        get_provider('vnc').build_target(device_id)


def test_vnc_unknown_device_raises_key_error(app_ctx):
    with pytest.raises(KeyError):
        get_provider('vnc').build_target(9999)


def test_vnc_provider_refuses_non_vnc_device(app_ctx):
    device_id = make_device('localhost', protocol='RDP')
    with pytest.raises(ValueError):
        get_provider('vnc').build_target(device_id)


def test_vnc_build_target_refuses_denied_destination(app_ctx):
    device_id = make_device('169.254.169.254')
    with pytest.raises(ValueError):
        get_provider('vnc').build_target(device_id)


def test_vnc_provider_through_the_gateway(app_ctx):
    device_id = make_device('localhost')
    owner_id = db.session.get(Device, device_id).owner_id
    token = create_server_session(owner_id)

    target = validate_remote_connect(token, device_id, 'vnc')

    assert (target.protocol, target.port) == ('vnc', 5900)
    assert target.ip_literal == resolve_validated_address(
        'localhost', protocol='vnc', port=5900, stored=None)
    assert target.provider_target.ip_literal == target.ip_literal
    assert target.provider is get_provider('vnc')


def test_vnc_close_target_is_a_clean_no_op(app_ctx):
    device_id = make_device('localhost')
    provider = get_provider('vnc')
    target = provider.build_target(device_id)
    assert provider.close_target(target) is None


# --- credential pinning (same trust boundary as Task 5) ------------------

def test_vnc_null_credential_store_fails_closed(app_ctx, monkeypatch):
    """A parsed-null store is malformed, not "no store": no silent dial."""
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, 'null')
    with pytest.raises(ValueError) as raised:
        get_provider('vnc').build_target(device_id)
    assert 'must be a JSON object' in str(raised.value)


def test_vnc_credential_host_pin_must_match_the_saved_device(app_ctx,
                                                             monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'password': 'secret', 'host': 'not-this-host.example'},
    }))
    with pytest.raises(ValueError) as raised:
        get_provider('vnc').build_target(device_id)
    assert 'host pin' in str(raised.value)


def test_vnc_credential_pin_is_mandatory(app_ctx, monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'password': 'secret'},
    }))
    with pytest.raises(ValueError) as raised:
        get_provider('vnc').build_target(device_id)
    assert 'must include a host pin' in str(raised.value)


def test_vnc_ignores_the_rdp_unpinned_escape_hatch(app_ctx, monkeypatch):
    """The shared parser's flag is per-provider: no VNC legacy hatch exists."""
    device_id = make_device('localhost')
    monkeypatch.setenv('NEXUS_RDP_ALLOW_UNPINNED', '1')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'password': 'secret'},
    }))
    with pytest.raises(ValueError) as raised:
        get_provider('vnc').build_target(device_id)
    assert 'must include a host pin' in str(raised.value)


def test_vnc_blank_password_is_refused(app_ctx, monkeypatch):
    device_id = make_device('localhost')
    for entry in ({'host': 'localhost'},
                  {'password': '   ', 'host': 'localhost'},
                  {'password': '', 'host': 'localhost'}):
        monkeypatch.setenv(CREDENTIALS_ENV,
                           json.dumps({str(device_id): entry}))
        with pytest.raises(ValueError):
            get_provider('vnc').build_target(device_id)


def test_vnc_credential_address_pin_must_match_the_dialed_literal(
        app_ctx, monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'password': 'secret', 'host': 'localhost',
                         'address': '203.0.113.9'},
    }))
    provider = get_provider('vnc')
    target = provider.build_target(device_id)
    device = db.session.get(Device, device_id)
    with pytest.raises(ValueError) as raised:
        provider.credentials_for(target, device, target.ip_literal)
    assert 'address pin' in str(raised.value)


def test_gateway_verifies_vnc_address_pin_against_the_dialed_literal(
        app_ctx, monkeypatch):
    device_id = make_device('localhost')
    owner_id = db.session.get(Device, device_id).owner_id
    token = create_server_session(owner_id)
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'password': 'secret', 'host': 'localhost',
                         'address': '203.0.113.9'},
    }))
    with pytest.raises(ProviderMisconfigured):
        validate_remote_connect(token, device_id, 'vnc')


def test_gateway_refuses_a_vnc_password_entry_before_dial(app_ctx,
                                                        monkeypatch):
    """DEF-1: the gateway maps an unusable VNC password to provider_misconfigured.

    No dial happens: validate_remote_connect never returns a target for a
    password-protected device while the RFB bridge is unwired.
    """
    device_id = make_device('localhost')
    owner_id = db.session.get(Device, device_id).owner_id
    token = create_server_session(owner_id)
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'password': 'secret', 'host': 'localhost'},
    }))
    with pytest.raises(ProviderMisconfigured) as raised:
        validate_remote_connect(token, device_id, 'vnc')
    assert 'secret' not in str(raised.value)


def test_vnc_credentials_for_requires_the_loaded_device_row(app_ctx,
                                                            monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'password': 'secret', 'host': 'localhost'},
    }))
    provider = get_provider('vnc')
    target = provider.build_target(device_id)
    with pytest.raises(ValueError) as raised:
        provider.credentials_for(target, None, target.ip_literal)
    assert 'Device row' in str(raised.value)


# ===========================================================================
# VNC suite on disposable fixtures (real gateway + provider, socketpair)
# ===========================================================================

_UNSET = object()


@pytest.fixture()
def vnc_suite(app_ctx, monkeypatch):
    """One owner, one VNC device, one live server session.

    No credential entry is provisioned by default: the byte-proxy slice only
    supports unauthenticated VNC. `store` is a valid password entry kept for
    the DEF-1 fail-closed tests; those tests set it explicitly, and every
    helper restores the credential-free default so the connection-path tests
    never inherit it.
    """
    user = User(email='vnc-suite@example.com', password_hash='not-a-real-hash',
                role='operator', active=True, totp_enabled=True)
    db.session.add(user)
    db.session.commit()
    device = Device(name='vnc-suite-box', host='localhost', protocol='VNC',
                    owner_id=user.id)
    db.session.add(device)
    db.session.commit()
    token = create_server_session(user.id)
    secret = 'suite-vnc-password'
    store = json.dumps({
        str(device.id): {'password': secret, 'host': 'localhost'},
    })
    monkeypatch.delenv(CREDENTIALS_ENV, raising=False)
    return {'device_id': device.id, 'uid': user.id, 'token': token,
            'secret': secret, 'store': store, 'monkeypatch': monkeypatch}


class SessionResult:
    """Outcome of one viewer session driven through the real gateway."""

    def __init__(self, suite, ws, dialed, forwarded=b'', expected=None):
        self.suite = suite
        self.ws = ws
        self.dialed = dialed
        self.forwarded = forwarded
        self.expected = expected

    def latest(self, event):
        rows = audit_rows(event, self.suite['device_id'])
        return rows[-1] if rows else {}

    def audited(self, event):
        return bool(audit_rows(event, self.suite['device_id']))

    @property
    def close_code(self):
        return self.ws.close_code

    @property
    def outcome(self):
        if self.ws.close_code == 4404:
            return 'not-found'
        if self.ws.close_code == 4403:
            reason = self.latest('remote.connect').get('reason')
            return 'auth-fail' if reason == 'provider_misconfigured' else 'denied'
        if self.latest('remote.connect').get('outcome') == 'allowed':
            return 'connected'
        return 'failed'

    @property
    def ok(self):
        return self.close_code is None and self.outcome == 'connected'

    @property
    def acked(self):
        return (self.close_code is None and self.expected is not None
                and self.forwarded == self.expected)


def run_viewer_session(suite, incoming=(), token=_UNSET):
    """Drive one VNC session; the dial seam returns a loopback socketpair."""
    local, peer = socket.socketpair()
    ws = RecordingWebSocket(list(incoming))
    dialed = []
    try:
        handle_remote_session(
            ws, 'vnc', suite['device_id'],
            suite['token'] if token is _UNSET else token,
            dial=lambda ip, port: (dialed.append((ip, port)), local)[1])
        return ws, dialed, peer
    finally:
        local.close()


def viewer_connect(suite):
    ws, dialed, peer = run_viewer_session(suite)
    peer.close()
    return SessionResult(suite, ws, dialed)


def viewer_connect_bad_creds(suite):
    """A broken credential entry fails closed, never as an egress refusal."""
    monkeypatch = suite['monkeypatch']
    try:
        monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
            str(suite['device_id']): {'password': '', 'host': 'localhost'},
        }))
        ws, dialed, peer = run_viewer_session(suite)
        peer.close()
        return SessionResult(suite, ws, dialed)
    finally:
        # Later helpers in the same test need the credential-free default.
        monkeypatch.delenv(CREDENTIALS_ENV, raising=False)


def key(letter):
    return {'kind': viewer_events()['key'], 'action': 'keydown', 'key': letter}


def send_input(suite, event):
    payload = json.dumps(event)
    expected = payload.encode()
    ws, dialed, peer = run_viewer_session(suite, [payload])
    try:
        forwarded = recv_exact(peer, len(expected))
    finally:
        peer.close()
    return SessionResult(suite, ws, dialed, forwarded, expected)


def resize(suite, width, height):
    return send_input(suite, {'kind': viewer_events()['resize'],
                              'width': width, 'height': height})


def disconnect(suite):
    ws, dialed, peer = run_viewer_session(suite)
    peer.close()
    return SessionResult(suite, ws, dialed)


def test_vnc_suite_on_disposable_fixture(vnc_suite):
    assert viewer_connect(vnc_suite).ok is True
    assert viewer_connect_bad_creds(vnc_suite).outcome == 'auth-fail'
    assert send_input(vnc_suite, key('A')).acked is True
    assert resize(vnc_suite, 1280, 800).acked is True
    assert disconnect(vnc_suite).audited('remote.disconnect') is True


def test_vnc_shares_provider_contract_and_framing():
    assert issubclass(type(get_provider('vnc')), RemoteProvider)
    assert both_viewers_share_ws_framing() is True


def test_vnc_suite_reconnect_after_disconnect(vnc_suite):
    """A reconnect is a fresh handshake, not a reused authorisation."""
    assert viewer_connect(vnc_suite).ok is True
    assert disconnect(vnc_suite).audited('remote.disconnect') is True
    assert viewer_connect(vnc_suite).ok is True
    # Each helper opens its own handshake: connect, the disconnect probe,
    # then the reconnect. Every one was re-authorised and audited.
    allowed = [meta for meta in
               audit_rows('remote.connect', vnc_suite['device_id'])
               if meta.get('outcome') == 'allowed']
    assert len(allowed) == 3


def test_vnc_suite_forwards_pointer_events(vnc_suite):
    event = {'kind': viewer_events()['pointer'], 'action': 'mousemove',
             'x': 12, 'y': 34, 'button': 0, 'buttons': 0, 'deltaY': 0}
    assert send_input(vnc_suite, event).acked is True


def test_vnc_suite_connect_input_resize_disconnect(vnc_suite):
    """The permitted owner drives connect -> input -> resize -> disconnect."""
    events = viewer_events()
    key_event = json.dumps({'kind': events['key'], 'action': 'keydown',
                            'key': 'A'})
    resize_event = json.dumps({'kind': events['resize'], 'width': 1280,
                               'height': 800})
    ws, dialed, peer = run_viewer_session(vnc_suite, [key_event, resize_event])
    try:
        # connect: the gateway dials the use-time egress literal, never the
        # viewer, and the port stays the VNC whitelist entry.
        assert len(dialed) == 1
        assert dialed[0][1] == 5900
        assert dialed[0][0] in ('127.0.0.1', '::1')
        connect_meta = audit_rows('remote.connect', vnc_suite['device_id'])[-1]
        assert connect_meta['outcome'] == 'allowed'
        assert connect_meta['protocol'] == 'vnc'

        # Input and resize are the UTF-8 JSON events the viewer emits; the
        # gateway forwards them verbatim and in order.
        key_bytes = key_event.encode()
        resize_bytes = resize_event.encode()
        assert recv_exact(peer, len(key_bytes)) == key_bytes
        assert recv_exact(peer, len(resize_bytes)) == resize_bytes
        assert ws.close_code is None
        assert audit_rows('remote.disconnect', vnc_suite['device_id'])
    finally:
        peer.close()


def test_vnc_suite_unauthenticated_close_4403_without_dial(vnc_suite):
    ws, dialed, peer = run_viewer_session(vnc_suite, token=None)
    peer.close()
    assert ws.close_code == 4403
    assert dialed == []
    meta = audit_rows('remote.connect', vnc_suite['device_id'])[-1]
    assert (meta['outcome'], meta['reason']) == ('denied', 'unauthenticated')
    assert meta['protocol'] == 'vnc'


def test_vnc_suite_bad_credentials_close_4403_without_dial(vnc_suite):
    result = viewer_connect_bad_creds(vnc_suite)
    assert result.close_code == 4403
    assert result.dialed == []
    meta = result.latest('remote.connect')
    assert meta['reason'] == 'provider_misconfigured'
    assert meta['reason'] != 'egress_refused'


def test_vnc_suite_password_configuration_fails_closed_before_dial(vnc_suite):
    """DEF-1: 4403 provider_misconfigured, no dial, zero bytes, no secret.

    The live defect was a 101 followed by the target's RFB 003.008 greeting.
    With a password entry and no auth bridge the gateway must refuse first.
    """
    monkeypatch = vnc_suite['monkeypatch']
    monkeypatch.setenv(CREDENTIALS_ENV, vnc_suite['store'])
    try:
        ws, dialed, peer = run_viewer_session(vnc_suite)
        # The dial seam is never called, so the socketpair's near end is
        # closed and this read proves no greeting was proxied either way.
        peer.settimeout(0.2)
        try:
            forwarded = peer.recv(1024)
        except socket.timeout:
            forwarded = b''
        peer.close()
    finally:
        monkeypatch.delenv(CREDENTIALS_ENV, raising=False)

    assert ws.close_code == 4403
    assert dialed == []
    assert ws.sent == []
    assert forwarded == b''
    meta = audit_rows('remote.connect', vnc_suite['device_id'])[-1]
    assert (meta['outcome'], meta['reason']) == (
        'denied', 'provider_misconfigured')
    assert vnc_suite['secret'] not in json.dumps(meta)
    assert vnc_suite['secret'] not in str(ws.sent)


def test_vnc_suite_refuses_a_non_vnc_device(vnc_suite):
    """The gateway refuses a protocol/device mismatch with 4404, no dial."""
    from app.main import Device
    from app.sessions import create_server_session

    owner = db.session.get(Device, vnc_suite['device_id']).owner_id
    device = Device(name='rdp-not-vnc', host='localhost', protocol='RDP',
                    owner_id=owner)
    db.session.add(device)
    db.session.commit()
    token = create_server_session(owner)

    local, peer = socket.socketpair()
    dialed = []
    ws = RecordingWebSocket()
    try:
        handle_remote_session(
            ws, 'vnc', device.id, token,
            dial=lambda ip, port: (dialed.append((ip, port)), local)[1])
    finally:
        local.close()
        peer.close()
    assert ws.close_code == 4404
    assert dialed == []


# ===========================================================================
# Viewer slice: framing, CSP-safe host page, clipboard, auth-fail mapping
# ===========================================================================

def test_vnc_viewer_exposes_the_mount_dispose_contract():
    source = VNC_VIEWER_JS.read_text(encoding='utf-8')
    core = CORE_JS.read_text(encoding='utf-8')
    assert 'NoVNCViewer' in source
    assert 'mount: mount' in source
    assert "protocol: 'vnc'" in source
    assert 'EVENTS: core.EVENTS' in source
    # The shared transport owns the socket, backpressure and teardown.
    assert 'dispose: dispose' in core
    assert 'new WebSocket(socketPath)' in core
    assert 'bufferedAmount' in core
    assert 'OUTBOUND_HIGH_WATER' in core
    assert 'ws.send(body)' in core
    assert 'ResizeObserver' in core
    assert '/ws/remote/' in core
    # Same-origin only; the viewer never sees a target address.
    for text in (source, core):
        assert 'ws://' not in text and 'wss://' not in text
    assert 'parsed.origin !== global.location.origin' in core


def test_vnc_viewer_never_takes_the_socket_url_from_query_or_fragment():
    source = VNC_VIEWER_JS.read_text(encoding='utf-8')
    core = CORE_JS.read_text(encoding='utf-8')
    template = (STATIC_ROOT.parent / 'templates' / 'workspace.html').read_text(
        encoding='utf-8')
    # The gateway URL is server-rendered and fixed; never parsed out of the
    # page's own query string or fragment (upstream novnc/noVNC#2051 class).
    for text in (source, core):
        assert 'location.search' not in text
        assert 'location.hash' not in text
    assert 'parsed.search || parsed.hash' in core
    assert 'data-novnc-socket-url="{{ novnc_socket_url }}"' in template


def test_vnc_viewer_uses_textcontent_and_value_for_clipboard():
    source = VNC_VIEWER_JS.read_text(encoding='utf-8')
    assert 'clipboardPasteFrom' in source
    assert 'clipboardInput.value' in source
    assert 'clipboardOutput.textContent =' in source
    # Remote clipboard text is attacker-influenced: never parsed as markup.
    for token in ('innerHTML', 'insertAdjacentHTML', 'outerHTML',
                  'document.write'):
        assert token not in source, token


def test_vnc_viewer_is_csp_safe_with_no_inline_or_eval_paths():
    source = (VNC_VIEWER_JS.read_text(encoding='utf-8')
              + CORE_JS.read_text(encoding='utf-8'))
    for token in (
            "createElement('style')", 'createElement("style")',
            "createElement('link')", 'createElement("link")',
            'new Worker(', 'URL.createObjectURL', 'eval(', 'new Function(',
            'data:application/wasm', 'Uint8Array(['):
        assert token not in source, token


def test_vnc_viewer_maps_auth_fail_close_codes():
    source = VNC_VIEWER_JS.read_text(encoding='utf-8')
    assert 'event.code === 4403' in source
    assert 'event.code === 4404' in source
    assert 'authentication failed' in source.lower()
    assert 'remote device not found' in source.lower()


def test_vnc_viewer_does_not_reconnect_after_auth_fail():
    source = VNC_VIEWER_JS.read_text(encoding='utf-8')
    core = CORE_JS.read_text(encoding='utf-8')
    # A slice status for 4403/4404 is terminal: the core returns before
    # scheduleReconnect(), so a credential failure never loops.
    assert 'event.code === 4403' in source
    assert 'event.code === 4404' in source
    close_block = core.split('ws.onclose = function (event) {', 1)[1]
    before_reconnect = close_block.split('scheduleReconnect();', 1)[0]
    assert 'opts.closeStatus' in before_reconnect
    assert 'return;' in before_reconnect


def test_viewers_treat_4429_as_a_terminal_session_cap_refusal():
    """Behavioural: the pure closeDisposition() says 4429 never reconnects.

    Run with node --test against the exported core policy instead of splitting
    the viewer source around scheduleReconnect(): a string split only proved
    where a literal appeared, not what the policy returns. Skipped when node
    (>= 20, for node --test) is unavailable.
    """
    node = shutil.which('node')
    if not node:
        pytest.skip('node is required for the viewer core policy test')
    version = subprocess.run(
        [node, '--version'], capture_output=True, text=True, check=False)
    major = version.stdout.strip().lstrip('v').split('.', 1)[0]
    if not major.isdigit() or int(major) < 20:
        pytest.skip('node >= 20 is required for node --test')

    result = subprocess.run(
        [node, '--test', str(NODE_CORE_TEST)],
        cwd=NODE_CORE_TEST.parents[2], capture_output=True, text=True,
        check=False)
    assert result.returncode == 0, result.stdout + result.stderr

    # Both slices inherit it from the core instead of duplicating the branch.
    for path in (RDP_VIEWER_JS, VNC_VIEWER_JS):
        source = path.read_text(encoding='utf-8')
        assert '4429' not in source, path
        assert 'Too many active sessions' not in source, path
        assert 'core.mount(' in source


def test_vnc_viewer_offers_client_side_scaling_and_remote_resize():
    source = VNC_VIEWER_JS.read_text(encoding='utf-8')
    core = CORE_JS.read_text(encoding='utf-8')
    # scaleViewport is local-only and always available; requestResize stays a
    # separate best-effort remote request, exactly as the assessment records.
    assert 'scaleViewport' in source
    assert 'rfb.scaleViewport = scaleViewport' in source
    assert 'setScale = function' in source
    assert 'kind: EVENTS.resize' in core
    # Canvas scaling uses the drawing buffer/class, never an inline style.
    assert '.style.' not in source


def test_vnc_viewer_guards_resize_dimensions():
    core = CORE_JS.read_text(encoding='utf-8')
    assert 'width > MAX_RESIZE' in core
    assert 'height > MAX_RESIZE' in core
    assert 'MAX_RESIZE = 16384' in core
    assert 'resize dimensions are out of range' in core


def test_vnc_viewer_reconnects_with_bounded_backoff():
    core = CORE_JS.read_text(encoding='utf-8')
    assert 'RECONNECT_BASE_MS' in core
    assert 'RECONNECT_MAX_MS' in core
    assert 'MAX_RECONNECTS' in core
    assert 'Math.pow(2, reconnects)' in core
    assert 'global.clearTimeout(reconnectTimer)' in core


def test_vnc_viewer_shares_rdp_ws_framing():
    assert both_viewers_share_ws_framing() is True


# --- flag-gated template mount -------------------------------------------

def test_workspace_omits_vnc_viewer_when_flag_is_off(client, monkeypatch):
    monkeypatch.delenv('NEXUS_NATIVE_REMOTE_ENABLED', raising=False)
    sign_in(client, make_user_for_login('vnc-flag-off@example.com'))
    page = client.get('/').data.decode()
    assert 'novnc-viewer.js' not in page
    assert 'nativeVncMount' not in page


def test_workspace_mounts_external_vnc_viewer_when_flag_is_on(
        client, monkeypatch, strict_template):
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    uid = make_user_for_login('vnc-flag-on@example.com')
    device = Device(name='vnc-box', host='localhost', protocol='VNC',
                    owner_id=uid)
    db.session.add(device)
    db.session.commit()
    sign_in(client, uid)
    page = client.get('/?device=%d' % device.id).data.decode()
    assert '/static/js/remote/novnc-viewer.js' in page
    assert 'nativeVncMount' in page
    # Server-rendered, fixed socket path; the pin comes from the release pin.
    assert 'data-novnc-device-id="%d"' % device.id in page
    assert 'data-novnc-socket-url="/ws/remote/vnc/%d"' % device.id in page
    assert 'data-novnc-pin="v1.7.0"' in page
    # The mount is gated on the saved device's protocol, not the flag alone.
    assert 'nativeRdpMount' not in page
    assert 'ironrdp-viewer.js' not in page
    # External script only: the strict-CSP template invariant still holds.
    strict_template(page)


def test_vnc_socket_url_ignores_a_caller_supplied_url(client, monkeypatch):
    """A full URL in the query string never becomes the gateway URL."""
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    uid = make_user_for_login('vnc-url-inject@example.com')
    device = Device(name='vnc-inject', host='localhost', protocol='VNC',
                    owner_id=uid)
    db.session.add(device)
    db.session.commit()
    sign_in(client, uid)
    page = client.get(
        '/?device=%d&socketUrl=wss://evil.example/ws'
        '&socket_url=wss://evil.example/ws' % device.id).data.decode()
    assert 'evil.example' not in page
    assert ('data-novnc-socket-url="/ws/remote/vnc/%d"' % device.id) in page


def test_workspace_keeps_the_guacamole_path_untouched(client, monkeypatch):
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    sign_in(client, make_user_for_login('vnc-guac@example.com'))
    page = client.get('/').data.decode()
    # The live workspace routes RDP/VNC launches through the configured
    # Guacamole broker; the native viewer must not replace that path.
    assert 'RDP and VNC require a configured Guacamole connection.' in page
    assert 'data-proto="rdp"' in page
    assert 'data-proto="vnc"' in page
    assert 'nativeVncMount' not in page
    assert 'nativeRdpMount' not in page


def test_workspace_csp_stays_strict_for_vnc(
        client, monkeypatch, expected_csp_enabled):
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    sign_in(client, make_user_for_login('vnc-csp@example.com'))
    response = client.get('/?device=7')
    csp = response.headers['Content-Security-Policy']
    assert csp == expected_csp_enabled
    assert "script-src 'self' 'wasm-unsafe-eval'" in csp
    assert "'unsafe-inline'" not in csp
    assert "'unsafe-eval'" not in csp


def test_vnc_password_never_reaches_the_workspace_page(client, monkeypatch):
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    uid = make_user_for_login('vnc-page-secret@example.com')
    device = Device(name='vnc-secret-box', host='localhost', protocol='VNC',
                    owner_id=uid)
    db.session.add(device)
    db.session.commit()
    secret = 'page-must-never-see-this'
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device.id): {'password': secret, 'host': 'localhost'},
    }))
    sign_in(client, uid)
    page = client.get('/?device=%d' % device.id).data.decode()
    assert secret not in page
    assert 'page-must-never-see-this' not in page
