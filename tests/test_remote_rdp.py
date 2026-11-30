"""IronRDP server-side provider tests (Task 5).

Scope is the provider contract only: registration, a dial-ready target built
from the use-time egress answer, and credential containment. Authentication,
authorisation and the byte transport stay in the gateway and are exercised in
tests/test_remote_gateway.py.

The environment/DB block mirrors the other DB-backed modules: isolate
DATABASE_URL before importing app.main so the fixtures' drop_all() can never
touch a real database.
"""
import json
import os
import tempfile
from urllib.parse import urlparse

_TEST_DIR = tempfile.mkdtemp(prefix='nexus-rdp-tests-')
# Never trust an ambient DATABASE_URL: importing app.main runs create_all()
# and the fixtures run drop_all(), so a shell pointing at a real deployment
# would be destructive. Use the isolated tmp SQLite DB unless
# NEXUS_TEST_DATABASE_URL explicitly opts in, and only for SQLite or a
# loopback *_test/*_parity database.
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

# The credential-store env name and the provider class are imported inside the
# tests that need them: the module must be collectable during the Task 5 red
# phase, when app.providers.rdp does not exist yet. The red assertion is the
# KeyError from get_provider('rdp'), not a collection error.
CREDENTIALS_ENV = 'NEXUS_RDP_CREDENTIALS'


@pytest.fixture()
def app_ctx():
    with flask_app.app_context():
        db.drop_all()
        db.create_all()
        yield
        db.session.remove()
        db.drop_all()


def make_device(host='localhost', protocol='RDP', stored=None):
    user = User(email='rdp-owner@example.com', password_hash='not-a-real-hash',
                role='operator', active=True, totp_enabled=True)
    db.session.add(user)
    db.session.commit()
    device = Device(
        name='rdp-box',
        host=host,
        protocol=protocol,
        owner_id=user.id,
        validated_addresses=(json.dumps(list(stored)) if stored is not None else None),
    )
    db.session.add(device)
    db.session.commit()
    return device.id


def test_rdp_provider_registered():
    provider = get_provider('rdp')
    assert provider.name == 'rdp'
    assert isinstance(provider, RemoteProvider)


def test_rdp_capabilities_are_static_declarations(app_ctx):
    provider = get_provider('rdp')
    caps = provider.capabilities()
    assert caps == ProviderCapabilities(
        protocol='rdp',
        supports_resize=True,
        supports_clipboard=True,
        supports_audio=True,
    )
    # Static: not derived from a device, target or live session.
    provider.build_target(make_device())
    assert provider.capabilities() == caps


def test_rdp_build_target_uses_egress_literal(app_ctx):
    device_id = make_device('localhost')
    target = get_provider('rdp').build_target(device_id)
    assert isinstance(target, ProviderTarget)
    assert (target.device_id, target.protocol) == (device_id, 'rdp')
    assert target.port == 3389
    # Mirrors the provider's own call: keyword form, (host, protocol, port,
    # stored) -- the plan sketch's positional "host, target.port" is wrong.
    expected = resolve_validated_address(
        'localhost', protocol='rdp', port=target.port, stored=None)
    assert target.ip_literal == expected


def test_rdp_build_target_uses_keyword_egress_arguments(app_ctx, monkeypatch):
    """Pins the egress call to keywords so port can never land in protocol."""
    import app.providers.rdp as rdp_module

    calls = []

    def spy(host, protocol=None, port=None, stored=None):
        calls.append({'host': host, 'protocol': protocol, 'port': port,
                      'stored': stored})
        return '93.184.216.34'

    monkeypatch.setattr(rdp_module, 'resolve_validated_address', spy)
    device_id = make_device('localhost')
    target = get_provider('rdp').build_target(device_id)

    assert calls == [{'host': 'localhost', 'protocol': 'rdp', 'port': 3389,
                      'stored': None}]
    assert (target.ip_literal, target.port) == ('93.184.216.34', 3389)


def test_rdp_build_target_forwards_stored_answers(app_ctx, monkeypatch):
    """The create-time pin is passed to the use-time check, not dropped."""
    import app.providers.rdp as rdp_module

    calls = []

    def spy(host, protocol=None, port=None, stored=None):
        calls.append((host, protocol, port, stored))
        return '10.0.0.7'

    monkeypatch.setattr(rdp_module, 'resolve_validated_address', spy)
    device_id = make_device('10.0.0.7', stored=('10.0.0.7',))
    get_provider('rdp').build_target(device_id)

    assert calls == [('10.0.0.7', 'rdp', 3389, ('10.0.0.7',))]


def test_rdp_credentials_never_leave_server(app_ctx, monkeypatch):
    device_id = make_device('localhost')
    secret = 'super-secret-nla-password'
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'username': 'operator', 'password': secret,
                         'domain': 'CORP', 'host': 'localhost'},
    }))
    provider = get_provider('rdp')
    target = provider.build_target(device_id)

    target_dict = target.__dict__
    assert not any(k in target_dict for k in
                   ('password', 'nla_hash', 'vnc_auth', 'username',
                    'credential'))
    assert 'password' not in repr(target_dict)
    assert secret not in repr(target_dict)
    assert secret not in repr(target)

    # The gateway, not the viewer, asks for the credential material; its repr
    # never contains the password either.
    device = db.session.get(Device, device_id)
    credentials = provider.credentials_for(target, device, target.ip_literal)
    assert (credentials.username, credentials.password) == ('operator', secret)
    assert secret not in repr(credentials)


def test_rdp_credentials_absent_by_default(app_ctx, monkeypatch):
    monkeypatch.delenv(CREDENTIALS_ENV, raising=False)
    device_id = make_device('localhost')
    provider = get_provider('rdp')
    device = db.session.get(Device, device_id)
    target = provider.build_target(device_id)
    assert provider.credentials_for(target, device, target.ip_literal) is None


def test_rdp_malformed_credential_store_fails_closed(app_ctx, monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, '{not-json')
    with pytest.raises(ValueError):
        get_provider('rdp').build_target(device_id)


def test_rdp_unknown_device_raises_key_error(app_ctx):
    with pytest.raises(KeyError):
        get_provider('rdp').build_target(9999)


def test_rdp_provider_refuses_non_rdp_device(app_ctx):
    device_id = make_device('localhost', protocol='VNC')
    with pytest.raises(ValueError):
        get_provider('rdp').build_target(device_id)


def test_rdp_build_target_refuses_denied_destination(app_ctx):
    device_id = make_device('169.254.169.254')
    with pytest.raises(ValueError):
        get_provider('rdp').build_target(device_id)


def test_rdp_provider_through_the_gateway(app_ctx):
    """The real provider resolves end-to-end through validate_remote_connect."""
    from app.main import Device, db
    from app.remote_gateway import validate_remote_connect
    from app.sessions import create_server_session

    device_id = make_device('localhost')
    owner_id = db.session.get(Device, device_id).owner_id
    token = create_server_session(owner_id)

    target = validate_remote_connect(token, device_id, 'rdp')

    assert (target.protocol, target.port) == ('rdp', 3389)
    assert target.ip_literal == resolve_validated_address(
        'localhost', protocol='rdp', port=3389, stored=None)
    assert target.provider_target.ip_literal == target.ip_literal
    assert target.provider is get_provider('rdp')


def test_rdp_close_target_is_a_clean_no_op(app_ctx):
    device_id = make_device('localhost')
    provider = get_provider('rdp')
    target = provider.build_target(device_id)
    assert provider.close_target(target) is None


# ===========================================================================
# Task 6: IronRDP viewer slice, RDP regression suite and CSP conformance
# ===========================================================================
#
# The builder below uses disposable per-test rows (app_ctx drops/creates the
# schema) and the real gateway/provider pair against a socketpair, so no RDP
# server or WASM runtime is needed. Connect, input, resize and disconnect are
# the byte-level behaviours the browser viewer drives; auth-fail covers both a
# missing server session and a broken credential store.

import re  # noqa: E402
import socket  # noqa: E402
from pathlib import Path  # noqa: E402


from app.remote_gateway import (  # noqa: E402
    ProviderMisconfigured,
    handle_remote_session,
    validate_remote_connect,
)
from app.sessions import create_server_session  # noqa: E402
from remote_support import RecordingWebSocket, recv_exact  # noqa: E402

STATIC_ROOT = Path(flask_app.static_folder)
VIEWER_JS = STATIC_ROOT / 'js' / 'remote' / 'ironrdp-viewer.js'
CORE_JS = STATIC_ROOT / 'js' / 'remote' / 'remote-viewer-core.js'
STUB_DIR = STATIC_ROOT / 'js' / 'remote' / 'ironrdp-pkg' / 'ironrdp-v0.17.0'

VIEWER_EVENTS_RE = re.compile(
    r"var EVENTS = Object\.freeze\(\{\s*"
    r"key: '([^']+)',\s*pointer: '([^']+)',\s*resize: '([^']+)'\s*\}\);")


def viewer_events():
    """Read the viewer's exported event kinds so tests cannot drift from it."""
    match = VIEWER_EVENTS_RE.search(CORE_JS.read_text(encoding='utf-8'))
    assert match, 'viewer EVENTS export not found'
    return dict(zip(('key', 'pointer', 'resize'), match.groups(),
                    strict=False))


def audit_rows(event, device_id):
    from app.main import Audit

    matched = []
    for row in db.session.query(Audit).filter_by(event=event).all():
        meta = json.loads(row.meta_json) if row.meta_json else {}
        if meta.get('device_id') == device_id:
            matched.append(meta)
    return matched


@pytest.fixture()
def client(app_ctx):
    return flask_app.test_client()


def sign_in(client, uid):
    with client.session_transaction() as sess:
        sess['uid'] = uid
        sess['mfa_verified'] = True
        sess.permanent = True


@pytest.fixture()
def rdp_suite(app_ctx, monkeypatch):
    """One owner, one RDP device, one live server session and pinned creds."""
    user = User(email='rdp-suite@example.com', password_hash='not-a-real-hash',
                role='operator', active=True, totp_enabled=True)
    db.session.add(user)
    db.session.commit()
    device = Device(name='rdp-suite-box', host='localhost', protocol='RDP',
                    owner_id=user.id)
    db.session.add(device)
    db.session.commit()
    token = create_server_session(user.id)
    secret = 'suite-nla-password'
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device.id): {'username': 'operator', 'password': secret,
                         'domain': 'CORP', 'host': 'localhost'},
    }))
    return {'device_id': device.id, 'uid': user.id, 'token': token,
            'secret': secret}


def test_rdp_suite_connect_input_resize_disconnect(rdp_suite):
    """A permitted owner drives connect -> input -> resize -> disconnect."""
    local, peer = socket.socketpair()
    dialed = []
    events = viewer_events()
    key_event = json.dumps({'kind': events['key'], 'action': 'keydown',
                            'key': 'A'})
    resize_event = json.dumps({'kind': events['resize'], 'width': 1280,
                               'height': 800})
    ws = RecordingWebSocket([key_event, resize_event])
    try:
        handle_remote_session(
            ws, 'rdp', rdp_suite['device_id'], rdp_suite['token'],
            dial=lambda ip, port: (dialed.append((ip, port)), local)[1])

        # connect: the gateway dialled the use-time egress literal, never the
        # viewer, and the target's port stays the RDP whitelist.
        assert len(dialed) == 1
        assert dialed[0][1] == 3389
        assert dialed[0][0] in ('127.0.0.1', '::1')
        connect_meta = audit_rows('remote.connect', rdp_suite['device_id'])[0]
        assert connect_meta['outcome'] == 'allowed'

        # input and resize are the UTF-8 JSON events the viewer actually
        # emits; the gateway forwards them verbatim and in order, and the
        # browser never speaks to the target directly.
        key_bytes = key_event.encode()
        resize_bytes = resize_event.encode()
        assert recv_exact(peer, len(key_bytes)) == key_bytes
        assert recv_exact(peer, len(resize_bytes)) == resize_bytes

        # disconnect: a clean client EOF closes the target and audits it.
        assert ws.close_code is None
        assert len(audit_rows('remote.disconnect', rdp_suite['device_id'])) == 1
    finally:
        local.close()
        peer.close()


def test_rdp_suite_forwards_viewer_text_events_verbatim(rdp_suite):
    """The viewer sends UTF-8 JSON text; the gateway encodes and forwards it."""
    local, peer = socket.socketpair()
    events = viewer_events()
    payload = json.dumps({'kind': events['key'], 'key': 'A',
                          'action': 'keydown'})
    expected = payload.encode()
    ws = RecordingWebSocket([payload])
    try:
        handle_remote_session(
            ws, 'rdp', rdp_suite['device_id'], rdp_suite['token'],
            dial=lambda ip, port: local)
        assert recv_exact(peer, len(expected)) == expected
    finally:
        local.close()
        peer.close()


def test_rdp_suite_auth_fail_closes_4403_without_dial(rdp_suite):
    dialed = []
    ws = RecordingWebSocket()
    handle_remote_session(
        ws, 'rdp', rdp_suite['device_id'], None,
        dial=lambda ip, port: dialed.append((ip, port)))

    assert ws.close_code == 4403
    assert dialed == []
    meta = audit_rows('remote.connect', rdp_suite['device_id'])[0]
    assert (meta['outcome'], meta['reason']) == ('denied', 'unauthenticated')


def test_rdp_suite_bad_credentials_are_not_egress_refused(rdp_suite,
                                                          monkeypatch):
    """A broken credential entry fails closed with its own audit reason."""
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(rdp_suite['device_id']): {'username': 'operator', 'password': '',
                                      'host': 'localhost'},
    }))
    with pytest.raises(ProviderMisconfigured):
        validate_remote_connect(rdp_suite['token'], rdp_suite['device_id'], 'rdp')

    dialed = []
    ws = RecordingWebSocket()
    handle_remote_session(
        ws, 'rdp', rdp_suite['device_id'], rdp_suite['token'],
        dial=lambda ip, port: dialed.append((ip, port)))

    assert ws.close_code == 4403
    assert dialed == []
    meta = audit_rows('remote.connect', rdp_suite['device_id'])[0]
    assert meta['reason'] == 'provider_misconfigured'
    # Distinct from an egress refusal: the destination policy was fine.
    assert meta['reason'] != 'egress_refused'


def test_rdp_suite_null_store_is_provider_misconfigured_and_never_dials(
        rdp_suite, monkeypatch):
    """A parsed-null store is malformed, not "no store": fail closed, no dial."""
    monkeypatch.setenv(CREDENTIALS_ENV, 'null')
    with pytest.raises(ProviderMisconfigured):
        validate_remote_connect(rdp_suite['token'], rdp_suite['device_id'], 'rdp')

    dialed = []
    ws = RecordingWebSocket()
    handle_remote_session(
        ws, 'rdp', rdp_suite['device_id'], rdp_suite['token'],
        dial=lambda ip, port: dialed.append((ip, port)))

    assert ws.close_code == 4403
    assert dialed == []
    meta = audit_rows('remote.connect', rdp_suite['device_id'])[0]
    assert meta['reason'] == 'provider_misconfigured'


# --- carried Task 5 review gates -----------------------------------------

def test_rdp_credential_host_pin_must_match_the_saved_device(app_ctx,
                                                             monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'username': 'operator', 'password': 'secret',
                         'host': 'not-this-host.example'},
    }))
    with pytest.raises(ValueError) as raised:
        get_provider('rdp').build_target(device_id)
    assert 'host pin' in str(raised.value)


def test_rdp_credential_pin_is_mandatory(app_ctx, monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.delenv('NEXUS_RDP_ALLOW_UNPINNED', raising=False)
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'username': 'operator', 'password': 'secret'},
    }))
    with pytest.raises(ValueError) as raised:
        get_provider('rdp').build_target(device_id)
    assert 'must include a host pin' in str(raised.value)


def test_rdp_unpinned_escape_hatch_logs_and_accepts(app_ctx, monkeypatch,
                                                     caplog):
    device_id = make_device('localhost')
    monkeypatch.setenv('NEXUS_RDP_ALLOW_UNPINNED', '1')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'username': 'operator', 'password': 'secret'},
    }))
    with caplog.at_level('WARNING', logger='app.providers.rdp'):
        target = get_provider('rdp').build_target(device_id)
    assert target.device_id == device_id
    assert 'no host pin' in caplog.text


def test_rdp_credential_address_pin_must_match_the_dialed_literal(
        app_ctx, monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'username': 'operator', 'password': 'secret',
                         'host': 'localhost', 'address': '203.0.113.9'},
    }))
    provider = get_provider('rdp')
    target = provider.build_target(device_id)
    device = db.session.get(Device, device_id)
    with pytest.raises(ValueError) as raised:
        provider.credentials_for(target, device, target.ip_literal)
    assert 'address pin' in str(raised.value)


def test_gateway_verifies_the_address_pin_against_the_dialed_literal(
        app_ctx, monkeypatch):
    device_id = make_device('localhost')
    owner_id = db.session.get(Device, device_id).owner_id
    token = create_server_session(owner_id)
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'username': 'operator', 'password': 'secret',
                         'host': 'localhost', 'address': '203.0.113.9'},
    }))
    with pytest.raises(ProviderMisconfigured):
        validate_remote_connect(token, device_id, 'rdp')


def test_rdp_blank_password_is_refused(app_ctx, monkeypatch):
    device_id = make_device('localhost')
    for entry in ({'username': 'operator', 'host': 'localhost'},
                  {'username': 'operator', 'password': '   ',
                   'host': 'localhost'}):
        monkeypatch.setenv(CREDENTIALS_ENV,
                           json.dumps({str(device_id): entry}))
        with pytest.raises(ValueError):
            get_provider('rdp').build_target(device_id)


def test_rdp_explicit_passwordless_credential_is_accepted(app_ctx,
                                                          monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'username': 'operator', 'passwordless': True,
                         'host': 'localhost'},
    }))
    provider = get_provider('rdp')
    target = provider.build_target(device_id)
    device = db.session.get(Device, device_id)
    credentials = provider.credentials_for(target, device, target.ip_literal)
    assert credentials.password == ''
    assert credentials.passwordless is True


def test_rdp_credentials_for_accepts_the_loaded_device(app_ctx, monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'username': 'operator', 'password': 'secret',
                         'host': 'localhost'},
    }))
    provider = get_provider('rdp')
    device = db.session.get(Device, device_id)
    target = provider.build_target_for_device(device)
    credentials = provider.credentials_for(target, device, target.ip_literal)
    assert credentials.username == 'operator'
    assert 'secret' not in repr(credentials)


def test_credentials_for_requires_the_loaded_device_row(app_ctx,
                                                       monkeypatch):
    device_id = make_device('localhost')
    monkeypatch.setenv(CREDENTIALS_ENV, json.dumps({
        str(device_id): {'username': 'operator', 'password': 'secret',
                         'host': 'localhost'},
    }))
    provider = get_provider('rdp')
    target = provider.build_target(device_id)
    with pytest.raises(ValueError) as raised:
        provider.credentials_for(target, None, target.ip_literal)
    assert 'Device row' in str(raised.value)


def test_gateway_hands_the_loaded_device_to_the_provider(app_ctx, monkeypatch):
    device_id = make_device('localhost')
    owner_id = db.session.get(Device, device_id).owner_id
    token = create_server_session(owner_id)
    provider = get_provider('rdp')
    seen = []
    original = provider.build_target_for_device

    def spy(device):
        seen.append(device)
        return original(device)

    monkeypatch.setattr(provider, 'build_target_for_device', spy)
    validate_remote_connect(token, device_id, 'rdp')
    assert len(seen) == 1
    assert isinstance(seen[0], Device)
    assert seen[0].id == device_id


# --- flag-gated template mount -------------------------------------------

def test_workspace_omits_viewer_when_flag_is_off(client, monkeypatch):
    monkeypatch.delenv('NEXUS_NATIVE_REMOTE_ENABLED', raising=False)
    uid = make_user_for_login('flag-off@example.com')
    sign_in(client, uid)
    page = client.get('/').data.decode()
    assert 'ironrdp-viewer.js' not in page
    assert 'nativeRdpMount' not in page


def test_workspace_mounts_external_viewer_when_flag_is_on(client, monkeypatch,
                                                          strict_template):
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    uid = make_user_for_login('flag-on@example.com')
    device = Device(name='rdp-box', host='localhost', protocol='RDP',
                    owner_id=uid)
    db.session.add(device)
    db.session.commit()
    sign_in(client, uid)
    page = client.get('/?device=%d' % device.id).data.decode()
    assert '/static/js/remote/ironrdp-viewer.js' in page
    assert 'nativeRdpMount' in page
    # The pin is server-rendered; the viewer reads it, never a second copy.
    assert 'data-ironrdp-pin="ironrdp-v0.17.0"' in page
    # The mount is gated on the saved device's protocol, not the flag alone.
    assert 'nativeVncMount' not in page
    assert 'novnc-viewer.js' not in page
    # External bundle only: the strict-CSP template invariant still holds.
    strict_template(page)


def make_user_for_login(email):
    user = User(email=email, password_hash='not-a-real-hash',
                role='operator', active=True, totp_enabled=True)
    db.session.add(user)
    db.session.commit()
    return user.id


# --- same-origin WASM path and CSP proof --------------------------------

# EXPECTED_CSP_ENABLED/DISABLED come from tests/conftest.py so RDP, VNC and
# the shared regression suite compare one literal per flag state. The wasm
# token is granted only while the native viewer is enabled.


def csp_directives(response):
    csp = response.headers['Content-Security-Policy']
    directives = {}
    for part in csp.split(';'):
        part = part.strip()
        if part:
            name, _, values = part.partition(' ')
            directives[name] = values.split()
    return csp, directives


def test_wasm_bundle_respects_self_only_csp(client, monkeypatch,
                                           expected_csp_enabled):
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    response = client.get('/static/js/remote/ironrdp-pkg/')
    assert response.status_code == 200

    csp, directives = csp_directives(response)
    # F8: assert the full header, not just one directive.
    assert csp == expected_csp_enabled
    assert directives['script-src'] == ["'self'", "'wasm-unsafe-eval'"]
    assert "'unsafe-inline'" not in csp
    # Quoted: 'wasm-unsafe-eval' must not satisfy a loose substring check.
    assert "'unsafe-eval'" not in csp
    assert directives['connect-src'] == ["'self'"]

    payload = response.get_json()
    assert payload['pin'] == 'ironrdp-v0.17.0'
    assert payload['status'] == 'stub'
    assert payload['assets']['manifest.json'].startswith(
        '/static/js/remote/ironrdp-pkg/ironrdp-v0.17.0/')
    # No inline bootstrap or dynamic code in the served manifest.
    assert b'eval(' not in response.data
    assert b'data:application/wasm' not in response.data


def test_workspace_csp_allows_wasm_but_no_inline_or_unsafe_eval(
        client, monkeypatch, expected_csp_enabled):
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    uid = make_user_for_login('csp-viewer@example.com')
    sign_in(client, uid)
    response = client.get('/')
    csp, directives = csp_directives(response)
    assert csp == expected_csp_enabled
    assert directives['script-src'] == ["'self'", "'wasm-unsafe-eval'"]
    assert "'unsafe-inline'" not in csp
    assert "'unsafe-eval'" not in csp
    assert directives['style-src'] == ["'self'"]
    assert directives['connect-src'] == ["'self'"]


def test_wasm_asset_is_served_same_origin_as_application_wasm(client):
    response = client.get(
        '/static/js/remote/ironrdp-pkg/ironrdp-v0.17.0/ironrdp-stub.wasm')
    assert response.status_code == 200
    assert 'application/wasm' in response.headers['Content-Type']
    assert response.data[:4] == b'\x00asm'
    csp, _ = csp_directives(response)
    assert "'unsafe-inline'" not in csp


def test_viewer_bundle_has_no_runtime_style_link_worker_or_inline_wasm():
    sources = [VIEWER_JS.read_text(encoding='utf-8')]
    sources.append((STUB_DIR / 'ironrdp-stub.js').read_text(encoding='utf-8'))
    sources.append((STUB_DIR / 'manifest.json').read_text(encoding='utf-8'))

    banned = [
        "createElement('style')", 'createElement("style")',
        "createElement('link')", 'createElement("link")',
        'new Worker(', 'URL.createObjectURL', 'data:application/wasm',
        'innerHTML', 'eval(',
    ]
    for source in sources:
        for token in banned:
            assert token not in source, token


def test_viewer_exposes_the_mount_dispose_contract():
    slice_source = VIEWER_JS.read_text(encoding='utf-8')
    core_source = CORE_JS.read_text(encoding='utf-8')
    assert 'IronRDPViewer' in slice_source
    assert 'mount: mount' in slice_source
    assert "protocol: 'rdp'" in slice_source
    assert 'EVENTS: core.EVENTS' in slice_source
    # The shared transport owns the socket, backpressure and teardown.
    assert 'dispose: dispose' in core_source
    assert 'new WebSocket(socketPath)' in core_source
    assert 'bufferedAmount' in core_source
    assert 'OUTBOUND_HIGH_WATER' in core_source
    assert 'ws.send(body)' in core_source
    assert 'ResizeObserver' in core_source
    assert '/ws/remote/' in core_source
    # Never a direct target dial or a cross-origin socket.
    for source in (slice_source, core_source):
        assert 'ws://' not in source and 'wss://' not in source
    assert 'parsed.origin !== global.location.origin' in core_source


def test_viewer_event_kinds_are_exported_and_used():
    events = viewer_events()
    assert set(events) == {'key', 'pointer', 'resize'}
    assert all(isinstance(value, str) and value for value in events.values())
    assert len(set(events.values())) == 3
    source = CORE_JS.read_text(encoding='utf-8')
    for name in events:
        assert 'kind: EVENTS.%s' % name in source


def test_viewer_invents_no_binary_framing_before_task_8():
    source = VIEWER_JS.read_text(encoding='utf-8') + CORE_JS.read_text(encoding='utf-8')
    # Task 8 owns the real RDP transport; this slice sends UTF-8 JSON events
    # and must not pretend a 0x01/0x02 binary protocol has a server side.
    for token in ('INPUT_FRAME', 'RESIZE_FRAME', 'Uint8Array(['):
        assert token not in source, token


def test_viewer_has_no_dead_inbound_queue_cap():
    source = CORE_JS.read_text(encoding='utf-8')
    # The old pendingFrames cap reset in the same tick and could never fire.
    # Outbound backpressure via bufferedAmount is real and stays.
    assert 'pendingFrames' not in source
    assert 'MAX_PENDING_FRAMES' not in source
    assert 'bufferedAmount' in source
