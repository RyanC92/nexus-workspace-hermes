"""Shared NEXUS regression suite for the native remote work (Task 10).

This is a Core smoke suite, not a second unit-test layer for RDP/VNC: it proves
that shipping the authenticated remote gateway and its two providers did not
regress the surfaces the rest of NEXUS depends on --

* authentication (password) plus the TOTP/MFA gate,
* group RBAC and cross-user isolation,
* server-side session issuance and revocation,
* account lifecycle and profile endpoints,
* redacted audit logging and the audit-read scope,
* deployment posture (gunicorn, PostgreSQL, loopback ports, proxy/TLS headers),
* the untouched Guacamole path and the other protocol/port mappings.

Disposable fixtures only: every test drops and recreates the schema, DNS is
monkeypatched, and the gateway is driven through its dial/proxy seams with
fake sockets. No real RDP/VNC server is contacted and no network leaves the
process. The module runs unchanged under SQLite and PostgreSQL via
NEXUS_TEST_DATABASE_URL, matching the CI matrix.
"""
import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlparse

# Configure the app before importing it, mirroring the other DB-backed test
# modules. Never trust an ambient DATABASE_URL: the fixtures drop_all().
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-regression-tests-')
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
import pyotp  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402
from flask import g  # noqa: E402

from app.egress import PROTOCOL_PORTS, is_port_allowed  # noqa: E402
from app.main import (  # noqa: E402
    Audit,
    Device,
    Group,
    GroupDevice,
    GroupMember,
    PROTOCOLS,
    User,
    _parse_protocol,
    app as flask_app,
    db,
    log_redacted,
    set_user_seed,
)
from app.providers import get_provider  # noqa: E402
from app.remote_gateway import (  # noqa: E402
    CLOSE_FORBIDDEN,
    CLOSE_NOT_FOUND,
    EgressRefused,
    handle_remote_session,
    validate_remote_connect,
)
from app.sessions import create_server_session, revoke_user_sessions  # noqa: E402
from remote_support import FakeTCPSocket, FakeWebSocket  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = 'correct horse battery staple'
NEW_PASSWORD = 'a much better passphrase'
TOTP_SEED = 'JBSWY3DPEHPK3PXP'
_hasher = PasswordHasher()


# --- disposable fixtures ----------------------------------------------------

@pytest.fixture()
def app_ctx():
    with flask_app.app_context():
        db.drop_all()
        db.create_all()
        yield
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app_ctx):
    return flask_app.test_client()


# --- fixture helpers ---------------------------------------------------------

def make_user(email, role='operator', password=PASSWORD, totp_seed=TOTP_SEED,
              active=True):
    """Create one disposable account.

    A TOTP seed is enrolled by default so server-session flows pass the
    forced-enrollment gate; the auth test passes totp_seed=None to exercise
    first enrollment itself.
    """
    user = User(email=email,
                password_hash=(_hasher.hash(password) if password else None),
                role=role, active=active)
    if totp_seed:
        set_user_seed(user, totp_seed)
        user.totp_enabled = True
    db.session.add(user)
    db.session.commit()
    return user.id


def make_device(owner_id, host='10.0.0.7', protocol='RDP',
                stored=('10.0.0.7',), name=None):
    device = Device(
        name=name or ('%s-regression' % protocol.lower()),
        host=host,
        protocol=protocol,
        owner_id=owner_id,
        validated_addresses=(json.dumps(list(stored)) if stored is not None else None),
    )
    db.session.add(device)
    db.session.commit()
    return device


def make_group(owner_id, name='Regression'):
    group = Group(name=name, owner_id=owner_id)
    db.session.add(group)
    db.session.commit()
    return group


def join_group(group, uid, role='operator'):
    db.session.add(GroupMember(group_id=group.id, user_id=uid, role=role))
    db.session.commit()


def share_device(group, device):
    db.session.add(GroupDevice(group_id=group.id, device_id=device.id))
    db.session.commit()


def login_as(client, uid):
    """Authenticate the test client with a real server-side session row."""
    token = create_server_session(uid)
    with client.session_transaction() as sess:
        sess.clear()
        sess['sid'] = token
        sess['uid'] = uid
        sess['mfa_verified'] = True
        sess.permanent = True
    return token


def csrf_token(client, path='/'):
    # The app context is long-lived, so Flask-WTF's per-context token cache
    # must be dropped after the session changes.
    g.pop('csrf_token', None)
    response = client.get(path)
    assert response.status_code == 200, (path, response.status_code)
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match, 'page %s must expose a CSRF token' % path
    return match.group(1).decode()


def password_login(client, email, password=PASSWORD):
    token = csrf_token(client, '/login')
    return client.post('/login', data={'email': email, 'password': password,
                                       'csrf_token': token})


def mfa_submit(client, code):
    token = csrf_token(client, '/mfa')
    return client.post('/mfa', data={'code': code, 'csrf_token': token})


# --- gateway doubles ---------------------------------------------------------

def run_connect(protocol, device_id, token):
    """Run one gateway handshake and return (websocket, dialed addresses)."""
    ws = FakeWebSocket()
    dials = []

    def dial(ip, port):
        dials.append((ip, port))
        return FakeTCPSocket()

    handle_remote_session(ws, protocol, device_id, token,
                          dial=dial, proxy=lambda ws, sock: None)
    return ws, dials


def audit_rows(event, device_id=None):
    rows = db.session.query(Audit).filter_by(event=event).order_by(Audit.id).all()
    if device_id is None:
        return rows
    matched = []
    for row in rows:
        meta = json.loads(row.meta_json) if row.meta_json else {}
        if meta.get('device_id') == device_id:
            matched.append(row)
    return matched


def audit_meta(row):
    return json.loads(row.meta_json) if row.meta_json else {}


def read_text(relative):
    return (ROOT / relative).read_text(encoding='utf-8')


# --- auth and MFA ------------------------------------------------------------

def test_regression_auth_requires_password_and_mfa(client):
    """Password alone never authenticates; TOTP completes the login."""
    make_user('mfa@example.com', password=PASSWORD, totp_seed=None)

    # Unauthenticated workspace access is a login redirect, never a render.
    response = client.get('/')
    assert response.status_code == 302
    assert '/login' in response.headers['Location']

    # A wrong password does not advance to the authenticator step.
    response = password_login(client, 'mfa@example.com', password='wrong password')
    assert response.status_code == 200
    assert '/mfa' not in response.headers.get('Location', '')
    with client.session_transaction() as sess:
        assert 'pending_uid' not in sess

    # A correct password only reaches the MFA challenge.
    response = password_login(client, 'mfa@example.com')
    assert response.status_code == 302
    assert response.headers['Location'].endswith('/mfa')
    assert client.get('/').status_code == 302

    # First enrollment shows the provisioning secret once; the code completes login.
    page = client.get('/mfa')
    match = re.search(rb'<code>([A-Z2-7]{16,})</code>', page.data)
    assert match, 'first enrollment must show the provisioning secret once'
    secret = match.group(1).decode()
    response = mfa_submit(client, pyotp.TOTP(secret).now())
    assert response.status_code == 302
    workspace = client.get('/')
    assert workspace.status_code == 200
    assert b'Remote Workspace' in workspace.data

    # A later login with a wrong authenticator code grants nothing.
    token = csrf_token(client)
    assert client.post('/logout', headers={'X-CSRFToken': token}).status_code == 302
    assert password_login(client, 'mfa@example.com').status_code == 302
    wrong = '%06d' % ((int(pyotp.TOTP(secret).now()) + 1) % 1000000)
    assert mfa_submit(client, wrong).status_code == 401
    assert client.get('/').status_code == 302


# --- remote RBAC + isolation -------------------------------------------------

def test_regression_rbac_denials(app_ctx):
    """Both protocols deny a non-member (4404) and an unprivileged member (4403)."""
    owner = make_user('owner@example.com')
    stranger = make_user('stranger@example.com')
    devices = {
        'rdp': make_device(owner, host='10.0.0.7', protocol='RDP',
                           stored=('10.0.0.7',)),
        'vnc': make_device(owner, host='10.0.0.8', protocol='VNC',
                           stored=('10.0.0.8',)),
    }

    token = create_server_session(stranger)
    for protocol, device in devices.items():
        ws, dials = run_connect(protocol, device.id, token)
        assert ws.close_code == CLOSE_NOT_FOUND, protocol
        assert dials == [], '%s dialed without authorisation' % protocol
        rows = audit_rows('remote.connect', device.id)
        assert len(rows) == 1
        meta = audit_meta(rows[0])
        assert (meta['outcome'], meta['reason']) == ('denied', 'not_found')

    # A membership row with a role outside GROUP_ROLES is forbidden, not hidden.
    unprivileged = make_user('unprivileged@example.com')
    group = make_group(owner)
    join_group(group, unprivileged, role='owner')  # reserved for Group.owner_id
    for device in devices.values():
        share_device(group, device)

    token = create_server_session(unprivileged)
    for protocol, device in devices.items():
        ws, dials = run_connect(protocol, device.id, token)
        assert ws.close_code == CLOSE_FORBIDDEN, protocol
        assert dials == [], '%s dialed without read' % protocol
        meta = audit_meta(audit_rows('remote.connect', device.id)[-1])
        assert (meta['outcome'], meta['reason']) == ('denied', 'forbidden')


def test_regression_cross_user_isolation(client):
    """Another user's devices are invisible and unconnectable."""
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    device = make_device(alice, host='10.0.0.10', protocol='RDP',
                         stored=('10.0.0.10',), name='alice-private-box')

    bob_token = login_as(client, bob)

    listing = client.get('/api/devices')
    assert listing.status_code == 200
    assert listing.get_json()['devices'] == []

    # The inventory API answers 403 for an existing device the caller does not
    # own (origin semantics); the gateway still reports 404 so a socket client
    # cannot probe device existence.
    assert client.get('/api/devices/%d' % device.id).status_code == 403

    ws, dials = run_connect('rdp', device.id, bob_token)
    assert ws.close_code == CLOSE_NOT_FOUND
    assert dials == []


# --- egress / SSRF -----------------------------------------------------------

def test_regression_egress_refusals_incl_rebind(app_ctx, monkeypatch):
    """Private, metadata, numeric and rebinding destinations never dial."""
    # The suite allowlist models an intranet fleet; empty it to assert the
    # production deny-by-default policy.
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', '')
    owner = make_user('egress-owner@example.com')
    token = create_server_session(owner)

    for bad in ('10.0.0.5', '169.254.169.254', '2130706433'):
        device = make_device(owner, host=bad, protocol='RDP', stored=None)
        with pytest.raises(EgressRefused):
            validate_remote_connect(token, device.id, 'rdp')
        ws, dials = run_connect('rdp', device.id, token)
        assert ws.close_code == CLOSE_FORBIDDEN, bad
        assert dials == [], 'refused destination %r still dialed' % bad
        meta = audit_meta(audit_rows('remote.connect', device.id)[-1])
        assert (meta['outcome'], meta['reason']) == ('denied', 'egress_refused')

    # A public answer at create time that now resolves into private space is a
    # rebind and must be refused at connect time, for both providers.
    def rebinding_getaddrinfo(host, port, type=None, **kwargs):
        import socket as socket_module
        return [(socket_module.AF_INET, socket_module.SOCK_STREAM, 6, '',
                 ('10.0.0.9', 0))]

    monkeypatch.setattr('app.egress.socket.getaddrinfo', rebinding_getaddrinfo)
    rebound = {
        'rdp': make_device(owner, host='rebind.example.com', protocol='RDP',
                           stored=('93.184.216.34',)),
        'vnc': make_device(owner, host='vnc-rebind.example.com', protocol='VNC',
                           stored=('93.184.216.34',)),
    }
    for protocol, device in rebound.items():
        with pytest.raises(EgressRefused):
            validate_remote_connect(token, device.id, protocol)
        ws, dials = run_connect(protocol, device.id, token)
        assert ws.close_code == CLOSE_FORBIDDEN, protocol
        assert dials == [], 'rebound %s destination was dialed' % protocol

    # Positive control: an answer that was validated at create time still dials,
    # so the guard is not simply refusing every hostname.
    def rotated_getaddrinfo(host, port, type=None, **kwargs):
        import socket as socket_module
        return [(socket_module.AF_INET, socket_module.SOCK_STREAM, 6, '',
                 ('93.184.216.35', 0))]

    monkeypatch.setattr('app.egress.socket.getaddrinfo', rotated_getaddrinfo)
    rotated = make_device(owner, host='rotate.example.com', protocol='RDP',
                          stored=('93.184.216.34', '93.184.216.35'))
    target = validate_remote_connect(token, rotated.id, 'rdp')
    assert target.ip_literal == '93.184.216.35'


# --- audit rows + session revoke --------------------------------------------

def test_regression_audit_and_revoke(client):
    """Allowed, failed and denied outcomes are audited; revoke blocks reconnect."""
    owner = make_user('revoke@example.com')
    device = make_device(owner, host='10.0.0.7', protocol='RDP',
                         stored=('10.0.0.7',))

    token = login_as(client, owner)
    assert client.get('/').status_code == 200

    ws, dials = run_connect('rdp', device.id, token)
    assert ws.close_code is None
    assert dials == [('10.0.0.7', 3389)]
    connect_rows = audit_rows('remote.connect', device.id)
    assert len(connect_rows) == 1
    assert audit_meta(connect_rows[0])['outcome'] == 'allowed'
    assert len(audit_rows('remote.disconnect', device.id)) == 1

    # A dial failure is audited as its own outcome and never as a disconnect.
    failing = make_device(owner, host='10.0.0.8', protocol='RDP',
                          stored=('10.0.0.8',))
    failing_ws = FakeWebSocket()

    def refuse_dial(ip, port):
        raise OSError('connection refused')

    handle_remote_session(failing_ws, 'rdp', failing.id, token,
                          dial=refuse_dial, proxy=lambda ws, sock: None)
    assert failing_ws.close_code == CLOSE_FORBIDDEN
    assert audit_meta(audit_rows('remote.connect', failing.id)[0])['outcome'] == 'dial_failed'
    assert audit_rows('remote.disconnect', failing.id) == []

    # Revoking the user's sessions kills the HTTP cookie and the WS handshake.
    assert revoke_user_sessions(owner) >= 1
    replay = client.get('/')
    assert replay.status_code == 302
    assert '/login' in replay.headers['Location']

    ws, dials = run_connect('rdp', device.id, token)
    assert ws.close_code == CLOSE_FORBIDDEN
    assert dials == []
    meta = audit_meta(audit_rows('remote.connect', device.id)[-1])
    assert (meta['outcome'], meta['reason']) == ('denied', 'unauthenticated')


# --- account lifecycle / profiles -------------------------------------------

def test_regression_account_lifecycle_rbac(client):
    """Invite/disable stay admin-only; a disabled account is inert."""
    admin = make_user('admin@example.com', role='admin')
    operator = make_user('operator@example.com', role='operator')

    login_as(client, operator)
    token = csrf_token(client)
    forbidden = client.post('/api/users/invite',
                            json={'email': 'new@example.com', 'role': 'operator'},
                            headers={'X-CSRFToken': token})
    assert forbidden.status_code == 403
    assert db.session.query(User).filter_by(email='new@example.com').first() is None

    login_as(client, admin)
    token = csrf_token(client)
    invited = client.post('/api/users/invite',
                          json={'email': 'new@example.com', 'role': 'operator'},
                          headers={'X-CSRFToken': token})
    assert invited.status_code == 201
    body = invited.get_json()
    assert body['invite_token']
    new_id = body['user_id']

    disabled = client.post('/api/users/%d/disable' % new_id, json={},
                           headers={'X-CSRFToken': token})
    assert disabled.status_code == 200
    assert db.session.get(User, new_id).active is False


def test_regression_password_change_requires_current_password(client):
    """Profile step-up still gates a password change and retires sessions."""
    uid = make_user('profile@example.com')
    login_as(client, uid)
    csrf = csrf_token(client)

    wrong = client.post('/api/auth/change-password',
                        json={'current_password': 'not-my-password',
                              'new_password': NEW_PASSWORD},
                        headers={'X-CSRFToken': csrf})
    assert wrong.status_code == 403

    changed = client.post('/api/auth/change-password',
                          json={'current_password': PASSWORD,
                                'new_password': NEW_PASSWORD},
                          headers={'X-CSRFToken': csrf})
    assert changed.status_code == 200
    assert changed.get_json()['revoked_sessions'] >= 1
    # All sessions, including the caller's, were revoked.
    assert client.get('/').status_code == 302


# --- audit logging -----------------------------------------------------------

def test_regression_audit_logging_redacts_and_scopes(client):
    """Audit rows drop host/email/secret keys and readers see safe fields only."""
    auditor = make_user('auditor@example.com', role='auditor')
    operator = make_user('operator@example.com', role='operator')

    log_redacted('regression_probe', auditor, meta={
        'host': '10.0.0.5',
        'email': 'auditor@example.com',
        'address': '10.0.0.5',
        'password': 'hunter2',
        'device_id': 7,
        'outcome': 'allowed',
        'note': 'contact auditor@example.com',
    })
    row = db.session.query(Audit).filter_by(event='regression_probe').one()
    meta = audit_meta(row)
    assert meta['device_id'] == 7
    assert meta['outcome'] == 'allowed'
    for key in ('host', 'email', 'address', 'password', 'token',
                'credentials', 'session'):
        assert key not in meta
    assert 'auditor@example.com' not in row.meta_json
    assert '10.0.0.5' not in row.meta_json

    login_as(client, operator)
    # An operator without audit:read sees only their own events: the probe
    # belongs to the auditor, so the scoped feed is empty rather than a 403.
    scoped = client.get('/api/audit')
    assert scoped.status_code == 200
    assert scoped.get_json()['events'] == []
    assert 'regression_probe' not in scoped.get_data(as_text=True)

    login_as(client, auditor)
    response = client.get('/api/audit')
    assert response.status_code == 200
    payload = response.get_json()['events']
    assert payload
    for item in payload:
        assert set(item) == {'id', 'event', 'user_id', 'timestamp'}
        assert 'meta_json' not in item and 'detail' not in item
    assert 'auditor@example.com' not in response.get_data(as_text=True)


# --- deployment / proxy / TLS posture ---------------------------------------

def test_regression_deployment_proxy_and_tls_posture(client):
    """The production shape that carries the remote feature is unchanged."""
    dockerfile = read_text('Dockerfile')
    assert 'FROM python:3.12-slim' in dockerfile
    assert 'USER 10001:10001' in dockerfile
    assert 'EXPOSE 8080' in dockerfile
    assert '"--bind", "0.0.0.0:8080"' in dockerfile
    assert '"--workers", "2"' in dockerfile
    assert '"--preload"' in dockerfile

    compose = read_text('compose.yaml')
    assert '127.0.0.1:8080:8080' in compose
    assert 'postgres:17-alpine' in compose
    assert 'read_only: true' in compose
    assert 'no-new-privileges:true' in compose
    assert 'cap_drop:' in compose and '- ALL' in compose
    assert 'NEXUS_SECURE_COOKIES: ${NEXUS_SECURE_COOKIES:-1}' in compose
    assert 'NEXUS_TRUSTED_PROXY_HOPS' in compose
    assert 'NEXUS_NATIVE_REMOTE_ENABLED: ${NEXUS_NATIVE_REMOTE_ENABLED:-0}' in compose

    guacamole = read_text('guacamole/compose.yaml')
    assert "127.0.0.1:8081:8080" in guacamole
    assert 'guacamole/guacd:1.6.0' in guacamole

    ci = read_text('.github/workflows/ci.yml')
    # Origin's pipeline: one lint/test job on SQLite plus a PostgreSQL parity
    # job. The native suites run in both, so both must stay wired.
    assert 'name: Lint, tests, dependency audit' in ci
    assert 'NEXUS_TEST_DATABASE_URL' in ci
    assert 'postgres:17-alpine' in ci

    response = client.get('/healthz')
    assert response.headers['X-Content-Type-Options'] == 'nosniff'
    assert response.headers['Referrer-Policy'] == 'no-referrer'
    assert response.headers['X-Frame-Options'] == 'DENY'
    assert response.headers['Cache-Control'] == 'no-store'
    csp = response.headers['Content-Security-Policy']
    assert "default-src 'self'" in csp
    # Native remote is opt-in (compose defaults it to 0), so the default
    # header grants no wasm compilation token.
    assert "'wasm-unsafe-eval'" not in csp
    assert "script-src 'self';" in csp
    assert "'unsafe-inline'" not in csp
    # HSTS depends on ProxyFix trusting a forwarded scheme, and the hop count
    # is read at import time; tests/test_appsec.py owns that assertion.


# --- other providers / untouched Guacamole ----------------------------------

def test_regression_other_providers_and_guacamole_unchanged(client, monkeypatch):
    """Guacamole stays the default path; protocol and port maps are intact."""
    monkeypatch.delenv('NEXUS_NATIVE_REMOTE_ENABLED', raising=False)
    uid = make_user('provider@example.com')
    login_as(client, uid)

    page = client.get('/')
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    # The live workspace page keeps RDP/VNC on the configured Guacamole
    # broker; only the native viewer is flag-gated off.
    for phrase in ('RDP and VNC require a configured Guacamole connection.',
                   'data-proto="rdp"',
                   'data-proto="vnc"'):
        assert phrase in body
    # The native viewer is flag-gated off, so no viewer mount is emitted.
    assert 'nativeRdp' not in body
    assert 'nativeVnc' not in body

    assert PROTOCOLS == {
        'SSH': 'SSH', 'RDP': 'RDP', 'VNC': 'VNC', 'RUSTDESK': 'RustDesk',
        'GUACAMOLE': 'Guacamole', 'SFTP': 'SFTP',
    }
    assert _parse_protocol('rustdesk') == ('rustdesk', None)
    rejected, error = _parse_protocol('no-such-protocol')
    assert rejected is None and 'protocol must be one of' in error

    assert PROTOCOL_PORTS['SSH'] == frozenset({22})
    assert PROTOCOL_PORTS['SFTP'] == frozenset({22})
    assert PROTOCOL_PORTS['RDP'] == frozenset({3389})
    assert PROTOCOL_PORTS['VNC'] == frozenset({5900, 5901, 5902, 5903})
    assert is_port_allowed('Guacamole', 8080)
    assert is_port_allowed('Guacamole', 8443)
    assert not is_port_allowed('Guacamole', 22)
    assert not is_port_allowed('RDP', 5900)

    # The native registry has no Guacamole fallback: only RDP/VNC are providers.
    assert get_provider('rdp').name == 'rdp'
    assert get_provider('vnc').name == 'vnc'
    with pytest.raises(KeyError):
        get_provider('guacamole')


# --- Task 10 review follow-ups ----------------------------------------------

def test_regression_guacamole_redirect_mechanism_is_pinned():
    """The untouched Guacamole redirect is asserted, not just copied.

    The workspace bundle keeps the loopback gateway default, opens the new tab
    with the opener suppressed, and routes both RDP and Guacamole through
    launchRdp. A regression in any of the three would silently change how the
    retained fallback redirects.
    """
    source = read_text('app/static/app.js')

    assert re.search(
        r"function guacBase\(\)\{return \(localStorage\.getItem\("
        r"'nexus\.guac\.url'\)\|\|'http://127\.0\.0\.1:8081/"
        r"guacamole/'\)\.trim\(\)\}", source)
    assert re.search(
        r"window\.open\(u\.href,'_blank','noopener,noreferrer'\)", source)
    assert re.search(
        r"if\(p==='RDP'\|\|p==='Guacamole'\)\{return launchRdp\(host\)\}",
        source)


def test_regression_allowed_vnc_gate_under_the_flag_on_page_path(
        client, monkeypatch):
    """Mirror of the allowed-RDP gate for VNC, with the viewer page mounted.

    The gateway dials the create-time validated literal (not a second
    resolution of the name) and records the allowed/closed audit pair.
    """
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    owner = make_user('vnc-gate@example.com')
    device = make_device(owner, host='10.0.0.8', protocol='VNC',
                         stored=('10.0.0.8',))
    token = login_as(client, owner)

    page = client.get('/?device=%d' % device.id).data.decode()
    assert 'data-novnc-socket-url="/ws/remote/vnc/%d"' % device.id in page

    ws, dials = run_connect('vnc', device.id, token)
    assert ws.close_code is None
    assert dials == [('10.0.0.8', 5900)]

    connect_rows = audit_rows('remote.connect', device.id)
    assert len(connect_rows) == 1
    assert audit_meta(connect_rows[0])['outcome'] == 'allowed'
    assert len(audit_rows('remote.disconnect', device.id)) == 1


def test_regression_origin_and_provider_misconfiguration_are_audited(
        app_ctx, monkeypatch):
    """A cross-site Origin and a broken provider store get distinct reasons."""
    owner = make_user('gate-reasons@example.com')
    token = create_server_session(owner)

    cross_site = make_device(owner, host='10.0.0.7', protocol='RDP',
                             stored=('10.0.0.7',))
    ws = FakeWebSocket()
    dials = []
    handle_remote_session(
        ws, 'rdp', cross_site.id, token,
        origin='https://evil.example', host_url='https://nexus.example/',
        dial=lambda ip, port: dials.append((ip, port)),
        proxy=lambda ws, sock: None)
    assert ws.close_code == CLOSE_FORBIDDEN
    assert dials == []
    meta = audit_meta(audit_rows('remote.connect', cross_site.id)[-1])
    assert (meta['outcome'], meta['reason']) == ('denied', 'origin')

    # A malformed credential store is a provider configuration failure, not an
    # egress refusal. Assert the audit row, not only the close code.
    misconfigured = make_device(owner, host='10.0.0.8', protocol='RDP',
                                stored=('10.0.0.8',))
    monkeypatch.setenv('NEXUS_RDP_CREDENTIALS', '{not-json')
    ws, dials = run_connect('rdp', misconfigured.id, token)
    assert ws.close_code == CLOSE_FORBIDDEN
    assert dials == []
    meta = audit_meta(audit_rows('remote.connect', misconfigured.id)[-1])
    assert (meta['outcome'], meta['reason']) == (
        'denied', 'provider_misconfigured')


def test_regression_gateway_dials_its_own_divergent_answer(app_ctx,
                                                           monkeypatch):
    """The provider and gateway may resolve different answers; the gateway's
    own use-time literal is the only address actually dialed."""
    owner = make_user('diverge@example.com')
    token = create_server_session(owner)
    device = make_device(owner, host='diverge.example.com', protocol='RDP',
                         stored=None)
    calls = []

    def divergent_getaddrinfo(host, port, type=None, **kwargs):
        import socket as socket_module
        calls.append(host)
        # First resolution of each handshake is the provider's; the second is
        # the gateway's authoritative use-time lookup.
        answer = '93.184.216.34' if len(calls) % 2 else '93.184.216.35'
        return [(socket_module.AF_INET, socket_module.SOCK_STREAM, 6, '',
                 (answer, 0))]

    monkeypatch.setattr('app.egress.socket.getaddrinfo',
                        divergent_getaddrinfo)

    target = validate_remote_connect(token, device.id, 'rdp')
    assert target.provider_target.ip_literal == '93.184.216.34'
    assert target.ip_literal == '93.184.216.35'

    ws, dials = run_connect('rdp', device.id, token)
    assert ws.close_code is None
    assert dials == [('93.184.216.35', 3389)]
