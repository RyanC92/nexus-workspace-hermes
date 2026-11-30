"""Authenticated WebSocket gateway tests (Task 4).

The gateway is the only place that turns a browser WebSocket into a TCP dial:
it must authenticate the server-side session, authorise the device through the
existing group RBAC, resolve the destination again at connect time (egress
rebind guard) and audit every outcome. These tests exercise the transport-
agnostic core with a fake WebSocket, so no real RDP/VNC server and no live
WebSocket handshake are needed.

The route itself is registered in app.main by register_remote_gateway(); route
metadata (GET-only, CSRF not exempted, global CSP) is asserted separately.
"""
import base64
import importlib.util
import json
import os
import socket
import sys
import tempfile
import threading
import time
from urllib.parse import urlparse

# Configure the app before importing it, mirroring tests/test_rbac.py. Never
# trust an ambient DATABASE_URL: the fixtures drop_all().
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-gateway-tests-')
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
from simple_websocket import ConnectionClosed  # noqa: E402
from werkzeug.exceptions import TooManyRequests  # noqa: E402

from app.providers import registry as provider_registry  # noqa: E402
from app.providers.base import (  # noqa: E402
    ProviderCapabilities,
    ProviderTarget,
    RemoteProvider,
)
from app.main import (  # noqa: E402
    Audit,
    Device,
    Group,
    GroupDevice,
    GroupMember,
    User,
    app as flask_app,
    db,
    limiter,
)
from app.remote_gateway import (  # noqa: E402
    EgressRefused,
    RemoteForbidden,
    RemoteNotAuthenticated,
    RemoteNotFound,
    SessionStoreUnavailable,
    _proxy_connections,
    _session_store as configured_session_store,
    handle_remote_session,
    same_origin,
    validate_remote_connect,
)
from app.sessions import create_server_session  # noqa: E402
from remote_support import (  # noqa: E402
    ExpireRefusingRedis,
    FakeRedis,
    FakeTCPSocket,
    FakeWebSocket,
    QueueWebSocket,
    UnavailableRedis,
    recv_exact,
    wait_for,
)


class FakeRDPProvider(RemoteProvider):
    """Minimal provider: the gateway, not the provider, owns auth and dialing."""

    name = 'rdp'

    def __init__(self):
        self.closed = []
        self.built = []

    def capabilities(self):
        return ProviderCapabilities(protocol='rdp', supports_resize=True)

    def build_target(self, device_id):
        db.session.get(Device, device_id)
        # ProviderTarget validates IP syntax; the fake returns a literal and
        # the gateway still dials its own use-time egress answer, never this.
        target = ProviderTarget(
            device_id=device_id,
            protocol='rdp',
            ip_literal='93.184.216.34',
            port=3389,
        )
        self.built.append(target)
        return target

    def close_target(self, target):
        self.closed.append(target)


def ws_handshake(port, path='/ws/remote/rdp/1'):
    """Send a real RFC 6455 handshake and return the HTTP status line."""
    key = base64.b64encode(os.urandom(16)).decode()
    request = (
        'GET %s HTTP/1.1\r\n'
        'Host: 127.0.0.1:%d\r\n'
        'Upgrade: websocket\r\n'
        'Connection: Upgrade\r\n'
        'Sec-WebSocket-Key: %s\r\n'
        'Sec-WebSocket-Version: 13\r\n'
        'Origin: http://127.0.0.1:%d\r\n\r\n'
    ) % (path, port, key, port)
    sock = socket.create_connection(('127.0.0.1', port), timeout=5)
    try:
        sock.sendall(request.encode())
        return sock.recv(1024)
    finally:
        sock.close()


@pytest.fixture()
def ws_server(app_ctx):
    """A real threaded Werkzeug server so the upgrade path is exercised."""
    from werkzeug.serving import make_server

    server = make_server('127.0.0.1', 0, flask_app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        thread.join(timeout=3)


@pytest.fixture()
def app_ctx():
    with flask_app.app_context():
        db.drop_all()
        db.create_all()
        yield
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def slot_store(_session_slot_store):
    """The shared session-slot store installed by conftest for this test."""
    return _session_slot_store


@pytest.fixture()
def second_worker(monkeypatch, slot_store):
    """A second loaded copy of the gateway module, standing in for worker 2.

    Production runs gunicorn --workers 2. Loading the module twice gives the
    two instances separate globals (the old per-process counter bug), while
    both are pointed at the one shared store, exactly like the deployment.
    """
    import app.remote_gateway as gateway

    name = 'app.remote_gateway_worker_b'
    spec = importlib.util.spec_from_file_location(name, gateway.__file__)
    worker = importlib.util.module_from_spec(spec)
    sys.modules[name] = worker
    try:
        spec.loader.exec_module(worker)
        monkeypatch.setattr(worker, '_session_store', lambda: slot_store)
        yield worker
    finally:
        sys.modules.pop(name, None)


@pytest.fixture()
def provider(monkeypatch):
    provider = FakeRDPProvider()
    monkeypatch.setattr(provider_registry, 'PROVIDERS', {})
    provider_registry.register_provider('rdp', provider)
    return provider


def make_user(email, role='operator', totp_enabled=True):
    user = User(email=email, password_hash='not-a-real-hash', role=role, active=True,
                totp_enabled=totp_enabled)
    db.session.add(user)
    db.session.commit()
    return user.id


def make_device(owner_id, host='10.0.0.7', protocol='RDP', stored=('10.0.0.7',)):
    device = Device(
        name='gateway-box',
        host=host,
        protocol=protocol,
        owner_id=owner_id,
        validated_addresses=(json.dumps(list(stored)) if stored is not None else None),
    )
    db.session.add(device)
    db.session.commit()
    return device


def make_group(owner_id, name='Gateway'):
    group = Group(name=name, owner_id=owner_id)
    db.session.add(group)
    db.session.commit()
    return group


def join(group, uid, role='operator'):
    db.session.add(GroupMember(group_id=group.id, user_id=uid, role=role))
    db.session.commit()


def audit_rows(event, device_id=None):
    rows = db.session.query(Audit).filter_by(event=event).all()
    if device_id is None:
        return rows
    matched = []
    for row in rows:
        meta = json.loads(row.meta_json) if row.meta_json else {}
        if meta.get('device_id') == device_id:
            matched.append(row)
    return matched


def assert_no_destination_keys(meta):
    """Audit metadata must never carry a host/address/ip key or value."""
    for key in meta:
        lowered = str(key).lower()
        assert not any(token in lowered
                       for token in ('host', 'address', 'ip', 'destination',
                                     'target')), key
    rendered = json.dumps(meta)
    assert '10.0.0.7' not in rendered
    assert '93.184.216.34' not in rendered


def start_session_in_thread(ws, protocol, device_id, token, *, dial, proxy):
    """Run one gateway session on its own thread, as the threaded server does.

    Each worker needs its own app context for the DB session; the fixture's
    context belongs to the test thread.
    """
    def run():
        with flask_app.app_context():
            handle_remote_session(ws, protocol, device_id, token,
                                  dial=dial, proxy=proxy)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def test_unauthorized_connect_gets_4403_or_404(app_ctx, provider):
    """A valid session with no group role must never reach the dial path."""
    owner = make_user('owner@example.com')
    stranger = make_user('stranger@example.com', role='auditor')  # no group
    device = make_device(owner)
    token = create_server_session(stranger)

    dials = []

    def refuse_dial(ip, port):
        dials.append((ip, port))
        raise AssertionError('gateway dialed without authorisation')

    ws = FakeWebSocket()
    handle_remote_session(ws, 'rdp', device.id, token,
                          dial=refuse_dial, proxy=lambda ws, sock: None)

    assert ws.close_code == 4404
    assert dials == []
    assert ws.sent == []
    rows = audit_rows('remote.connect', device.id)
    assert len(rows) == 1
    # The actor id is recorded even when the device is hidden from them.
    assert rows[0].user_id == stranger


def test_unauthenticated_connect_is_closed_forbidden(app_ctx, provider):
    owner = make_user('owner@example.com')
    device = make_device(owner)
    dials = []

    ws = FakeWebSocket()
    handle_remote_session(ws, 'rdp', device.id, None,
                          dial=lambda ip, port: dials.append((ip, port)),
                          proxy=lambda ws, sock: None)

    assert ws.close_code == 4403
    assert dials == []


def test_permitted_member_connects_and_is_audited(app_ctx, provider):
    owner = make_user('owner@example.com')
    member = make_user('member@example.com')
    group = make_group(owner)
    join(group, member, 'operator')
    device = make_device(owner)
    db.session.add(GroupDevice(group_id=group.id, device_id=device.id))
    db.session.commit()
    token = create_server_session(member)

    dialed = []
    fake_sock = FakeTCPSocket()

    def dial(ip, port):
        dialed.append((ip, port))
        return fake_sock

    ws = FakeWebSocket()
    handle_remote_session(ws, 'rdp', device.id, token,
                          dial=dial, proxy=lambda ws, sock: None)

    assert dialed == [('10.0.0.7', 3389)]
    assert fake_sock.closed is True
    assert provider.closed and provider.closed[0].device_id == device.id
    assert len(audit_rows('remote.connect', device.id)) == 1
    assert len(audit_rows('remote.disconnect', device.id)) == 1
    meta = json.loads(audit_rows('remote.connect', device.id)[0].meta_json)
    assert meta['outcome'] == 'allowed'
    # Redaction: the destination must not leak into the audit row.
    assert '10.0.0.7' not in json.dumps(meta)


def test_device_owner_may_connect_without_group(app_ctx, provider):
    owner = make_user('owner@example.com')
    device = make_device(owner)
    token = create_server_session(owner)
    ws = FakeWebSocket()

    handle_remote_session(ws, 'rdp', device.id, token,
                          dial=lambda ip, port: FakeTCPSocket(),
                          proxy=lambda ws, sock: None)

    assert ws.close_code is None
    assert len(audit_rows('remote.connect', device.id)) == 1


def test_ssrf_rebind_refused_at_connect_time(app_ctx, provider, monkeypatch):
    """Create-time public answer, connect-time private answer -> refusal."""
    import app.egress as egress

    owner = make_user('owner@example.com')
    device = make_device(owner, host='rebind.example.com',
                         stored=('93.184.216.34',))
    token = create_server_session(owner)

    def rebinding_getaddrinfo(host, port, type=None):
        import socket as socket_module
        return [(socket_module.AF_INET, socket_module.SOCK_STREAM, 6, '',
                 ('10.0.0.9', 0))]

    monkeypatch.setattr(egress.socket, 'getaddrinfo', rebinding_getaddrinfo)

    with pytest.raises(EgressRefused):
        validate_remote_connect(token, device.id, 'rdp')

    ws = FakeWebSocket()
    handle_remote_session(ws, 'rdp', device.id, token,
                          dial=lambda ip, port: (_ for _ in ()).throw(
                              AssertionError('rebound destination was dialed')),
                          proxy=lambda ws, sock: None)
    assert ws.close_code == 4403


def test_connect_resolves_with_correct_egress_signature(app_ctx, provider,
                                                        monkeypatch):
    """F7 contract: resolve at use time with (host, protocol, port, stored).

    The plan sketch resolve_validated_address("rdp-host.local", target.port) is
    wrong: the second positional parameter is protocol, not port.
    """
    import app.remote_gateway as gateway

    owner = make_user('owner@example.com')
    device = make_device(owner, host='rdp-host.local',
                         stored=('93.184.216.34',))
    token = create_server_session(owner)
    calls = []

    def resolve(host, protocol=None, port=None, stored=None):
        calls.append({'host': host, 'protocol': protocol, 'port': port,
                      'stored': stored})
        return '93.184.216.34'

    monkeypatch.setattr(gateway, 'resolve_validated_address', resolve)

    target = validate_remote_connect(token, device.id, 'rdp')

    assert calls == [{'host': 'rdp-host.local', 'protocol': 'rdp',
                      'port': 3389, 'stored': ('93.184.216.34',)}]
    # ProviderTarget + ids are returned together (F7 contract).
    assert target.ip_literal == '93.184.216.34'
    assert (target.group_id, target.uid, target.protocol) == (0, owner, 'rdp')
    assert target.provider_target.device_id == device.id


def test_malformed_protocol_is_not_found_not_500(app_ctx, provider, monkeypatch):
    """Task 3 F5: registry _key raises TypeError/ValueError besides KeyError."""
    owner = make_user('owner@example.com')
    device = make_device(owner)
    token = create_server_session(owner)

    with pytest.raises(RemoteNotFound):
        validate_remote_connect(token, device.id, 'no-such-protocol')

    for error in (TypeError('bad type'), ValueError('bad value')):
        def explode(protocol, _error=error):
            raise _error

        monkeypatch.setattr('app.remote_gateway.get_provider', explode)
        with pytest.raises(RemoteNotFound):
            validate_remote_connect(token, device.id, 'rdp')


def test_protocol_must_match_device(app_ctx, provider):
    owner = make_user('owner@example.com')
    device = make_device(owner, protocol='VNC')
    token = create_server_session(owner)

    with pytest.raises(RemoteNotFound):
        validate_remote_connect(token, device.id, 'rdp')


def test_revoked_server_session_is_refused(app_ctx, provider):
    from app.sessions import revoke_session

    owner = make_user('owner@example.com')
    device = make_device(owner)
    token = create_server_session(owner)
    assert revoke_session(token) == 1

    with pytest.raises(RemoteNotAuthenticated):
        validate_remote_connect(token, device.id, 'rdp')


def test_unknown_device_is_not_found(app_ctx, provider):
    owner = make_user('owner@example.com')
    token = create_server_session(owner)

    with pytest.raises(RemoteNotFound):
        validate_remote_connect(token, 9999, 'rdp')


def test_origin_check_rejects_cross_site_handshake():
    assert same_origin(None, 'https://nexus.example/') is True
    assert same_origin('https://nexus.example', 'https://nexus.example/') is True
    assert same_origin('https://evil.example', 'https://nexus.example/') is False
    assert same_origin('null', 'https://nexus.example/') is False


def test_dial_failure_is_audited_and_not_disconnected(app_ctx, provider):
    owner = make_user('owner@example.com')
    device = make_device(owner)
    token = create_server_session(owner)
    ws = FakeWebSocket()

    def dial(ip, port):
        raise OSError('connection refused')

    handle_remote_session(ws, 'rdp', device.id, token, dial=dial,
                          proxy=lambda ws, sock: None)

    assert ws.close_code == 4403
    rows = audit_rows('remote.connect', device.id)
    assert json.loads(rows[0].meta_json)['outcome'] == 'dial_failed'
    assert audit_rows('remote.disconnect', device.id) == []


def test_session_cap_admits_two_and_refuses_third_before_dial(app_ctx, provider):
    """One user may hold the default two sessions; the third is 4429, no dial."""
    import app.remote_gateway as gateway

    assert gateway.max_sessions_per_user() == 2

    owner = make_user('cap@example.com')
    device = make_device(owner)
    device_id = device.id
    token = create_server_session(owner)

    dials = []
    admitted = threading.Semaphore(0)
    hold = threading.Event()

    def dial(ip, port):
        dials.append((ip, port))
        return FakeTCPSocket()

    def proxy(ws, sock):
        admitted.release()
        hold.wait(5)

    ws1, ws2, ws3 = FakeWebSocket(), FakeWebSocket(), FakeWebSocket()
    threads = [
        start_session_in_thread(ws1, 'rdp', device_id, token,
                                dial=dial, proxy=proxy),
        start_session_in_thread(ws2, 'rdp', device_id, token,
                                dial=dial, proxy=proxy),
    ]
    try:
        assert admitted.acquire(timeout=5)
        assert admitted.acquire(timeout=5)
        assert gateway.active_sessions_for_user(owner) == 2

        handle_remote_session(ws3, 'rdp', device_id, token,
                              dial=dial, proxy=lambda ws, sock: None)

        assert ws3.close_code == 4429
        assert len(dials) == 2, 'over-limit session must be refused before dial'
        db.session.remove()
        denied = [row for row in audit_rows('remote.connect', device_id)
                  if json.loads(row.meta_json).get('reason') == 'too_many_sessions']
        assert len(denied) == 1
        meta = json.loads(denied[0].meta_json)
        assert (meta['outcome'], meta['reason']) == (
            'denied', 'too_many_sessions')
        assert denied[0].user_id == owner
        assert_no_destination_keys(meta)
        assert ws1.close_code is None and ws2.close_code is None
    finally:
        hold.set()
        for thread in threads:
            thread.join(timeout=5)

    assert not any(thread.is_alive() for thread in threads)
    assert gateway.active_sessions_for_user(owner) == 0

def test_session_slots_live_in_the_shared_store_with_ttl(slot_store,
                                                         monkeypatch):
    """The cap is a shared-store counter with a one-hour, refreshed TTL."""
    import app.remote_gateway as gateway

    monkeypatch.setattr(gateway, 'max_sessions_per_user', lambda: 2)
    uid = 4242
    key = gateway._session_slot_key(uid)

    assert gateway._acquire_session_slot(uid) is True
    assert key == 'nexus:remote:session-slots:4242'
    assert slot_store.get(key) == '1'
    assert gateway.SESSION_SLOT_TTL_SECONDS == 3600
    assert slot_store.ttl(key) == 3600

    # An admitted session refreshes the TTL, so an active user never expires
    # out of the counter mid-session.
    slot_store.expire(key, 7)
    assert gateway._acquire_session_slot(uid) is True
    assert slot_store.ttl(key) == 3600

    # A refused acquire must leave the counter and its TTL untouched.
    slot_store.expire(key, 7)
    assert gateway._acquire_session_slot(uid) is False
    assert slot_store.get(key) == '2'
    assert slot_store.ttl(key) == 7


def test_session_cap_holds_across_two_workers(second_worker, slot_store):
    """Two workers sharing the store admit the cap once, not once each."""
    import app.remote_gateway as gateway

    uid = 777
    assert gateway._acquire_session_slot(uid) is True
    assert second_worker._acquire_session_slot(uid) is True
    # Both workers read the same authoritative count.
    assert gateway.active_sessions_for_user(uid) == 2
    assert second_worker.active_sessions_for_user(uid) == 2
    # The third handshake is refused by either worker, and undone.
    assert second_worker._acquire_session_slot(uid) is False
    assert gateway._acquire_session_slot(uid) is False
    assert slot_store.get(gateway._session_slot_key(uid)) == '2'


def test_third_session_refused_across_workers_before_dial(app_ctx, provider,
                                                          second_worker):
    """With two sessions on worker A, worker B still refuses the third.

    This is the production shape (gunicorn --workers 2): the old module-level
    dict was empty on worker B, which admitted a second pair for the same user.
    """
    import app.remote_gateway as gateway

    owner = make_user('cap-workers@example.com')
    device = make_device(owner)
    device_id = device.id
    token = create_server_session(owner)

    dials = []
    admitted = threading.Semaphore(0)
    hold = threading.Event()

    def dial(ip, port):
        dials.append((ip, port))
        return FakeTCPSocket()

    def proxy(ws, sock):
        admitted.release()
        hold.wait(5)

    ws1, ws2, ws3 = FakeWebSocket(), FakeWebSocket(), FakeWebSocket()
    threads = [
        start_session_in_thread(ws1, 'rdp', device_id, token,
                                dial=dial, proxy=proxy),
        start_session_in_thread(ws2, 'rdp', device_id, token,
                                dial=dial, proxy=proxy),
    ]
    try:
        assert admitted.acquire(timeout=5)
        assert admitted.acquire(timeout=5)
        assert gateway.active_sessions_for_user(owner) == 2

        second_worker.handle_remote_session(
            ws3, 'rdp', device_id, token, dial=dial,
            proxy=lambda ws, sock: None)

        assert ws3.close_code == 4429
        assert len(dials) == 2, 'cross-worker over-limit session must not dial'
    finally:
        hold.set()
        for thread in threads:
            thread.join(timeout=5)

    assert not any(thread.is_alive() for thread in threads)
    assert gateway.active_sessions_for_user(owner) == 0


def test_parallel_acquires_admit_exactly_the_cap(slot_store):
    """Eight simultaneous handshakes admit exactly two, never more."""
    import app.remote_gateway as gateway

    uid = 9001
    workers = 8
    barrier = threading.Barrier(workers)
    results = []
    results_lock = threading.Lock()

    def attempt():
        barrier.wait()
        admitted = gateway._acquire_session_slot(uid)
        with results_lock:
            results.append(admitted)

    threads = [threading.Thread(target=attempt) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)

    assert not any(thread.is_alive() for thread in threads)
    assert len(results) == workers
    assert results.count(True) == gateway.max_sessions_per_user() == 2
    assert slot_store.get(gateway._session_slot_key(uid)) == '2'

    gateway._release_session_slot(uid)
    gateway._release_session_slot(uid)
    assert gateway.active_sessions_for_user(uid) == 0


def test_cap_for_one_user_does_not_block_another(slot_store):
    """The counter is per uid: one user at the cap does not gate another."""
    import app.remote_gateway as gateway

    at_cap, other = 11, 22
    assert gateway._acquire_session_slot(at_cap) is True
    assert gateway._acquire_session_slot(at_cap) is True
    assert gateway._acquire_session_slot(at_cap) is False

    assert gateway._acquire_session_slot(other) is True
    assert gateway.active_sessions_for_user(other) == 1
    assert gateway.active_sessions_for_user(at_cap) == 2


def test_release_never_drives_the_counter_negative(slot_store):
    """A stray release is clamped at zero; the key is not left at -1."""
    import app.remote_gateway as gateway

    uid = 55
    key = gateway._session_slot_key(uid)
    assert gateway._acquire_session_slot(uid) is True
    gateway._release_session_slot(uid)
    gateway._release_session_slot(uid)
    assert gateway.active_sessions_for_user(uid) == 0
    assert slot_store.get(key) is None


class _RecordingRedis(FakeRedis):
    """FakeRedis that records the commands the gateway issues.

    Script bodies call the same public methods, so the log shows the top-level
    call first: `['eval', ...]` means the gateway used one atomic script, not
    the old INCR/DECR/EXPIRE round trips.
    """

    def __init__(self):
        super().__init__()
        self.commands = []

    def incr(self, name, amount=1):
        self.commands.append('incr')
        return super().incr(name, amount)

    def decr(self, name, amount=1):
        self.commands.append('decr')
        return super().decr(name, amount)

    def delete(self, *names):
        self.commands.append('delete')
        return super().delete(*names)

    def expire(self, name, seconds):
        self.commands.append('expire')
        return super().expire(name, seconds)

    def eval(self, script, numkeys, *args):
        self.commands.append('eval')
        return super().eval(script, numkeys, *args)


def test_admission_and_release_are_one_atomic_script(slot_store, monkeypatch):
    """INCR+EXPIRE and DECR+conditional-DEL each happen inside one EVAL.

    Separate round trips are the reviewer's defect: an admit can lose its TTL
    between INCR and EXPIRE, and a release can erase a slot admitted between
    DECR and DELETE.
    """
    import app.remote_gateway as gateway

    store = _RecordingRedis()
    monkeypatch.setattr(gateway, '_session_store', lambda: store)
    uid = 1234

    assert gateway._acquire_session_slot(uid) is True
    assert store.commands == ['eval', 'incr', 'expire']
    assert store.ttl(gateway._session_slot_key(uid)) == 3600

    # 1 -> 0: the key is kept (and still has its TTL), never deleted.
    store.commands.clear()
    gateway._release_session_slot(uid)
    assert store.commands == ['eval', 'decr']
    assert store.get(gateway._session_slot_key(uid)) == '0'

    # 0 -> -1: only now, atomically, is the stale key removed.
    store.commands.clear()
    gateway._release_session_slot(uid)
    assert store.commands == ['eval', 'decr', 'delete']
    assert store.get(gateway._session_slot_key(uid)) is None


def test_admit_clears_the_key_when_the_ttl_cannot_be_set(monkeypatch):
    """INCR succeeds and EXPIRE is refused with no sibling session counting.

    The no-TTL counted key that separate round trips leaked must not survive:
    the script's compensating DECR reaches zero, the key is removed, and the
    caller refuses the session.
    """
    import app.remote_gateway as gateway

    store = ExpireRefusingRedis()
    monkeypatch.setattr(gateway, '_session_store', lambda: store)
    uid = 4321
    key = gateway._session_slot_key(uid)

    with pytest.raises(SessionStoreUnavailable):
        gateway._acquire_session_slot(uid)

    assert store.get(key) is None, 'a counted key without a TTL was leaked'
    assert store.ttl(key) == -2


def test_admit_ttl_fallback_keeps_a_sibling_sessions_slot(monkeypatch):
    """A refused EXPIRE must undo only its own increment, not a sibling slot.

    The first session is already admitted and holds slot 1. The second
    admission's EXPIRE is refused, so the script compensates with DECR: the
    key must stay at 1 with the siblings' TTL. A blanket DEL would erase the
    live session's slot and let the user exceed the cap.
    """
    import app.remote_gateway as gateway

    store = FakeRedis()
    monkeypatch.setattr(gateway, '_session_store', lambda: store)
    uid = 4321
    key = gateway._session_slot_key(uid)
    # A sibling session is admitted through the production path first: the
    # key now holds slot 1 with a fresh TTL.
    assert gateway._acquire_session_slot(uid) is True
    assert store.get(key) == '1'
    # From here the store refuses EXPIRE only for the next admission.
    monkeypatch.setattr(store, 'expire', lambda name, seconds: False)

    with pytest.raises(SessionStoreUnavailable):
        gateway._acquire_session_slot(uid)

    assert store.get(key) == '1', 'the fallback erased a sibling session slot'
    assert store.ttl(key) == gateway.SESSION_SLOT_TTL_SECONDS
    assert gateway.active_sessions_for_user(uid) == 1


def test_admission_recovers_after_the_key_expires(slot_store):
    """A vanished key (TTL expiry or a crash) is a zero count, not a wedge."""
    import app.remote_gateway as gateway

    uid = 2222
    key = gateway._session_slot_key(uid)
    assert gateway._acquire_session_slot(uid) is True
    slot_store.delete(key)  # the TTL fired while the session was still open

    assert gateway._acquire_session_slot(uid) is True
    assert slot_store.get(key) == '1'
    assert slot_store.ttl(key) == 3600


def test_release_at_expiry_cannot_erase_a_newly_admitted_slot(slot_store):
    """The TTL-race regression: DECR to -1 must not delete a 0/positive count.

    At expiry the release script's atomic DECR reaches -1 and removes the
    stale key; the next admit is then counted normally instead of being
    erased by a late DELETE.
    """
    import app.remote_gateway as gateway

    uid = 3333
    key = gateway._session_slot_key(uid)
    # The key is already gone (TTL expired); a release is a harmless no-op.
    gateway._release_session_slot(uid)
    assert slot_store.get(key) is None

    assert gateway._acquire_session_slot(uid) is True
    assert slot_store.get(key) == '1'
    assert slot_store.ttl(key) == 3600


def test_live_session_heartbeat_refreshes_the_slot_ttl(
        app_ctx, provider, slot_store, monkeypatch):
    """The real proxy loop is handed a heartbeat that renews this uid's TTL."""
    import app.remote_gateway as gateway

    owner = make_user('heartbeat@example.com')
    device = make_device(owner)
    token = create_server_session(owner)
    key = gateway._session_slot_key(owner)
    seen = {}

    def fake_proxy(ws, sock, heartbeat=None):
        assert heartbeat is not None, 'live loop was not wired to a heartbeat'
        slot_store.expire(key, 5)
        heartbeat()
        seen['ttl'] = slot_store.ttl(key)

    monkeypatch.setattr(gateway, '_proxy_connections', fake_proxy)

    ws = FakeWebSocket()
    handle_remote_session(ws, 'rdp', device.id, token,
                          dial=lambda ip, port: FakeTCPSocket())

    assert ws.close_code is None
    assert seen['ttl'] == gateway.SESSION_SLOT_TTL_SECONDS


def test_proxy_loop_calls_the_heartbeat_on_its_interval(app_ctx):
    """The loop's existing tick fires the heartbeat at most once per interval."""
    import app.remote_gateway as gateway

    remote, peer = socket.socketpair()
    clock = {'now': 0.0}
    beats = []

    class TickingWebSocket(FakeWebSocket):
        def receive(self, timeout=None):
            clock['now'] += 0.25
            if clock['now'] > 1.0:
                raise ConnectionClosed(None, None)
            return None

    def heartbeat():
        beats.append(clock['now'])

    thread = threading.Thread(
        target=gateway._proxy_connections, args=(TickingWebSocket(), remote),
        kwargs={'heartbeat': heartbeat, 'heartbeat_interval': 0.5,
                'clock': lambda: clock['now']},
        daemon=True)
    thread.start()
    try:
        thread.join(timeout=3)
    finally:
        peer.close()
    assert not thread.is_alive()
    assert beats == [0.5, 1.0]


def test_proxy_loop_survives_a_raising_heartbeat(app_ctx):
    """A failing heartbeat is logged, never fatal: the loop beats again.

    The heartbeat renews the slot TTL from the proxy loop. A store blip that
    makes it raise must not tear down a live session, and the next interval
    must still fire it (one missed renewal is not a reason to drop the
    connection, and not a reason to stop counting the session either).
    """
    import app.remote_gateway as gateway

    remote, peer = socket.socketpair()
    clock = {'now': 0.0}
    beats = []

    class TickingWebSocket(FakeWebSocket):
        def receive(self, timeout=None):
            clock['now'] += 0.25
            if clock['now'] > 1.5:
                raise ConnectionClosed(None, None)
            return None

    def heartbeat():
        beats.append(clock['now'])
        raise RuntimeError('session store blip')

    thread = threading.Thread(
        target=gateway._proxy_connections, args=(TickingWebSocket(), remote),
        kwargs={'heartbeat': heartbeat, 'heartbeat_interval': 0.5,
                'clock': lambda: clock['now']},
        daemon=True)
    thread.start()
    try:
        thread.join(timeout=3)
    finally:
        peer.close()

    # Not alive and stopped only when the peer closed: the raise was survived.
    assert not thread.is_alive()
    assert beats == [0.5, 1.0, 1.5]


def test_validate_session_store_uri_rejects_non_redis_backends():
    """Startup check: the slot store must be a shared Redis, not memcached."""
    from app.remote_gateway import validate_session_store_uri

    for uri in ('redis://cache:6379/0',
                'rediss://cache.example:6380/1',
                '  redis://cache:6379/0  '):
        assert validate_session_store_uri(uri).startswith('redis')

    for uri in ('memcached://cache:11211',
                'memory://',
                'unix:///run/redis.sock',
                'http://cache:6379',
                '',
                None,
                'redis.cache:6379'):
        with pytest.raises(RuntimeError):
            validate_session_store_uri(uri)


def test_store_outage_refuses_session_before_dial(app_ctx, provider,
                                                  monkeypatch):
    """A store outage fails closed: 1011, audited, never dialed."""
    import app.remote_gateway as gateway

    owner = make_user('store-down@example.com')
    device = make_device(owner)
    token = create_server_session(owner)

    monkeypatch.setattr(gateway, '_session_store', lambda: UnavailableRedis())

    dials = []
    ws = FakeWebSocket()
    handle_remote_session(ws, 'rdp', device.id, token,
                          dial=lambda ip, port: dials.append((ip, port)),
                          proxy=lambda ws, sock: None)

    assert ws.close_code == 1011
    assert dials == []
    rows = audit_rows('remote.connect', device.id)
    assert len(rows) == 1
    meta = json.loads(rows[0].meta_json)
    assert (meta['outcome'], meta['reason']) == (
        'denied', 'session_store_unavailable')
    assert rows[0].user_id == owner
    assert_no_destination_keys(meta)


def test_unreachable_redis_fails_closed(monkeypatch):
    """A configured but unreachable Redis refuses, it does not admit."""
    import app.main as main_module

    import app.remote_gateway as gateway

    monkeypatch.setattr(main_module, 'rate_limit_storage_uri',
                        lambda: 'redis://127.0.0.1:1/0')
    monkeypatch.setattr(gateway, '_session_store', configured_session_store)

    with pytest.raises(SessionStoreUnavailable):
        gateway._acquire_session_slot(1)


def test_non_shared_store_is_refused(monkeypatch):
    """memory:// cannot answer for another worker, so it is refused."""
    import app.main as main_module

    monkeypatch.setattr(main_module, 'rate_limit_storage_uri',
                        lambda: 'memory://')

    with pytest.raises(SessionStoreUnavailable):
        configured_session_store()


def test_session_cap_is_read_from_single_function(app_ctx, provider,
                                                  monkeypatch):
    """Changing max_sessions_per_user() alone must change admission."""
    import app.remote_gateway as gateway

    monkeypatch.setattr(gateway, 'max_sessions_per_user', lambda: 1)

    owner = make_user('cap-one@example.com')
    device = make_device(owner)
    device_id = device.id
    token = create_server_session(owner)

    dials = []
    admitted = threading.Semaphore(0)
    hold = threading.Event()

    def dial(ip, port):
        dials.append((ip, port))
        return FakeTCPSocket()

    def proxy(ws, sock):
        admitted.release()
        hold.wait(5)

    ws1, ws2 = FakeWebSocket(), FakeWebSocket()
    thread = start_session_in_thread(ws1, 'rdp', device_id, token,
                                     dial=dial, proxy=proxy)
    try:
        assert admitted.acquire(timeout=5)
        assert gateway.active_sessions_for_user(owner) == 1

        handle_remote_session(ws2, 'rdp', device_id, token,
                              dial=dial, proxy=lambda ws, sock: None)

        assert ws2.close_code == 4429
        assert len(dials) == 1
    finally:
        hold.set()
        thread.join(timeout=5)

    assert not thread.is_alive()
    assert gateway.active_sessions_for_user(owner) == 0


def test_session_slot_released_after_normal_close(app_ctx, provider,
                                                  monkeypatch):
    """A completed session frees its slot for the next connection."""
    import app.remote_gateway as gateway

    monkeypatch.setattr(gateway, 'max_sessions_per_user', lambda: 1)

    owner = make_user('release@example.com')
    device = make_device(owner)
    device_id = device.id
    token = create_server_session(owner)

    for _ in range(2):
        ws = FakeWebSocket()
        handle_remote_session(ws, 'rdp', device_id, token,
                              dial=lambda ip, port: FakeTCPSocket(),
                              proxy=lambda ws, sock: None)
        assert ws.close_code is None

    assert gateway.active_sessions_for_user(owner) == 0
    outcomes = [json.loads(row.meta_json)['outcome']
                for row in audit_rows('remote.connect', device_id)]
    assert outcomes.count('allowed') == 2


def test_session_slot_released_after_session_error(app_ctx, provider,
                                                   monkeypatch):
    """A proxy failure closes 1011 but must not leak the user's slot."""
    import app.remote_gateway as gateway

    monkeypatch.setattr(gateway, 'max_sessions_per_user', lambda: 1)

    owner = make_user('error-release@example.com')
    device = make_device(owner)
    device_id = device.id
    token = create_server_session(owner)

    def explode(ws, sock):
        raise RuntimeError('proxy bug')

    ws1 = FakeWebSocket()
    handle_remote_session(ws1, 'rdp', device_id, token,
                          dial=lambda ip, port: FakeTCPSocket(),
                          proxy=explode)
    assert ws1.close_code == 1011
    assert gateway.active_sessions_for_user(owner) == 0

    ws2 = FakeWebSocket()
    handle_remote_session(ws2, 'rdp', device_id, token,
                          dial=lambda ip, port: FakeTCPSocket(),
                          proxy=lambda ws, sock: None)
    assert ws2.close_code is None


def test_session_slot_released_after_dial_failure(app_ctx, provider,
                                                  monkeypatch):
    """A failed dial is audited and must still release the reserved slot."""
    import app.remote_gateway as gateway

    monkeypatch.setattr(gateway, 'max_sessions_per_user', lambda: 1)

    owner = make_user('dial-release@example.com')
    device = make_device(owner)
    device_id = device.id
    token = create_server_session(owner)

    def refuse_dial(ip, port):
        raise OSError('connection refused')

    ws1 = FakeWebSocket()
    handle_remote_session(ws1, 'rdp', device_id, token,
                          dial=refuse_dial, proxy=lambda ws, sock: None)
    assert ws1.close_code == 4403
    assert gateway.active_sessions_for_user(owner) == 0

    ws2 = FakeWebSocket()
    handle_remote_session(ws2, 'rdp', device_id, token,
                          dial=lambda ip, port: FakeTCPSocket(),
                          proxy=lambda ws, sock: None)
    assert ws2.close_code is None


def test_session_slot_released_after_unexpected_dial_error(
        app_ctx, provider, monkeypatch):
    """A non-OSError from the dialer still releases the reserved slot."""
    import app.remote_gateway as gateway

    monkeypatch.setattr(gateway, 'max_sessions_per_user', lambda: 1)

    owner = make_user('dial-bug@example.com')
    device = make_device(owner)
    device_id = device.id
    token = create_server_session(owner)

    def explode(ip, port):
        raise RuntimeError('dialer bug')

    ws1 = FakeWebSocket()
    handle_remote_session(ws1, 'rdp', device_id, token, dial=explode,
                          proxy=lambda ws, sock: None)
    assert ws1.close_code == 1011
    assert gateway.active_sessions_for_user(owner) == 0

    ws2 = FakeWebSocket()
    handle_remote_session(ws2, 'rdp', device_id, token,
                          dial=lambda ip, port: FakeTCPSocket(),
                          proxy=lambda ws, sock: None)
    assert ws2.close_code is None


def test_cross_site_origin_closed_before_auth(app_ctx, provider):
    owner = make_user('owner@example.com')
    device = make_device(owner)
    token = create_server_session(owner)
    dials = []
    ws = FakeWebSocket()

    handle_remote_session(ws, 'rdp', device.id, token,
                          origin='https://evil.example',
                          host_url='https://nexus.example/',
                          dial=lambda ip, port: dials.append((ip, port)),
                          proxy=lambda ws, sock: None)

    assert ws.close_code == 4403
    assert dials == []


def test_group_auditor_may_connect_read_only(app_ctx, provider):
    """Read grants connect: the existing shared_device_ids rule includes
    auditors. Controlling an auditor session is an accepted Task 4 decision
    (audited as intentional); input gating belongs to Tasks 6/7.
    """
    owner = make_user('owner@example.com')
    auditor = make_user('auditor@example.com', role='auditor')
    group = make_group(owner)
    join(group, auditor, 'auditor')
    device = make_device(owner)
    db.session.add(GroupDevice(group_id=group.id, device_id=device.id))
    db.session.commit()
    token = create_server_session(auditor)

    ws = FakeWebSocket()
    handle_remote_session(ws, 'rdp', device.id, token,
                          dial=lambda ip, port: FakeTCPSocket(),
                          proxy=lambda ws, sock: None)

    assert ws.close_code is None
    meta = json.loads(audit_rows('remote.connect', device.id)[0].meta_json)
    assert meta['outcome'] == 'allowed'


def test_invalid_role_membership_is_forbidden_4403(app_ctx, provider):
    """A membership row with an unrecognised role is 403, not 'non-member'."""
    owner = make_user('owner@example.com')
    actor = make_user('actor@example.com')
    group = make_group(owner)
    # 'owner' is reserved for Group.owner_id; actor_group_role rejects it.
    join(group, actor, 'owner')
    device = make_device(owner)
    db.session.add(GroupDevice(group_id=group.id, device_id=device.id))
    db.session.commit()
    token = create_server_session(actor)

    with pytest.raises(RemoteForbidden) as raised:
        validate_remote_connect(token, device.id, 'rdp')
    assert raised.value.uid == actor

    ws = FakeWebSocket()
    handle_remote_session(ws, 'rdp', device.id, token,
                          dial=lambda ip, port: FakeTCPSocket(),
                          proxy=lambda ws, sock: None)
    assert ws.close_code == 4403


def test_unknown_device_audit_preserves_actor(app_ctx, provider):
    owner = make_user('owner@example.com')
    token = create_server_session(owner)

    with pytest.raises(RemoteNotFound) as raised:
        validate_remote_connect(token, 9999, 'rdp')
    assert raised.value.uid == owner


def test_unexpected_handler_error_closes_1011(app_ctx, provider, monkeypatch):
    import app.remote_gateway as gateway

    def boom(*args, **kwargs):
        raise RuntimeError('provider bug')

    monkeypatch.setattr(gateway, 'validate_remote_connect', boom)
    ws = FakeWebSocket()

    handle_remote_session(ws, 'rdp', 1, 'token')

    assert ws.close_code == 1011


def test_post_upgrade_http_error_closes_4429(app_ctx, provider, monkeypatch):
    """Defense in depth if a caller bypasses the pre-upgrade limiter gate."""
    import app.remote_gateway as gateway

    def limited(*args, **kwargs):
        raise TooManyRequests()

    monkeypatch.setattr(gateway, 'validate_remote_connect', limited)
    ws = FakeWebSocket()

    handle_remote_session(ws, 'rdp', 1, 'token')

    assert ws.close_code == 4429


def test_dial_clears_the_connect_timeout(app_ctx, monkeypatch):
    """The 10s connect timeout must not become a read timeout."""
    import app.remote_gateway as gateway

    left, right = socket.socketpair()
    left.settimeout(gateway.DIAL_TIMEOUT_SECONDS)  # as create_connection leaves it
    monkeypatch.setattr(gateway.socket, 'create_connection',
                        lambda address, timeout=None: left)
    try:
        remote = gateway._dial_tcp('127.0.0.1', 3389)
        assert remote is left
        assert remote.gettimeout() is None
    finally:
        left.close()
        right.close()


def test_proxy_streams_both_directions_and_ignores_empty_frames(app_ctx):
    remote, peer = socket.socketpair()
    ws = QueueWebSocket()
    thread = threading.Thread(target=_proxy_connections, args=(ws, remote),
                              daemon=True)
    thread.start()
    try:
        ws.incoming.put(b'to-remote')
        assert recv_exact(peer, len(b'to-remote')) == b'to-remote'

        peer.sendall(b'to-browser')
        assert wait_for(lambda: ws.sent == [b'to-browser'])

        # Empty frames (text or binary) are not EOF; keep the session open.
        ws.incoming.put(b'')
        ws.incoming.put('')
        assert wait_for(lambda: thread.is_alive())
        ws.incoming.put(b'still-here')
        assert recv_exact(peer, len(b'still-here')) == b'still-here'
    finally:
        ws.client_eof()
        peer.close()
        thread.join(timeout=3)
    assert not thread.is_alive()


def test_proxy_survives_idle_beyond_the_connect_timeout(app_ctx, monkeypatch):
    """A static session may be silent for minutes; >10s must not look like EOF."""
    import app.remote_gateway as gateway

    remote, peer = socket.socketpair()
    remote.settimeout(gateway.DIAL_TIMEOUT_SECONDS)  # the bug's starting state
    monkeypatch.setattr(gateway.socket, 'create_connection',
                        lambda address, timeout=None: remote)
    dialed = gateway._dial_tcp('127.0.0.1', 3389)
    assert dialed.gettimeout() is None

    ws = QueueWebSocket()
    thread = threading.Thread(target=_proxy_connections, args=(ws, dialed),
                              daemon=True)
    thread.start()
    try:
        time.sleep(gateway.DIAL_TIMEOUT_SECONDS + 0.2)
        assert thread.is_alive(), 'idle session was torn down as EOF'

        ws.incoming.put(b'after-idle')
        assert recv_exact(peer, len(b'after-idle')) == b'after-idle'
        peer.sendall(b'still-alive')
        assert wait_for(lambda: b'still-alive' in ws.sent)
    finally:
        ws.client_eof()
        peer.close()
        thread.join(timeout=3)
    assert not thread.is_alive()


def test_proxy_closes_cleanly_on_remote_eof(app_ctx):
    remote, peer = socket.socketpair()
    ws = QueueWebSocket()
    thread = threading.Thread(target=_proxy_connections, args=(ws, remote),
                              daemon=True)
    thread.start()
    peer.close()
    thread.join(timeout=3)
    assert not thread.is_alive()


def test_proxy_closes_cleanly_on_client_eof(app_ctx):
    remote, peer = socket.socketpair()
    ws = QueueWebSocket()
    thread = threading.Thread(target=_proxy_connections, args=(ws, remote),
                              daemon=True)
    thread.start()
    ws.client_eof()
    thread.join(timeout=3)
    assert not thread.is_alive()
    peer.close()


def test_rate_limit_rejects_before_upgrade_and_never_handles(
        app_ctx, provider, monkeypatch, ws_server):
    """21st handshake is a plain 429: no 101, no handler, no dial."""
    import app.remote_gateway as gateway

    # The gateway is opt-in; this test exercises the rate limiter behind an
    # enabled route, not the flag gate.
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    # Other modules in the full suite disable the process-global limiter for
    # their own setup; this test must exercise the real gate and restores the
    # previous value through monkeypatch.
    monkeypatch.setattr(limiter, 'enabled', True)
    handled = []
    monkeypatch.setattr(
        gateway, 'handle_remote_session',
        lambda ws, protocol, device_id, token, **kwargs: handled.append(device_id))

    for _ in range(20):
        response = ws_handshake(ws_server)
        assert response.startswith(b'HTTP/1.1 101'), response[:80]

    overflow = ws_handshake(ws_server)
    assert overflow.startswith(b'HTTP/1.1 429'), overflow[:80]
    assert len(handled) == 20


def test_disabled_flag_refuses_before_upgrade_and_audits(
        app_ctx, provider, monkeypatch, ws_server):
    """Flag off (the default) fails closed: no upgrade, handler, or dial.

    The route stays registered so the GET-only/CSRF invariants remain
    assertable, but a disabled deployment must refuse the handshake with a
    plain 403 before Sock upgrades the socket and must record a
    reason='disabled' audit denial.
    """
    import app.remote_gateway as gateway

    monkeypatch.delenv('NEXUS_NATIVE_REMOTE_ENABLED', raising=False)
    handled = []
    monkeypatch.setattr(
        gateway, 'handle_remote_session',
        lambda *args, **kwargs: handled.append(args))

    owner = make_user('flag-off@example.com')
    device = make_device(owner)

    response = ws_handshake(ws_server, path='/ws/remote/rdp/%d' % device.id)
    assert response.startswith(b'HTTP/1.1 403'), response[:80]
    assert b'101 Switching Protocols' not in response
    assert handled == []

    rows = audit_rows('remote.connect', device.id)
    assert len(rows) == 1
    meta = json.loads(rows[0].meta_json)
    assert (meta['outcome'], meta['reason']) == ('denied', 'disabled')
    assert rows[0].user_id is None


def test_sock_server_options_bound_frames_and_ping(app_ctx):
    options = flask_app.config['SOCK_SERVER_OPTIONS']
    assert options == {
        'max_message_size': 1024 * 1024,
        'ping_interval': 25,
        'receive_bytes': 65536,
    }


def test_route_is_get_only_and_csrf_not_exempted():
    """The handshake is GET-only, so CSRFProtect's unsafe-method check never
    runs; same_origin is the browser control. The route must still not be
    exempted: CSRFProtect computes an exemption by view location, not by
    endpoint name, so assert the computed location explicitly.
    """
    rules = [rule for rule in flask_app.url_map.iter_rules()
             if str(rule) == '/ws/remote/<protocol>/<int:device_id>']
    assert len(rules) == 1
    rule = rules[0]
    assert 'GET' in rule.methods and 'POST' not in rule.methods

    csrf_extension = flask_app.extensions['csrf']
    assert hasattr(csrf_extension, '_exempt_views')
    view = flask_app.view_functions[rule.endpoint]
    location = f'{view.__module__}.{view.__name__}'
    assert location not in csrf_extension._exempt_views
    # This project exempts no views at all; a handshake never needs a token.
    assert csrf_extension._exempt_views == set()


def test_global_csp_still_self_only(app_ctx):
    response = flask_app.test_client().get('/healthz')
    csp = response.headers['Content-Security-Policy']
    assert "default-src 'self'" in csp
    assert 'unsafe-inline' not in csp
    assert "connect-src 'self'" in csp
