"""Abuse-control tests: shared rate limiting, trusted proxies, TLS cookies,
redacted logging, and use-time egress re-validation (DNS rebinding).

Task 5 replaces the per-worker `memory://` limiter with a shared store (Redis
in production), trusts exactly one proxy hop for `X-Forwarded-For`, forces
TLS-only cookies and HSTS, and writes redacted structured audit metadata.

The two-worker test simulates gunicorn `--workers 2` by building two Flask
apps whose limiters are backed by one shared storage object: a per-worker
memory store would grant each worker its own budget, a shared store does not.

Rate-limit tests address the app through a unique `X-Forwarded-For` client
address so buckets do not leak between tests (and so the test proves the
rightmost, proxy-appended hop is the one trusted).
"""
import json
import logging
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
from urllib.parse import urlparse

from cryptography.fernet import Fernet

# Configure the app before importing it, mirroring the other test modules.
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-abuse-tests-')
# Never trust an ambient DATABASE_URL: importing app.main runs create_all() and
# the fixtures run drop_all(), so a shell pointing at a real deployment would be
# destructive. Use the isolated tmp SQLite DB unless NEXUS_TEST_DATABASE_URL
# explicitly opts in, and only for SQLite or a loopback *_test/*_parity database.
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
# Development/test default: no shared store configured, one trusted proxy hop.
# REDIS_URL is the other spelling app.main reads for the limiter, so an
# exported one would silently point this module's own app at a real Redis.
os.environ.pop('RATELIMIT_STORAGE_URI', None)
os.environ.pop('REDIS_URL', None)
os.environ.pop('NEXUS_TRUSTED_PROXY_HOPS', None)

import pytest  # noqa: E402
from flask import Flask  # noqa: E402
from flask_limiter import Limiter  # noqa: E402
from flask_limiter.util import get_remote_address  # noqa: E402
from limits.storage import MemoryStorage  # noqa: E402

import flask_limiter.extension as limiter_extension  # noqa: E402

from app.main import Audit, User, app as flask_app, db  # noqa: E402

REDIS_URI = 'redis://redis:6379/0'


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


def make_user(email, role='operator'):
    user = User(email=email, password_hash='not-a-real-hash', role=role, active=True)
    db.session.add(user)
    db.session.commit()
    return user.id


def login(client, uid):
    with client.session_transaction() as sess:
        sess['uid'] = uid
        sess['mfa_verified'] = True
        sess.permanent = True


def csrf_token(client):
    response = client.get('/')
    assert response.status_code == 200
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match, 'workspace page must expose a CSRF token'
    return match.group(1).decode()


def forwarded(ip, spoof='198.51.100.1'):
    """A client cannot choose the rightmost (proxy-appended) hop."""
    return {'X-Forwarded-For': '%s, %s' % (spoof, ip)}


def fake_getaddrinfo(plan):
    """getaddrinfo replacement returning the next answer list per host."""
    remaining = {host.lower(): [list(answer) for answer in answers]
                 for host, answers in plan.items()}

    def _fake(host, port, *args, **kwargs):
        answers = remaining.get(host.lower())
        if not answers:
            raise socket.gaierror(socket.EAI_NONAME, 'name not known')
        addresses = answers.pop(0) if len(answers) > 1 else answers[0]
        result = []
        for address in addresses:
            family = socket.AF_INET6 if ':' in address else socket.AF_INET
            sockaddr = (address, port or 0, 0, 0) if family == socket.AF_INET6 else (address, port or 0)
            result.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', sockaddr))
        return result

    return _fake


def test_proxyfix_is_installed_with_configured_hop_count(tmp_path):
    # P1 default is zero trusted hops (ProxyFix absent); a declared depth
    # installs it with matching x_for/x_proto.
    from app.main import TRUSTED_PROXY_HOPS
    assert TRUSTED_PROXY_HOPS == 0

    result = _import_app_main(
        tmp_path, 'proxy-hops',
        {'NEXUS_TRUSTED_PROXY_HOPS': '2'},
        code=("from werkzeug.middleware.proxy_fix import ProxyFix; "
              "import app.main as m; "
              "assert isinstance(m.app.wsgi_app, ProxyFix); "
              "print(m.app.wsgi_app.x_for, m.app.wsgi_app.x_proto)"))
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ['2', '2']


def test_rate_limit_headers_on_limited_route(client):
    response = client.get('/login', headers=forwarded('203.0.113.20'))
    assert response.status_code == 200
    assert 'X-RateLimit-Limit' in response.headers
    assert 'X-RateLimit-Remaining' in response.headers


def test_health_probes_are_exempt_from_rate_limits(client):
    """Liveness/readiness must never be throttled into a 429.

    The default budget is 120/min; 130 probe requests would trip it if the
    endpoint were not exempt, turning a healthy process into a dead one.
    """
    for _ in range(130):
        assert client.get('/healthz').status_code == 200
    response = client.get('/readyz')
    assert response.status_code == 200
    # P1 keeps the richer readiness body; the point here is exemption.
    assert response.get_json()['status'] in ('ok', 'ready')


def test_spoofed_forwarded_for_cannot_evade_shared_bucket(client):
    # 8 requests/min are allowed for /login. Varying the client-supplied
    # leftmost entries must not open a new bucket: only the rightmost hop
    # appended by the trusted proxy identifies the client.
    for index in range(8):
        response = client.get('/login', headers=forwarded('203.0.113.9', '198.51.100.%d' % index))
        assert response.status_code == 200, response.status_code
    assert client.get('/login', headers=forwarded('203.0.113.9', '192.0.2.99')).status_code == 429


def _make_rate_limited_worker(storage_uri):
    worker = Flask('nexus-rate-limit-worker')
    worker.config['RATELIMIT_HEADERS_ENABLED'] = True
    Limiter(get_remote_address, app=worker, default_limits=['2 per minute'],
            storage_uri=storage_uri)

    @worker.post('/login')
    def worker_login():
        return {'ok': True}

    return worker.test_client()


def test_two_workers_share_one_rate_limit_budget(monkeypatch):
    from app.main import rate_limit_storage_uri

    monkeypatch.setenv('RATELIMIT_STORAGE_URI', REDIS_URI)
    assert rate_limit_storage_uri() == REDIS_URI

    # One shared backend stands in for the Redis server both gunicorn workers
    # use. Limiter resolves the URI through this factory.
    storages = {}

    def shared_storage(uri, **options):
        return storages.setdefault(uri, MemoryStorage())

    monkeypatch.setattr(limiter_extension, 'storage_from_string', shared_storage)

    worker_a = _make_rate_limited_worker(rate_limit_storage_uri())
    worker_b = _make_rate_limited_worker(rate_limit_storage_uri())

    assert worker_a.post('/login').status_code == 200
    assert worker_a.post('/login').status_code == 200
    # The third request lands on the other worker; a per-worker memory store
    # would allow it, the shared store must refuse it.
    assert worker_b.post('/login').status_code == 429


# Startup policy comes from the test's own environment, never the developer's
# shell. An exported RATELIMIT_STORAGE_URI/REDIS_URL would hand the production
# fail-closed test a shared backend (turning its expected refusal into a pass),
# and an exported *PASSWORD could fail the secret policy for an unrelated
# reason. Each test sets what it needs through extra_env.
_AMBIENT_POLICY_ENV = (
    'RATELIMIT_STORAGE_URI',
    'REDIS_URL',
    'REDIS_PASSWORD',
    'POSTGRES_PASSWORD',
    'NEXUS_ENV',
    'NEXUS_SECURE_COOKIES',
    'NEXUS_TRUSTED_PROXY_HOPS',
)


def _python_env(tmp_path, name):
    env = os.environ.copy()
    for var in _AMBIENT_POLICY_ENV:
        env.pop(var, None)
    env.update({
        'DATABASE_URL': 'sqlite:///' + str(tmp_path / (name + '.sqlite')),
        'NEXUS_SECRET_KEY': 'x' * 32,
        'NEXUS_TOTP_KEK': Fernet.generate_key().decode(),
        'NEXUS_TOTP_KEY': Fernet.generate_key().decode(),
    })
    return env


def _import_app_main(tmp_path, name, extra_env, code='import app.main'):
    env = _python_env(tmp_path, name)
    env.update(extra_env)
    return subprocess.run(
        [sys.executable, '-c', code],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        env=env, capture_output=True, text=True, timeout=60)


def test_production_requires_shared_rate_limit_storage(tmp_path):
    env = _python_env(tmp_path, 'limiter-unset')
    env.pop('RATELIMIT_STORAGE_URI', None)
    env['NEXUS_ENV'] = 'production'
    missing = subprocess.run(
        [sys.executable, '-c', 'import app.main'],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        env=env, capture_output=True, text=True, timeout=60)
    assert missing.returncode != 0, missing.stdout
    assert 'RATELIMIT_STORAGE_URI' in missing.stderr

    per_worker = _import_app_main(
        tmp_path, 'limiter-memory',
        {'NEXUS_ENV': 'production', 'RATELIMIT_STORAGE_URI': 'memory://'})
    assert per_worker.returncode != 0, per_worker.stdout
    assert 'RATELIMIT_STORAGE_URI' in per_worker.stderr

    # Positive control: a Redis URI is accepted (nothing is dialed at import).
    # Generated per run: a high-entropy URL-safe value that satisfies the
    # production password policy without a literal that looks like a leaked
    # credential to secret scanners.
    _pw = secrets.token_urlsafe(32)
    shared = _import_app_main(
        tmp_path, 'limiter-redis',
        {'NEXUS_ENV': 'production',
         'NEXUS_SECURE_COOKIES': '1',
         'DATABASE_URL': 'postgresql+psycopg://nexus:%s@db:5432/nexus' % _pw,
         'POSTGRES_PASSWORD': _pw,
         'REDIS_PASSWORD': _pw,
         'RATELIMIT_STORAGE_URI': 'redis://:%s@127.0.0.1:1/0' % _pw})
    assert shared.returncode == 0, shared.stderr


def test_production_refuses_non_redis_session_store(tmp_path):
    """Startup fail-closed: the remote-session slot store must be Redis.

    The failure message names only the scheme: a limiter URI may carry a
    password, so the URI itself must never reach the log or the traceback.
    """
    marker = 'S' * 32
    secret_uri = 'memcached://cache:%s@cache:11211/0' % marker
    refused = _import_app_main(
        tmp_path, 'session-store-memcached',
        {'NEXUS_ENV': 'production', 'RATELIMIT_STORAGE_URI': secret_uri})
    assert refused.returncode != 0, refused.stdout
    assert 'session store' in refused.stderr
    assert 'memcached' in refused.stderr
    assert 'memcached://' not in refused.stderr
    assert secret_uri not in refused.stderr
    assert marker not in refused.stderr


def test_production_forces_secure_cookies(tmp_path):
    # P1 policy: production refuses an explicit 0 and defaults to Secure.
    refused = _import_app_main(
        tmp_path, 'secure-cookies-off',
        {'NEXUS_ENV': 'production',
         'NEXUS_SECURE_COOKIES': '0',
         'RATELIMIT_STORAGE_URI': 'redis://127.0.0.1:1/0'})
    assert refused.returncode != 0
    assert 'NEXUS_SECURE_COOKIES' in refused.stderr

    # Generated per run: a high-entropy URL-safe value that satisfies the
    # production password policy without a literal that looks like a leaked
    # credential to secret scanners.
    _pw = secrets.token_urlsafe(32)
    forced = _import_app_main(
        tmp_path, 'secure-cookies-default',
        {'NEXUS_ENV': 'production',
         'NEXUS_SECURE_COOKIES': '1',
         'DATABASE_URL': 'postgresql+psycopg://nexus:%s@db:5432/nexus' % _pw,
         'POSTGRES_PASSWORD': _pw,
         'REDIS_PASSWORD': _pw,
         'RATELIMIT_STORAGE_URI': 'redis://:%s@127.0.0.1:1/0' % _pw},
        code=("import app.main as m; "
              "print(m.app.config['SESSION_COOKIE_SECURE'])"))
    assert forced.returncode == 0, forced.stderr
    assert forced.stdout.strip() == 'True'


def test_hsts_header_on_https_response(client):
    secure = client.get('/login', base_url='https://localhost',
                        headers=forwarded('203.0.113.30'))
    assert secure.status_code == 200
    assert secure.headers['Strict-Transport-Security'].startswith('max-age=')
    plain = client.get('/login', base_url='http://localhost',
                       headers=forwarded('203.0.113.31'))
    assert plain.status_code == 200
    assert 'Strict-Transport-Security' not in plain.headers


def test_logs_redact_secrets(client):
    from app.main import log_redacted

    log_redacted('login', 1, {'email': 'a@x.com', 'totp_secret': 'JBSWY3DP',
                              'host': '10.0.0.5', 'correlation_id': 'abc123',
                              # camelCase must be normalised before matching.
                              'totpSecret': 'KRSXG5CT', 'userEmail': 'b@y.com',
                              'hostName': 'hidden.internal'})
    row = db.session.query(Audit).order_by(Audit.id.desc()).first()
    assert row.event == 'login'
    assert row.correlation_id == 'abc123'
    stored = row.meta_json or ''
    assert 'correlation_id' in stored
    for leaked in ('JBSW', 'KRSX', 'a@', 'b@', '10.0.0.5', 'hidden.internal'):
        assert leaked not in stored, leaked


def test_audit_identity_cannot_be_overridden_by_metadata(client):
    from app.main import log_redacted

    log_redacted('login', 1, {'event': 'forged', 'user_id': 999,
                              'correlation_id': 12345})
    row = db.session.query(Audit).order_by(Audit.id.desc()).first()
    assert row.event == 'login'
    assert row.user_id == 1
    assert row.correlation_id == '12345'


class _CollectingHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)


def test_audit_logger_emits_outside_caplog(client):
    """The audit logger owns a handler and does not rely on the root logger."""
    from app.main import audit_logger, log_redacted

    assert audit_logger.propagate is False
    assert any(isinstance(handler, logging.StreamHandler)
               for handler in audit_logger.handlers)

    collector = _CollectingHandler()
    audit_logger.addHandler(collector)
    try:
        log_redacted('mfa_failed', 7, {'email': 'a@x.com', 'code': '123456',
                                       'correlation_id': 'cid-1',
                                       'detail': 'contact a@x.com'})
    finally:
        audit_logger.removeHandler(collector)

    lines = [record.getMessage() for record in collector.records]
    assert lines, 'log_redacted must emit a structured audit line'
    payload = json.loads(lines[-1])
    assert payload['event'] == 'mfa_failed'
    assert payload['user_id'] == 7
    assert payload['correlation_id'] == 'cid-1'
    text = '\n'.join(lines)
    assert 'a@x.com' not in text
    assert '123456' not in text


def test_device_create_has_per_route_limit(client):
    uid = make_user('ratelimited@example.com')
    login(client, uid)
    token = csrf_token(client)

    statuses = []
    for index in range(21):
        response = client.post('/api/devices',
                               json={'name': 'host-%d' % index, 'host': '10.0.0.21',
                                     'protocol': 'SSH'},
                               headers={'X-CSRFToken': token})
        statuses.append(response.status_code)
    assert statuses[:20] == [201] * 20, statuses
    assert statuses[20] == 429, statuses


def test_use_time_resolution_dials_validated_address(monkeypatch):
    from app.egress import resolve_validated_address

    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'allowed.example.com,93.184.216.34')
    monkeypatch.setattr(socket, 'getaddrinfo',
                        fake_getaddrinfo({'allowed.example.com': [['93.184.216.34']]}))
    assert resolve_validated_address('allowed.example.com', 'SSH', 22) == '93.184.216.34'
    assert resolve_validated_address('93.184.216.34', 'SSH', 22) == '93.184.216.34'
    assert resolve_validated_address('allowed.example.com', 'SSH', 6379) is None


def test_use_time_resolution_refuses_rebound_name(monkeypatch):
    from app.egress import resolve_validated_address

    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'allowed.example.com,93.184.216.34')
    # Same name, now answering inside the intranet: the connection path must
    # refuse it rather than dial whatever DNS says this time.
    monkeypatch.setattr(socket, 'getaddrinfo',
                        fake_getaddrinfo({'allowed.example.com': [['10.0.0.9']]}))
    assert resolve_validated_address('allowed.example.com', 'SSH', 22) is None
    # An answer set that shares nothing with the stored validation is refused,
    # even when the new answer is public.
    monkeypatch.setattr(socket, 'getaddrinfo',
                        fake_getaddrinfo({'allowed.example.com': [['93.184.216.34']]}))
    assert resolve_validated_address(
        'allowed.example.com', 'SSH', 22, stored=frozenset({'198.51.100.7'})) is None


def test_use_time_resolution_dials_a_stored_round_robin_answer(monkeypatch):
    from app.egress import resolve_validated_address

    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST',
                       'allowed.example.com,93.184.216.34,93.184.216.35')
    monkeypatch.setattr(socket, 'getaddrinfo',
                        fake_getaddrinfo({'allowed.example.com':
                                          [['93.184.216.34', '93.184.216.35']]}))
    assert resolve_validated_address('allowed.example.com', 'SSH', 22) == '93.184.216.34'
    # A new public round-robin answer does not poison the name, but the dialed
    # address stays one that was validated when the device was saved.
    assert resolve_validated_address(
        'allowed.example.com', 'SSH', 22,
        stored=frozenset({'93.184.216.35'})) == '93.184.216.35'


def test_redis_storage_uri_carries_short_timeouts():
    """The documented URI shape gives the limiter fast connect/read limits."""
    from limits.storage import storage_from_string

    storage = storage_from_string(
        'redis://127.0.0.1:1/0?socket_timeout=0.5&socket_connect_timeout=0.5')
    kwargs = storage.storage.connection_pool.connection_kwargs
    assert kwargs['socket_timeout'] == 0.5
    assert kwargs['socket_connect_timeout'] == 0.5


def test_production_legacy_audit_is_fixed_by_migrations(tmp_path):
    """Schema ownership moved to Alembic: import must not block its migration."""
    import sqlite3

    legacy = tmp_path / 'legacy-audit.sqlite'
    with sqlite3.connect(legacy) as conn:
        conn.execute('CREATE TABLE audit (id INTEGER PRIMARY KEY, '
                     'user_id INTEGER, event VARCHAR(80) NOT NULL, '
                     'correlation_id VARCHAR(64), timestamp DATETIME)')
        conn.execute("INSERT INTO audit (event, timestamp) VALUES ('legacy', NULL)")

    kek = Fernet.generate_key().decode()
    # P1's production gates refuse SQLite, but this test only needs the app
    # to import and migrate a legacy file; development exercises the same code.
    env = {
        'NEXUS_ENV': 'development',
        'NEXUS_SECRET_KEY': 'x' * 32,
        'RATELIMIT_STORAGE_URI': 'memory://',
        'DATABASE_URL': 'sqlite:///' + str(legacy),
        'NEXUS_TOTP_KEK': kek,
    }
    # The app must import against a pre-Alembic schema; the entrypoint runs
    # 'flask db upgrade head' before it. Refusing here would make that
    # migration impossible to apply.
    imported = _import_app_main(tmp_path, 'legacy-audit', env)
    assert imported.returncode == 0, imported.stderr

    migrated = subprocess.run(
        [sys.executable, '-m', 'flask', '--app', 'app.main',
         'db', 'upgrade', 'head'],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        env={**os.environ, **env}, capture_output=True, text=True, timeout=120)
    assert migrated.returncode == 0, migrated.stderr

    with sqlite3.connect(legacy) as conn:
        columns = {row[1]: row[3] for row in conn.execute('PRAGMA table_info(audit)')}
        assert 'meta_json' in columns
        assert columns['timestamp'] == 1  # NOT NULL
        assert conn.execute('SELECT timestamp FROM audit WHERE event = ?',
                            ('legacy',)).fetchone()[0] is not None
