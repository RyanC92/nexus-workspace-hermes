import json
import os
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import pyotp
import pytest

PASSWORD = 'correct horse battery staple'
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture()
def make_user(app):
    def _make(role='operator', active=True, mfa=True):
        from app.main import User, db, encrypt_secret, ph, totp_fernet

        secret = pyotp.random_base32()
        with app.app_context():
            user = User(
                email=f'{uuid.uuid4().hex}@example.test',
                password_hash=ph.hash(PASSWORD),
                role=role,
                active=active,
                totp_enabled=mfa,
                totp_secret=encrypt_secret(totp_fernet, secret) if mfa else None,
            )
            db.session.add(user)
            db.session.commit()
            return SimpleNamespace(id=user.id, email=user.email, password=PASSWORD, secret=secret)

    return _make


def login(client, user):
    response = client.post('/login', data={'email': user.email, 'password': user.password})
    assert response.status_code == 302
    assert '/mfa' in response.headers['Location']
    return client.post('/mfa', data={'code': pyotp.TOTP(user.secret).now()})


def test_ratelimit_resolution_and_production_fail_closed(monkeypatch):
    from app.main import resolve_ratelimit_storage_uri

    monkeypatch.delenv('RATELIMIT_STORAGE_URI', raising=False)
    monkeypatch.delenv('REDIS_URL', raising=False)
    monkeypatch.delenv('NEXUS_ENV', raising=False)
    assert resolve_ratelimit_storage_uri() == 'memory://'

    monkeypatch.setenv('REDIS_URL', 'redis://redis:6379/1')
    assert resolve_ratelimit_storage_uri() == 'redis://redis:6379/1'

    monkeypatch.setenv('RATELIMIT_STORAGE_URI', 'memory://')
    assert resolve_ratelimit_storage_uri() == 'memory://'

    monkeypatch.setenv('NEXUS_ENV', 'production')
    with pytest.raises(RuntimeError):
        resolve_ratelimit_storage_uri()

    monkeypatch.delenv('RATELIMIT_STORAGE_URI', raising=False)
    monkeypatch.delenv('REDIS_URL', raising=False)
    with pytest.raises(RuntimeError):
        resolve_ratelimit_storage_uri()


def test_healthz_is_rate_limit_exempt(app, client):
    from app.main import limiter

    previous = limiter.enabled
    limiter.enabled = True
    limiter.reset()
    try:
        statuses = [client.get('/healthz').status_code for _ in range(125)]
    finally:
        limiter.enabled = previous
    assert set(statuses) == {200}


def test_login_rate_limit_returns_429(app, client):
    from app.main import limiter

    previous = limiter.enabled
    limiter.enabled = True
    limiter.reset()
    try:
        statuses = [
            client.post('/login', data={'email': 'rate@example.test', 'password': 'wrong'}).status_code
            for _ in range(9)
        ]
    finally:
        limiter.enabled = previous
        limiter.reset()
    assert statuses[0] != 429
    assert statuses.count(429) >= 1


def test_csp_is_strict(client):
    csp = client.get('/healthz').headers['Content-Security-Policy']
    assert 'unsafe-inline' not in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "default-src 'self'" in csp
    assert "object-src 'none'" in csp


def test_templates_have_no_inline_code():
    templates = list((ROOT / 'app' / 'templates').glob('*.html'))
    assert {t.name for t in templates} == {
        'auth.html', 'recovery_codes.html', 'workspace.html',
        'admin_settings.html'}
    for template in templates:
        text = template.read_text()
        lowered = text.lower()
        assert '<style' not in lowered, template
        assert re.search(r'<script(?![^>]*\bsrc=)', text, re.I) is None, template
        assert 'style=' not in lowered, template
        assert re.search(r'\son[a-z]+\s*=', text, re.I) is None, template

    css_dir = ROOT / 'app' / 'static' / 'css'
    assert {p.name for p in css_dir.glob('*.css')} >= {
        'auth.css', 'recovery_codes.css', 'workspace.css',
        'admin_settings.css'}
    workspace_js = (ROOT / 'app' / 'static' / 'js' / 'workspace.js').read_text()
    assert 'style=' not in workspace_js


def test_ssrf_blocks_metadata_and_link_local(monkeypatch):
    from app.netguard import validate_device_host

    monkeypatch.delenv('NEXUS_ALLOWED_HOSTS', raising=False)
    monkeypatch.delenv('NEXUS_ENV', raising=False)
    for host in (
        '169.254.169.254',
        'metadata.google.internal',
        'instance-data.ec2.internal',
        '[fe80::1]',
        '169.254.10.20:8080',
        '0.0.0.0',
    ):
        allowed, reason = validate_device_host(host)
        assert allowed is False, host
        assert reason
    assert validate_device_host('10.10.10.21')[0] is True


def test_device_update_rejects_metadata_host(app, client, make_user):
    from app.main import Audit

    user = make_user()
    assert login(client, user).status_code == 302
    created = client.post('/api/devices', json={'name': 'prod-app', 'host': '10.10.10.21'})
    assert created.status_code == 201
    device_id = created.get_json()['id']

    rejected = client.patch(f'/api/devices/{device_id}', json={'host': '169.254.169.254'})
    assert rejected.status_code == 400
    with app.app_context():
        rows = Audit.query.filter_by(event='device_host_rejected').all()
    assert any(row.detail == 'link_local' for row in rows)

    unchanged = client.get(f'/api/devices/{device_id}').get_json()
    assert unchanged['host'] == '10.10.10.21'


def test_ssrf_allowlist_exact_and_cidr(monkeypatch):
    from app.netguard import validate_device_host

    monkeypatch.setenv('NEXUS_ALLOWED_HOSTS', '10.0.0.0/8,allowed.example')
    monkeypatch.delenv('NEXUS_ENV', raising=False)
    assert validate_device_host('10.1.2.3')[0] is True
    assert validate_device_host('allowed.example')[0] is True

    allowed, reason = validate_device_host('192.168.1.10')
    assert allowed is False
    assert reason == 'not_allowlisted'

    monkeypatch.setenv('NEXUS_ALLOWED_HOSTS', '169.254.169.254')
    assert validate_device_host('169.254.169.254')[0] is False


def test_loopback_is_development_only(monkeypatch):
    from app.netguard import validate_device_host

    monkeypatch.delenv('NEXUS_ALLOWED_HOSTS', raising=False)
    monkeypatch.delenv('NEXUS_ENV', raising=False)
    assert validate_device_host('127.0.0.1')[0] is True

    monkeypatch.setenv('NEXUS_ENV', 'production')
    allowed, reason = validate_device_host('127.0.0.1')
    assert allowed is False
    assert reason == 'loopback'
    assert validate_device_host('::1')[0] is False


def test_audit_detail_redaction(app, capsys):
    from app.main import Audit, db, log

    secret_detail = (
        'password=hunter2 token: abc123 totp=654321 '
        'recovery_code="aaaa-bbbb" Authorization: Bearer eyJhbGciOi'
    )
    with app.app_context():
        log('redaction_probe', user_id=7, detail=secret_detail)
        row = (
            db.session.query(Audit)
            .filter_by(event='redaction_probe')
            .order_by(Audit.id.desc())
            .first()
        )
        assert row is not None
        for secret in ('hunter2', 'abc123', '654321', 'aaaa-bbbb', 'eyJhbGciOi'):
            assert secret not in row.detail
        assert row.detail.count('[REDACTED]') >= 4

    stdout = capsys.readouterr().out
    line = [line for line in stdout.splitlines() if '"event":"redaction_probe"' in line][-1]
    payload = json.loads(line)
    for secret in ('hunter2', 'abc123', '654321', 'aaaa-bbbb', 'eyJhbGciOi'):
        assert secret not in payload['detail']


def test_audit_stdout_record_shape(app, capsys):
    from app.main import log

    with app.app_context():
        log('shape_probe', user_id=42, detail='device_created')

    stdout = capsys.readouterr().out
    line = [line for line in stdout.splitlines() if '"event":"shape_probe"' in line][-1]
    payload = json.loads(line)
    assert set(payload) == {
        'timestamp',
        'event',
        'user_id',
        'ip',
        'correlation_id',
        'detail',
    }
    assert payload['event'] == 'shape_probe'
    assert payload['user_id'] == 42
    assert payload['detail'] == 'device_created'
    assert payload['ip'] is None
    datetime.fromisoformat(payload['timestamp'])


def test_session_absolute_timeout_enforced(app, client, make_user):
    user = make_user()
    assert login(client, user).status_code == 302

    with client.session_transaction() as sess:
        assert sess.get('login_at')
        assert sess['login_at'] <= int(time.time())
    assert client.get('/').status_code == 200

    previous = app.config['SESSION_ABSOLUTE_TIMEOUT']
    app.config['SESSION_ABSOLUTE_TIMEOUT'] = 60
    try:
        with client.session_transaction() as sess:
            sess['login_at'] = int(time.time()) - 61
        response = client.get('/')
    finally:
        app.config['SESSION_ABSOLUTE_TIMEOUT'] = previous

    assert response.status_code == 302
    assert '/login' in response.headers['Location']


def test_proxy_headers_ignored_by_default(app, client):
    from app.main import Audit, db

    assert type(app.wsgi_app).__name__ != 'ProxyFix'
    response = client.post('/login', data={'email': 'spoof@example.test', 'password': 'wrong'},
                           headers={'X-Forwarded-For': '203.0.113.9'})
    assert response.status_code == 200
    with app.app_context():
        row = db.session.query(Audit).filter_by(event='login_failed').order_by(Audit.id.desc()).first()
    assert row.ip == '127.0.0.1'


def test_production_startup_guards_and_compose_backend():
    base = os.environ.copy()
    base.update({
        'NEXUS_SECRET_KEY': 'test-only-secret',
        'NEXUS_TOTP_KEY': 'dhF4s-708CUD3US2Hs8aN2VSJzDkRJQOF6Epx9GLkNc=',
        'DATABASE_URL': 'sqlite:///:memory:',
        'NEXUS_ENV': 'production',
    })

    insecure = dict(base, NEXUS_SECURE_COOKIES='0', RATELIMIT_STORAGE_URI='redis://redis:6379/0')
    result = subprocess.run([sys.executable, '-c', 'import app.main'], cwd=ROOT, env=insecure,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode != 0
    assert 'NEXUS_SECURE_COOKIES' in result.stderr

    memory = dict(base, NEXUS_SECURE_COOKIES='1', RATELIMIT_STORAGE_URI='memory://')
    result = subprocess.run([sys.executable, '-c', 'import app.main'], cwd=ROOT, env=memory,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode != 0
    assert 'RATELIMIT_STORAGE_URI' in result.stderr

    compose = (ROOT / 'compose.yaml').read_text()
    assert 'redis:7-alpine' in compose
    assert '--requirepass' in compose
    assert 'redis-cli' in compose
    assert 'TRUSTED_PROXIES' in compose
    # Network split: only nexus is dual-homed; the backend is internal.
    assert 'nexus_backend' in compose
    assert 'internal: true' in compose
    assert 'read_only: true' in compose
    assert 'cap_drop:' in compose
    assert 'no-new-privileges:true' in compose
    # Every published port is loopback-bound: nexus, optional gateway, tls-proxy.
    port_blocks = re.findall(r'^\s*ports:\s*\n((?:\s*-\s*"[^"]+"\s*\n)+)', compose, re.M)
    assert len(port_blocks) == 3, 'expected ports: in nexus, gateway and tls-proxy'
    published = re.findall(r'"([^"]+)"', ''.join(port_blocks))
    assert published, 'compose.yaml publishes no ports'
    assert all(entry.startswith('127.0.0.1:') for entry in published), published
    assert '127.0.0.1:7171:7171' in compose
    assert '127.0.0.1:8080:8080' in compose
