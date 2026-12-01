"""Caddy TLS termination in front of NEXUS, and the app contract behind it.

The termination layer: a Caddy service on the frontend network only,
loopback-published ports, and a reverse proxy that sets X-Forwarded-Proto=https
so the application's proxy assumptions hold. The application contract: HSTS
follows the forwarded scheme (ProxyFix, one trusted hop) and production pins
PREFERRED_URL_SCHEME so absolute URLs never fall back to http. Secure cookies
and the rest of the abuse-control contract are covered by tests/test_abuse.py.

Compose/Caddyfile checks read the files as text. The runtime checks below import
the app and use the app_ctx/client fixtures (isolated SQLite, same pattern as
the other test modules).

The suite deliberately avoids PyYAML: it is not a runtime dependency and CI
installs only requirements.lock and pytest, so compose.yaml is inspected as
text like tests/test_migrations.py does.
"""
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

# Configure the app before importing it, mirroring the other test modules.
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-tls-tests-')
# Never trust an ambient DATABASE_URL: app.main binds its engine from the
# environment at import time, and the fixtures run db.drop_all(), so a shell
# pointing at a real deployment would be destructive. The import itself creates
# no tables - Alembic owns the schema. Use the isolated tmp SQLite DB unless
# NEXUS_TEST_DATABASE_URL explicitly opts in, and only for SQLite or a loopback
# *_test/*_parity database.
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
os.environ.pop('RATELIMIT_STORAGE_URI', None)
os.environ.pop('NEXUS_TRUSTED_PROXY_HOPS', None)

import pytest  # noqa: E402
from cryptography.fernet import Fernet  # noqa: E402

from app.main import app as flask_app, db  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = (ROOT / 'compose.yaml').read_text()
ENV_EXAMPLE = (ROOT / '.env.example').read_text()
CADDYFILE_PATH = ROOT / 'Caddyfile'


def _services_section(compose_text):
    """Return the indented body of the top-level services: mapping."""
    lines = compose_text.splitlines()
    try:
        start = lines.index('services:')
    except ValueError:  # pragma: no cover - compose.yaml always has services
        raise AssertionError('compose.yaml has no top-level services: block') from None
    body = []
    for line in lines[start + 1:]:
        if line.strip() and not line.startswith(' '):
            break
        body.append(line)
    return '\n'.join(body)


def _service_block(compose_text, name):
    """Return the block for one two-space-indented service key, or ''."""
    lines = _services_section(compose_text).splitlines()
    header = '  %s:' % name
    for index, line in enumerate(lines):
        if line.rstrip() == header:
            block = []
            for inner in lines[index + 1:]:
                # A new two-space key (or the end of the section) closes it.
                if inner.strip() and not inner.startswith('   '):
                    break
                block.append(inner)
            return '\n'.join(block)
    return ''


def _tls_proxy_block():
    block = _service_block(COMPOSE, 'tls-proxy')
    assert block, 'compose.yaml must define a tls-proxy service'
    return block


def _directives(block):
    """Drop comments so prose cannot satisfy or trip an assertion."""
    return '\n'.join(
        line for line in block.splitlines()
        if not line.lstrip().startswith('#'))


def test_compose_has_tls_proxy_on_frontend_only():
    block = _tls_proxy_block()
    assert 'image: caddy:2-alpine' in block
    # The proxy is the public edge: frontend only, never the data plane.
    assert 'networks: [frontend]' in block
    assert 'backend' not in _directives(block)


def test_tls_proxy_ports_are_loopback_only():
    block = _tls_proxy_block()
    assert '127.0.0.1:443:443' in block
    assert '127.0.0.1:80:80' in block
    assert '0.0.0.0' not in block
    # Every published port must carry an explicit loopback bind.
    ports = re.search(r'^    ports:\n((?:      .*\n?)+)', block, re.M)
    assert ports, 'tls-proxy must publish 80/443'
    for entry in ports.group(1).strip().splitlines():
        assert entry.strip().startswith('- "127.0.0.1:'), entry


def test_caddyfile_terminates_tls_and_forwards_https():
    assert CADDYFILE_PATH.is_file(), 'Caddyfile must exist'
    caddyfile = CADDYFILE_PATH.read_text()
    assert 'reverse_proxy nexus:8080' in caddyfile
    # NEXUS behind ProxyFix needs the original scheme; Caddy does not guess it.
    assert 'header_up X-Forwarded-Proto https' in caddyfile
    # Logs must stay on stderr so the container needs no writable rootfs.
    assert 'output stderr' in caddyfile
    # Domain comes from the environment, defaulting to local development; the
    # ACME contact is overridable so a production domain can be set.
    assert '{$DOMAIN:localhost}' in caddyfile
    assert '{$TLS_EMAIL:' in caddyfile
    assert '{$TLS_EMAIL:}' not in caddyfile, (
        'Caddy rejects an empty email argument; keep a parseable default')


def test_caddyfile_does_not_compress_authenticated_responses():
    # CSRF tokens and reflected login/flash input share responses, and
    # Cache-Control: no-store does not opt out of compression - the BREACH
    # precondition. The edge must not compress unless that is accepted.
    caddyfile = CADDYFILE_PATH.read_text()
    directives = '\n'.join(
        line for line in caddyfile.splitlines()
        if not line.lstrip().startswith('#'))
    assert 'encode' not in directives


def test_tls_proxy_mounts_caddyfile_read_only_and_keeps_state():
    block = _tls_proxy_block()
    assert './Caddyfile:/etc/caddy/Caddyfile:ro' in block
    # Certificates and autosave state must survive a restart.
    assert 'caddy_data:/data' in block
    assert 'caddy_config:/config' in block
    assert 'read_only: true' in block


def test_tls_proxy_depends_on_healthy_nexus():
    block = _tls_proxy_block()
    assert 'depends_on:' in block
    assert 'nexus:' in block
    assert 'condition: service_healthy' in block


def test_env_example_documents_domain_and_tls_email():
    assert 'DOMAIN=' in ENV_EXAMPLE
    assert 'TLS_EMAIL=' in ENV_EXAMPLE


def test_existing_proxy_assumptions_are_not_regressed():
    nexus = _service_block(COMPOSE, 'nexus')
    assert 'NEXUS_SECURE_COOKIES: ${NEXUS_SECURE_COOKIES:-1}' in nexus
    assert 'NEXUS_TRUSTED_PROXY_HOPS: ${NEXUS_TRUSTED_PROXY_HOPS:-1}' in nexus
    assert '127.0.0.1:8080:8080' in nexus


# --- application contract behind the proxy --------------------------------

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


def test_https_via_proxy_sets_hsts(client):
    # HSTS only: this GET / redirects (302) without changing the session, so
    # there is no Set-Cookie to inspect. The Secure-cookie contract lives in
    # tests/test_abuse.py::test_production_forces_secure_cookies.
    r = client.get("/", base_url="https://localhost/")
    assert "max-age=31536000" in r.headers.get("Strict-Transport-Security", "")


# ProxyFix is built at import time from the environment, so the forwarded
# scheme contract needs a fresh interpreter with the compose hop count pinned.
_HSTS_PROXIED = (
    'from app.main import app\n'
    'client = app.test_client()\n'
    'r = client.get("/", headers={"X-Forwarded-Proto": "https"},\n'
    '               base_url="http://localhost/")\n'
    'print(r.headers.get("Strict-Transport-Security", ""))\n'
)


def test_forwarded_proto_sets_hsts_on_plain_http_request(tmp_path):
    # Caddy forwards plain HTTP to nexus:8080 with X-Forwarded-Proto=https.
    # compose pins NEXUS_TRUSTED_PROXY_HOPS=1 (the app default is 0 after the
    # P0 hardening merge), so ProxyFix must trust that one hop and make the
    # request look secure: the HSTS header goes on the response the browser
    # actually receives.
    env = dict(os.environ)
    env.update({
        'DATABASE_URL': 'sqlite:///' + str(tmp_path / 'hsts.sqlite'),
        'NEXUS_SECRET_KEY': 'test-secret-key-not-for-production',
        'NEXUS_SECURE_COOKIES': '0',
        'NEXUS_TRUSTED_PROXY_HOPS': '1',
    })
    env.pop('NEXUS_ENV', None)
    env.pop('NEXUS_TOTP_KEK', None)
    env.pop('RATELIMIT_STORAGE_URI', None)
    result = subprocess.run([sys.executable, '-c', _HSTS_PROXIED],
                            cwd=str(ROOT), env=env, capture_output=True,
                            text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert 'max-age=31536000' in result.stdout


# PREFERRED_URL_SCHEME only applies outside a request context: in-request
# external URLs take request.scheme, which ProxyFix derives from
# X-Forwarded-Proto. SERVER_NAME gives url_for() a host to build with in a
# fresh interpreter, so the assertions below prove the emitted URL, not a
# configuration literal.
_URL_FOR_EXTERNAL = (
    'from app.main import app\n'
    'app.config["SERVER_NAME"] = "nexus.example"\n'
    'with app.app_context():\n'
    '    print(app.url_for("login", _external=True))\n')


def _external_url_subprocess(tmp_path, name, production):
    env = dict(os.environ)
    env.update({
        'DATABASE_URL': 'sqlite:///' + str(tmp_path / (name + '.sqlite')),
        'NEXUS_SECRET_KEY': 'test-secret-key-not-for-production',
    })
    env.pop('NEXUS_TRUSTED_PROXY_HOPS', None)
    if production:
        env.update({
            'NEXUS_ENV': 'production',
            'NEXUS_TOTP_KEK': Fernet.generate_key().decode(),
            # Import-time gates: production refuses SQLite and a passwordless
            # Redis URI, so supply well-formed URLs. Nothing dials either host.
            'DATABASE_URL': ('postgresql://nexus:Zx9qL2mW7pR4tY8vB3nC6sD1'
                             '@127.0.0.1:1/nexus'),
            'RATELIMIT_STORAGE_URI': ('redis://:Zx9qL2mW7pR4tY8vB3nC6sD1'
                                      '@127.0.0.1:1/0'),
        })
        # Production must force Secure regardless of this escape hatch.
        env.pop('NEXUS_SECURE_COOKIES', None)
    else:
        env.pop('NEXUS_ENV', None)
        env.pop('NEXUS_TOTP_KEK', None)
        env.pop('RATELIMIT_STORAGE_URI', None)
        env['NEXUS_SECURE_COOKIES'] = '0'
    return subprocess.run([sys.executable, '-c', _URL_FOR_EXTERNAL],
                          cwd=str(ROOT), env=env, capture_output=True,
                          text=True, timeout=60)


@pytest.mark.skipif(
    importlib.util.find_spec('psycopg') is None,
    reason='production import needs the psycopg driver (CI installs requirements.lock)',
)
def test_production_builds_external_urls_as_https(tmp_path):
    result = _external_url_subprocess(tmp_path, 'prod', production=True)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'https://nexus.example/login'


def test_development_keeps_external_urls_http(tmp_path):
    result = _external_url_subprocess(tmp_path, 'dev', production=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == 'http://nexus.example/login'
