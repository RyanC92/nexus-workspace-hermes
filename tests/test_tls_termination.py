"""Task 1: Caddy TLS termination in front of NEXUS.

The app already forces Secure cookies in production, trusts exactly one proxy
hop (ProxyFix) and serves HSTS, but nothing terminated TLS in the deployed
composition. These checks pin the termination layer: a Caddy service on the
frontend network only, loopback-published ports, and a reverse proxy that sets
X-Forwarded-Proto=https so the application's proxy assumptions hold.

The suite deliberately avoids PyYAML: it is not a runtime dependency and CI
installs only requirements.lock and pytest, so compose.yaml is inspected as
text like tests/test_migrations.py does.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# Configure the app before importing it (same isolated-sqlite pattern as the
# other test modules; tests/conftest.py supplies the egress allowlist). The
# text-only checks above need no app, the https-path checks below do.
os.environ.setdefault(
    'DATABASE_URL',
    'sqlite:///' + os.path.join(tempfile.mkdtemp(prefix='nexus-tls-tests-'),
                                'test.sqlite'))
os.environ.setdefault('NEXUS_SECRET_KEY', 'test-secret-key-not-for-production')
os.environ.setdefault('NEXUS_SECURE_COOKIES', '0')
# This module runs the app in its development shape unless a subprocess
# explicitly asks for production (see the PREFERRED_URL_SCHEME check).
os.environ.pop('NEXUS_ENV', None)
os.environ.pop('OIDC_ISSUER', None)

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
        raise AssertionError('compose.yaml has no top-level services: block')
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


def test_https_via_proxy_sets_secure_and_hsts(client):
    r = client.get("/", base_url="https://localhost/")
    assert "max-age=31536000" in r.headers.get("Strict-Transport-Security", "")


def test_forwarded_proto_sets_hsts_on_plain_http_request(client):
    # Caddy forwards plain HTTP to nexus:8080 with X-Forwarded-Proto=https.
    # ProxyFix (one trusted hop) must make the request look secure so the
    # HSTS header is emitted on the response the browser actually receives.
    r = client.get("/", headers={"X-Forwarded-Proto": "https"},
                   base_url="http://localhost/")
    assert "max-age=31536000" in r.headers.get("Strict-Transport-Security", "")


def test_production_pins_https_for_external_urls(tmp_path):
    # url_for(..., _external=True) builds the OIDC callback URL. Production
    # must emit https even where no request scheme is available to borrow.
    assert flask_app.config['PREFERRED_URL_SCHEME'] == 'http'
    env = dict(os.environ)
    env.update({
        'NEXUS_ENV': 'production',
        'NEXUS_SECRET_KEY': 'test-secret-key-not-for-production',
        'NEXUS_TOTP_KEK': Fernet.generate_key().decode(),
        'DATABASE_URL': 'sqlite:///' + str(tmp_path / 'prod.sqlite'),
        'RATELIMIT_STORAGE_URI': 'redis://localhost:6379/0',
    })
    env.pop('NEXUS_SECURE_COOKIES', None)
    out = subprocess.run(
        [sys.executable, '-c',
         'from app.main import app\n'
         'print(app.config["PREFERRED_URL_SCHEME"])'],
        cwd=str(ROOT), env=env, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == 'https'
