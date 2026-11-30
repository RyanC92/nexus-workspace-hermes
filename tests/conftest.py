"""Suite-wide test configuration.

Merged from the P1 and P0 test harnesses:

* P1 supplies the app/client fixtures and the disposable database.
* P0 pins the egress allowlist the inventory/RBAC/TOTP fixtures need (they
  deliberately model an intranet fleet) and resets the process-global rate
  limit counters between tests, because the suite recreates the database and
  SQLite reuses user ids.

Set NEXUS_TEST_DATABASE_URL to a loopback *_test/*_parity database for
PostgreSQL parity; otherwise an isolated temporary SQLite file is used.
"""
import os
import tempfile
from urllib.parse import urlparse

import pytest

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
    _TEST_DIR = tempfile.mkdtemp(prefix='nexus-suite-tests-')
    os.environ['DATABASE_URL'] = 'sqlite:///' + os.path.join(_TEST_DIR, 'test.sqlite')

os.environ.setdefault('NEXUS_SECRET_KEY', 'test-only-secret')
os.environ.setdefault('NEXUS_TOTP_KEY',
                      'dhF4s-708CUD3US2Hs8aN2VSJzDkRJQOF6Epx9GLkNc=')
os.environ.setdefault('NEXUS_TOTP_KEK',
                      'dhF4s-708CUD3US2Hs8aN2VSJzDkRJQOF6Epx9GLkNc=')
os.environ['NEXUS_SECURE_COOKIES'] = '0'
os.environ.pop('NEXUS_ENV', None)
os.environ.pop('OIDC_ISSUER', None)
os.environ['RATELIMIT_STORAGE_URI'] = 'memory://'
os.environ.pop('TRUSTED_PROXIES', None)
os.environ.pop('NEXUS_TRUSTED_PROXY_HOPS', None)

# P0 egress fixtures: intranet fleet plus RFC 5737 documentation addresses.
os.environ.setdefault(
    'NEXUS_EGRESS_ALLOWLIST',
    ','.join([
        '10.0.0.0/8',
        '127.0.0.0/8',
        '::1',
        '192.0.2.0/24',
        '2001:db8::/32',
        'localhost',
        'prod-app-01.local',
        'h1.local',
        'RD-903-188',
    ]),
)


#: The exact strict-CSP header every deployment surface must emit. RDP, VNC
#: and the shared regression suite all compare the full header, so the literal
#: lives in one place instead of being copied three times.
EXPECTED_CSP = (
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "form-action 'self'; base-uri 'none'; object-src 'none'; "
    "frame-ancestors 'none'")


@pytest.fixture()
def expected_csp():
    """Return the approved strict-CSP header as one shared literal."""
    return EXPECTED_CSP


@pytest.fixture()
def strict_template():
    """Assert the strict-CSP host-page invariants in exactly one place.

    Task 7 finding 8: the RDP and VNC mount tests duplicated the same four
    checks. Both now call this helper, so a template regression cannot pass
    one suite and fail the other.
    """
    import re

    def assert_strict_template(page):
        # Every script tag carries a src; no inline script survives.
        assert not re.search(r'<script(?![^>]*\bsrc=)', page, re.I)
        assert '<style' not in page.lower()
        assert not re.search(r'\sstyle=', page, re.I)
        assert not re.search(r'\son[a-z]+=', page, re.I)

    return assert_strict_template


@pytest.fixture(autouse=True)
def _reset_rate_limit_counters():
    """Clear process-global limiter counters around every test."""
    from app.main import limiter

    limiter.reset()
    yield
    limiter.reset()


@pytest.fixture(autouse=True)
def _session_slot_store(monkeypatch):
    """Give every test a fresh shared session-slot store double.

    The suite runs with RATELIMIT_STORAGE_URI=memory://, which the gateway
    deliberately refuses (a single-process counter cannot enforce a per-user
    cap across workers). The double keeps the real INCR/DECR gate testable
    without a Redis server; tests that need a different store patch over it.
    """
    from remote_support import FakeRedis

    import app.remote_gateway as gateway

    store = FakeRedis()
    monkeypatch.setattr(gateway, '_session_store', lambda: store)
    return store


@pytest.fixture()
def app():
    """Import the app with the disposable database and apply the migrations."""
    from app.main import app as flask_app
    from app.main import db

    flask_app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    # Branch fixtures may have dropped every table between tests, so apply
    # Alembic each time; this also keeps alembic_version present for tests
    # that assert the schema is migration-owned.
    result = flask_app.test_cli_runner().invoke(args=['db', 'upgrade'])
    assert result.exit_code == 0, result.output
    with flask_app.app_context():
        db.create_all()
    yield flask_app


@pytest.fixture()
def client(app):
    return app.test_client()


#: The exact strict-CSP header every deployment surface emits while the native
#: remote viewer is off (the default). No wasm compilation token is granted.
EXPECTED_CSP_DISABLED = (
    "default-src 'self'; script-src 'self'; "
    "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
    "form-action 'self'")

#: The same header with the 'wasm-unsafe-eval' token the pinned IronRDP module
#: needs, granted only when NEXUS_NATIVE_REMOTE_ENABLED opts in.
EXPECTED_CSP_ENABLED = (
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; "
    "form-action 'self'")


@pytest.fixture()
def expected_csp_disabled():
    """The strict header for the flag-off (default) deployment shape."""
    return EXPECTED_CSP_DISABLED


@pytest.fixture()
def expected_csp_enabled():
    """The header that grants the wasm token once the flag is on."""
    return EXPECTED_CSP_ENABLED


@pytest.fixture()
def expected_csp():
    """The full header for the current flag value, as one shared literal.

    Viewer tests set NEXUS_NATIVE_REMOTE_ENABLED before issuing the request,
    so the expectation follows the same helper the after_request hook uses
    instead of pinning a single deployment shape.
    """
    from app.main import native_remote_enabled

    return EXPECTED_CSP_ENABLED if native_remote_enabled() else EXPECTED_CSP_DISABLED


@pytest.fixture()
def strict_template():
    """Assert the strict-CSP host-page invariants in exactly one place."""
    import re

    def assert_strict_template(page):
        # Every script tag carries a src; no inline script survives.
        assert not re.search(r'<script(?![^>]*\bsrc=)', page, re.I)
        assert '<style' not in page.lower()
        assert not re.search(r'\sstyle=', page, re.I)
        assert not re.search(r'\son[a-z]+=', page, re.I)

    return assert_strict_template
