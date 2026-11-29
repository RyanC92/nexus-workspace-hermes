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


@pytest.fixture(autouse=True)
def _reset_rate_limit_counters():
    """Clear process-global limiter counters around every test."""
    from app.main import limiter

    limiter.reset()
    yield
    limiter.reset()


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
