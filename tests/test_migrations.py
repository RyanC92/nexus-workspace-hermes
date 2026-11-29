"""Task 7 gates: Alembic baseline, deterministic lockfile, CI and deploy wiring.

The application no longer creates its schema at import. Alembic owns it:
'flask db upgrade head' must reproduce the SQLAlchemy models on a fresh
database, and it must also adopt a database created by the old
'db.create_all()' path (add the columns introduced during Tasks 2/3/5,
backfill NULL audit timestamps, then enforce NOT NULL).

These tests drive 'flask db' as a subprocess against disposable SQLite files
so they never touch the app's configured test database.
"""
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy import create_engine, inspect

# Configure the app before importing it (same isolated-sqlite pattern as the
# other test modules; metadata inspection does not connect to this database).
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-migrations-tests-')
os.environ.setdefault('DATABASE_URL',
                      'sqlite:///' + os.path.join(_TEST_DIR, 'metadata.sqlite'))
os.environ.setdefault('NEXUS_SECRET_KEY', 'test-secret-key-not-for-production')
os.environ.setdefault('NEXUS_SECURE_COOKIES', '0')
os.environ.pop('OIDC_ISSUER', None)

from app.main import db as app_db  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
HEAD_REVISION = '0003'
APP_TABLES = {
    'user', 'audit', 'recovery_code', 'device', 'group',
    'group_member', 'group_device', 'sessions', 'app_setting',
}
# Set to a disposable PostgreSQL database to also run the migration parity
# test (the full-suite parity URL is not reused: this test drops the schema).
PG_MIGRATION_URL = os.environ.get('NEXUS_MIGRATION_DATABASE_URL', '').strip()

_TYPE_ALIASES = {
    'STRING': 'String', 'VARCHAR': 'String', 'NVARCHAR': 'String',
    'CHAR': 'String',
    'TEXT': 'Text', 'CLOB': 'Text',
    'INTEGER': 'Integer', 'INT': 'Integer', 'BIGINT': 'BigInteger',
    'BOOLEAN': 'Boolean', 'BOOL': 'Boolean',
    'DATETIME': 'DateTime', 'TIMESTAMP': 'DateTime',
    'LARGEBINARY': 'LargeBinary', 'BLOB': 'LargeBinary', 'BYTEA': 'LargeBinary',
}


def _type_shape(column_type):
    name = type(column_type).__name__.upper()
    return (_TYPE_ALIASES.get(name, name),
            getattr(column_type, 'length', None),
            # DateTime(timezone=True) must stay timezone-aware on PostgreSQL.
            getattr(column_type, 'timezone', None))


def _migration_env(database_url):
    env = os.environ.copy()
    env.update({
        'DATABASE_URL': database_url,
        'NEXUS_SECRET_KEY': 'test-secret-key-not-for-production',
        'NEXUS_SECURE_COOKIES': '0',
        'NEXUS_EGRESS_ALLOWLIST': '',
        'RATELIMIT_STORAGE_URI': 'memory://',
    })
    env.pop('NEXUS_ENV', None)
    env.pop('OIDC_ISSUER', None)
    return env


def _flask(database_url, *args):
    return subprocess.run(
        [sys.executable, '-m', 'flask', '--app', 'app.main', *args],
        cwd=str(ROOT), env=_migration_env(database_url),
        capture_output=True, text=True, timeout=180)


def _sqlite_url(tmp_path, name):
    return 'sqlite:///' + str(tmp_path / (name + '.sqlite'))


def _reset_database(database_url):
    engine = create_engine(database_url)
    metadata = sa.MetaData()
    metadata.reflect(bind=engine)
    metadata.drop_all(bind=engine)
    with engine.begin() as connection:
        connection.execute(sa.text('DROP TABLE IF EXISTS alembic_version'))
    engine.dispose()


def _assert_schema_parity(database_url):
    engine = create_engine(database_url)
    inspector = inspect(engine)
    # SQLite has no timezone-aware datetime storage; PostgreSQL does, and the
    # legacy-adoption test pins it explicitly.
    compare_timezone = engine.dialect.name == 'postgresql'
    tables = set(inspector.get_table_names())
    assert APP_TABLES <= tables, sorted(APP_TABLES - tables)

    for name in APP_TABLES:
        model = app_db.metadata.tables[name]
        db_columns = {column['name']: column
                      for column in inspector.get_columns(name)}
        assert set(db_columns) == set(model.columns.keys()), name

        for column in model.columns:
            actual = db_columns[column.name]
            assert actual['nullable'] == column.nullable, (name, column.name)
            actual_shape = _type_shape(actual['type'])
            model_shape = _type_shape(column.type)
            assert actual_shape[:2] == model_shape[:2], (
                name, column.name, actual['type'], column.type)
            if compare_timezone:
                assert actual_shape[2] == model_shape[2], (
                    name, column.name, actual['type'], column.type)

        primary_key = set(inspector.get_pk_constraint(name)['constrained_columns'])
        assert primary_key == {column.name for column in model.primary_key.columns}, name

        model_unique = {
            tuple(sorted(constraint.columns.keys()))
            for constraint in model.constraints
            if isinstance(constraint, sa.UniqueConstraint)
        }
        db_unique = {
            tuple(sorted(constraint['column_names']))
            for constraint in inspector.get_unique_constraints(name)
        }
        assert model_unique <= db_unique, (name, model_unique - db_unique)

        model_indexes = {
            (tuple(index.columns.keys()), bool(index.unique))
            for index in model.indexes
        }
        db_indexes = {
            (tuple(index['column_names']), bool(index['unique']))
            for index in inspector.get_indexes(name)
        }
        assert model_indexes <= db_indexes, (name, model_indexes - db_indexes)

        model_foreign_keys = {
            ((fk.parent.name,), fk.column.table.name, (fk.column.name,))
            for fk in model.foreign_keys
        }
        db_foreign_keys = {
            (tuple(fk['constrained_columns']), fk['referred_table'],
             tuple(fk['referred_columns']))
            for fk in inspector.get_foreign_keys(name)
        }
        assert model_foreign_keys == db_foreign_keys, name

    engine.dispose()


def test_migrations_layout_exists():
    assert (ROOT / 'alembic.ini').is_file()
    assert (ROOT / 'migrations' / 'env.py').is_file()
    version = ROOT / 'migrations' / 'versions' / '0001_baseline.py'
    assert version.is_file()
    assert 'revision = ' in version.read_text()
    lifecycle = ROOT / 'migrations' / 'versions' / '0002_lifecycle.py'
    assert lifecycle.is_file()
    text = lifecycle.read_text()
    assert "revision = '0002_lifecycle'" in text
    assert "down_revision = '0001_baseline'" in text


def test_migrate_from_scratch_equals_schema(tmp_path):
    database_url = _sqlite_url(tmp_path, 'migrated')
    result = _flask(database_url, 'db', 'upgrade', 'head')
    assert result.returncode == 0, result.stderr

    with sqlite3.connect(tmp_path / 'migrated.sqlite') as connection:
        version = connection.execute(
            'SELECT version_num FROM alembic_version').fetchall()
    assert version == [(HEAD_REVISION,)]

    _assert_schema_parity(database_url)


def test_upgrade_is_idempotent(tmp_path):
    """The entrypoint may upgrade on every boot, even when already at head."""
    database_url = _sqlite_url(tmp_path, 'idempotent')
    first = _flask(database_url, 'db', 'upgrade', 'head')
    assert first.returncode == 0, first.stderr
    second = _flask(database_url, 'db', 'upgrade', 'head')
    assert second.returncode == 0, second.stderr
    _assert_schema_parity(database_url)


def test_app_setting_migration_roundtrip(tmp_path):
    """0003 creates app_setting; downgrading to 0002 removes it again."""
    database_url = _sqlite_url(tmp_path, 'app-setting')
    assert _flask(database_url, 'db', 'upgrade', 'head').returncode == 0

    engine = create_engine(database_url)
    inspector = inspect(engine)
    assert 'app_setting' in inspector.get_table_names()
    columns = {column['name']: column
               for column in inspector.get_columns('app_setting')}
    assert set(columns) == {'key', 'value', 'updated_at', 'updated_by'}
    assert columns['value']['nullable'] is False
    assert columns['updated_at']['nullable'] is True
    assert columns['updated_by']['nullable'] is True
    primary_key = inspector.get_pk_constraint('app_setting')
    assert primary_key['constrained_columns'] == ['key']
    engine.dispose()

    downgraded = _flask(database_url, 'db', 'downgrade', '0002_lifecycle')
    assert downgraded.returncode == 0, downgraded.stderr
    engine = create_engine(database_url)
    remaining = set(inspect(engine).get_table_names())
    engine.dispose()
    assert 'app_setting' not in remaining
    with sqlite3.connect(tmp_path / 'app-setting.sqlite') as connection:
        assert connection.execute(
            'SELECT version_num FROM alembic_version').fetchall() == [
                ('0002_lifecycle',)]

    assert _flask(database_url, 'db', 'upgrade', 'head').returncode == 0

    """A pre-Alembic database gets the Task 2/3/5 columns and the audit fixes."""
    db_path = tmp_path / 'legacy.sqlite'
    with sqlite3.connect(db_path) as connection:
        connection.executescript("""
            CREATE TABLE user (
                id INTEGER NOT NULL PRIMARY KEY,
                email VARCHAR(255) NOT NULL UNIQUE,
                password_hash TEXT,
                role VARCHAR(30) NOT NULL,
                totp_enabled BOOLEAN NOT NULL,
                totp_secret VARCHAR(64),
                active BOOLEAN NOT NULL
            );
            CREATE TABLE audit (
                id INTEGER NOT NULL PRIMARY KEY,
                user_id INTEGER,
                event VARCHAR(80) NOT NULL,
                timestamp DATETIME
            );
            INSERT INTO user
                (email, password_hash, role, totp_enabled, active)
                VALUES ('legacy@example.com', NULL, 'operator', 0, 1);
            INSERT INTO user
                (email, password_hash, role, totp_enabled, totp_secret, active)
                VALUES ('adopted@example.com', NULL, 'operator', 1,
                        'JBSWY3DPEHPK3PXP', 1);
            INSERT INTO audit (user_id, event, timestamp)
                VALUES (1, 'legacy_event', NULL);
        """)

    result = _flask('sqlite:///' + str(db_path), 'db', 'upgrade', 'head')
    assert result.returncode == 0, result.stderr

    engine = create_engine('sqlite:///' + str(db_path))
    inspector = inspect(engine)
    audit_columns = {column['name']: column
                     for column in inspector.get_columns('audit')}
    assert {'correlation_id', 'meta_json'} <= set(audit_columns)
    assert audit_columns['timestamp']['nullable'] is False
    user_columns = {column['name'] for column in inspector.get_columns('user')}
    assert {'totp_envelope', 'totp_dek_wrapped', 'session_version',
            'oidc_subject', 'oidc_issuer', 'email_verified_at',
            'lifecycle_token_hash', 'lifecycle_token_expires'} <= user_columns
    # The reconciled P1 model keeps a legacy totp_secret column (Fernet
    # ciphertext) alongside the P0 envelope, so adoption preserves it.
    assert 'totp_secret' in user_columns
    assert 'validated_addresses' in {
        column['name'] for column in inspector.get_columns('device')}
    engine.dispose()

    with sqlite3.connect(db_path) as connection:
        timestamp = connection.execute(
            'SELECT timestamp FROM audit WHERE event = ?', ('legacy_event',)).fetchone()[0]
        assert timestamp is not None
        session_version = connection.execute(
            'SELECT session_version FROM user WHERE email = ?',
            ('legacy@example.com',)).fetchone()[0]
        assert session_version == 0
        # Adoption drops the plaintext seed but cannot re-encrypt it: the
        # account stays enabled with no envelope, which the login gate must
        # treat as admin-recovery-only (never auto-enroll).
        adopted = connection.execute(
            'SELECT totp_enabled, totp_envelope FROM user WHERE email = ?',
            ('adopted@example.com',)).fetchone()
        assert adopted == (1, None)
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                'INSERT INTO audit (user_id, event, timestamp) VALUES (1, ?, NULL)',
                ('still_nullable',))


def test_downgrade_base_removes_application_tables(tmp_path):
    database_url = _sqlite_url(tmp_path, 'downgrade')
    assert _flask(database_url, 'db', 'upgrade', 'head').returncode == 0
    result = _flask(database_url, 'db', 'downgrade', 'base')
    assert result.returncode == 0, result.stderr

    engine = create_engine(database_url)
    remaining = set(inspect(engine).get_table_names())
    engine.dispose()
    assert not (APP_TABLES & remaining), sorted(APP_TABLES & remaining)


def test_standalone_alembic_cli_upgrades(tmp_path):
    """The root alembic.ini works without Flask-Migrate's CLI wrapper too."""
    database_url = _sqlite_url(tmp_path, 'standalone')
    result = subprocess.run(
        [sys.executable, '-m', 'alembic', '-c', 'alembic.ini', 'upgrade', 'head'],
        cwd=str(ROOT), env=_migration_env(database_url),
        capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr
    _assert_schema_parity(database_url)


@pytest.mark.skipif(
    not PG_MIGRATION_URL,
    reason='set NEXUS_MIGRATION_DATABASE_URL to a disposable PostgreSQL database')
def test_postgres_migration_roundtrip():
    _reset_database(PG_MIGRATION_URL)
    upgraded = _flask(PG_MIGRATION_URL, 'db', 'upgrade', 'head')
    assert upgraded.returncode == 0, upgraded.stderr
    _assert_schema_parity(PG_MIGRATION_URL)

    downgraded = _flask(PG_MIGRATION_URL, 'db', 'downgrade', 'base')
    assert downgraded.returncode == 0, downgraded.stderr
    engine = create_engine(PG_MIGRATION_URL)
    remaining = set(inspect(engine).get_table_names())
    engine.dispose()
    assert not (APP_TABLES & remaining), sorted(APP_TABLES & remaining)


@pytest.mark.skipif(
    not PG_MIGRATION_URL,
    reason='set NEXUS_MIGRATION_DATABASE_URL to a disposable PostgreSQL database')
def test_postgres_legacy_adoption():
    """A pre-Alembic PostgreSQL volume is adopted, not rejected."""
    _reset_database(PG_MIGRATION_URL)
    engine = create_engine(PG_MIGRATION_URL)
    with engine.begin() as connection:
        connection.exec_driver_sql(
            'CREATE TABLE "user" ('
            'id SERIAL PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE, '
            'password_hash TEXT, role VARCHAR(30) NOT NULL, '
            'totp_enabled BOOLEAN NOT NULL, totp_secret VARCHAR(64), '
            'active BOOLEAN NOT NULL)')
        connection.exec_driver_sql(
            'CREATE TABLE audit ('
            'id SERIAL PRIMARY KEY, user_id INTEGER, '
            'event VARCHAR(80) NOT NULL, timestamp TIMESTAMP)')
        connection.exec_driver_sql(
            "INSERT INTO \"user\" (email, role, totp_enabled, totp_secret, active) "
            "VALUES ('legacy@example.com', 'operator', true, 'JBSWY3DPEHPK3PXP', true)")
        connection.exec_driver_sql(
            "INSERT INTO audit (user_id, event, timestamp) "
            "VALUES (1, 'legacy_event', NULL)")
    engine.dispose()

    upgraded = _flask(PG_MIGRATION_URL, 'db', 'upgrade', 'head')
    assert upgraded.returncode == 0, upgraded.stderr
    output = upgraded.stdout + upgraded.stderr
    # The reconciled P1 model keeps the legacy Fernet column, so adoption
    # logs and enforces only the audit timestamp fix.
    assert 'audit.timestamp' in output, output

    engine = create_engine(PG_MIGRATION_URL)
    inspector = inspect(engine)
    timestamp = next(column for column in inspector.get_columns('audit')
                     if column['name'] == 'timestamp')
    assert timestamp['nullable'] is False
    assert getattr(timestamp['type'], 'timezone', False) is True
    assert 'totp_secret' in {
        column['name'] for column in inspector.get_columns('user')}
    with engine.connect() as connection:
        backfilled = connection.execute(
            sa.text('SELECT "timestamp" FROM audit WHERE event = :event'),
            {'event': 'legacy_event'}).scalar_one()
        session_version = connection.execute(
            sa.text('SELECT session_version FROM "user" WHERE email = :email'),
            {'email': 'legacy@example.com'}).scalar_one()
        legacy_totp = connection.execute(
            sa.text('SELECT totp_enabled, totp_envelope FROM "user" '
                    'WHERE email = :email'),
            {'email': 'legacy@example.com'}).one()
    engine.dispose()
    assert backfilled is not None
    assert session_version == 0
    assert tuple(legacy_totp) == (True, None)


def _lockfile_entries(text):
    entries = {}
    current = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        requirement = re.match(
            r'^([A-Za-z0-9_.\-]+)(\[[^\]]+\])?==([^\\\s]+)\s*\\?$', line)
        if requirement and not raw_line.startswith((' ', '\t')):
            name = requirement.group(1).lower().replace('_', '-')
            current = name
            entries[name] = {'version': requirement.group(3), 'hashes': 0}
        elif current and line.startswith('--hash=sha256:'):
            entries[current]['hashes'] += 1
        elif not line:
            current = None
    return entries


def test_lockfile_pins_transitives_with_hashes():
    lock_path = ROOT / 'requirements.lock'
    assert lock_path.is_file()
    text = lock_path.read_text()
    assert 'autogenerated by pip-compile' in text.lower()
    entries = _lockfile_entries(text)
    assert len(entries) > len(_direct_requirements()), (
        'lockfile must pin transitive dependencies, not only direct ones')
    assert all(entry['hashes'] for entry in entries.values()), (
        'every locked package needs at least one sha256 hash')

    direct = _direct_requirements()
    for name, version in direct.items():
        assert name in entries, name
        assert entries[name]['version'] == version, (name, entries[name])


def _direct_requirements():
    direct = {}
    for raw_line in (ROOT / 'requirements.txt').read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        match = re.match(r'^([A-Za-z0-9_.\-]+)(\[[^\]]+\])?==([^\s]+)$', line)
        assert match, 'requirements.txt must pin every direct dependency: %r' % line
        direct[match.group(1).lower().replace('_', '-')] = match.group(3)
    return direct


def test_ci_workflow_covers_required_checks():
    workflow = (ROOT / '.github' / 'workflows' / 'ci.yml').read_text()
    for needle in (
            'postgres:17-alpine',       # production database parity
            'python -m pytest',         # unit/integration suite
            'bandit',                   # SAST
            'pip-audit',                # dependency vulnerabilities
            'trivy',                    # container image scan
            '--require-hashes',         # deterministic install
            'docker compose',           # deploy configuration check
            'flask db upgrade',         # migration deploy gate
            'permissions:'):            # least-privilege workflow token
        assert needle in workflow, needle

    # The deploy gate must assert the *current* head. It once pinned
    # 0001_baseline after 0002 had become head, so the job failed on a
    # correct schema. Keep this in lockstep with the migration files.
    assert "grep -q '%s (head)'" % HEAD_REVISION in workflow, (
        'deploy-check must assert the current Alembic head %s' % HEAD_REVISION)
    assert '| grep -qx %s' % HEAD_REVISION in workflow, (
        'deploy-check must assert alembic_version = %s' % HEAD_REVISION)
    assert '0001_baseline (head)' not in workflow, (
        '0001_baseline is no longer head; the deploy gate would fail')


def test_app_import_does_not_create_schema():
    source = (ROOT / 'app' / 'main.py').read_text()
    assert 'db.create_all()' not in source
    assert 'Migrate(app, db)' in source


def test_entrypoint_and_image_use_migrations_and_lockfile():
    entrypoint = (ROOT / 'entrypoint.sh').read_text()
    assert 'flask db upgrade head' in entrypoint
    assert 'exec "$@"' in entrypoint

    dockerfile = (ROOT / 'Dockerfile').read_text()
    assert 'requirements.lock' in dockerfile
    assert '--require-hashes' in dockerfile
    assert 'ENTRYPOINT' in dockerfile
    assert '"--workers", "2"' in dockerfile or '--workers 2' in dockerfile
    assert 'EXPOSE 8080' in dockerfile

    compose = (ROOT / 'compose.yaml').read_text()
    assert 'postgres:17-alpine' in compose
    assert '127.0.0.1:8080:8080' in compose
    # The IdP policy is on by default in the deployed composition too.
    assert 'OIDC_REQUIRE_VERIFIED_EMAIL: ${OIDC_REQUIRE_VERIFIED_EMAIL:-1}' in compose
