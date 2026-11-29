"""Task 6: strict CSP (no inline script/style) and auditor-scoped audit read.

The workspace page used to ship one large inline <style> and <script> block and
the CSP allowed them with 'unsafe-inline'. Both now live in app/static bundles
so the policy can be tightened to 'self' only. GET /api/audit exposes the
server-side Audit rows to auditors, admins and owners, never to operators, and
returns only the non-sensitive columns.
"""
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode, urlparse

# Configure the app before importing it (same isolated-sqlite pattern as the
# other test modules; see tests/conftest.py for the shared allowlist).
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-csp-audit-tests-')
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

from app.authz import AUDIT_READER_ROLES  # noqa: E402
from app.main import Audit, User, app as flask_app, db  # noqa: E402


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


def logout(client):
    with client.session_transaction() as sess:
        sess.clear()


def login_role(client, role):
    """Create and sign in a fresh user of `role` (unique email per call)."""
    uid = make_user('%s-%d@example.com' % (role, db.session.query(User).count()), role=role)
    login(client, uid)
    return uid


def auditor_get(client, path):
    login_role(client, 'auditor')
    return client.get(path)


def operator_get(client, path):
    login_role(client, 'operator')
    return client.get(path)


# --- strict CSP -----------------------------------------------------------

def test_csp_has_no_unsafe_inline(client):
    login(client, make_user('alice@example.com'))
    response = client.get('/')
    assert response.status_code == 200
    csp = response.headers['Content-Security-Policy']
    assert "'unsafe-inline'" not in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "default-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "frame-ancestors 'none'" in csp


def test_csp_is_strict_when_native_remote_is_unset(
        client, monkeypatch, expected_csp_disabled):
    """The default deployment grants no wasm compilation token."""
    monkeypatch.delenv('NEXUS_NATIVE_REMOTE_ENABLED', raising=False)
    for path in ('/healthz', '/login'):
        csp = client.get(path).headers['Content-Security-Policy']
        assert csp == expected_csp_disabled
        assert "script-src 'self';" in csp
        assert "'wasm-unsafe-eval'" not in csp
        assert "'unsafe-eval'" not in csp


def test_csp_is_strict_when_native_remote_is_explicitly_off(
        client, monkeypatch, expected_csp_disabled):
    """An explicit falsy flag value keeps the same strict header."""
    for value in ('0', 'false', 'no', 'off', ''):
        monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', value)
        csp = client.get('/healthz').headers['Content-Security-Policy']
        assert csp == expected_csp_disabled
        assert "'wasm-unsafe-eval'" not in csp


def test_workspace_page_csp_is_strict_when_native_remote_is_off(
        client, monkeypatch, expected_csp_disabled):
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '0')
    login(client, make_user('csp-off@example.com'))
    csp = client.get('/').headers['Content-Security-Policy']
    assert csp == expected_csp_disabled
    assert "'wasm-unsafe-eval'" not in csp
    assert "'unsafe-inline'" not in csp


def test_csp_adds_wasm_only_when_native_remote_is_on(
        client, monkeypatch, expected_csp_enabled):
    monkeypatch.setenv('NEXUS_NATIVE_REMOTE_ENABLED', '1')
    csp = client.get('/healthz').headers['Content-Security-Policy']
    assert csp == expected_csp_enabled
    assert "script-src 'self' 'wasm-unsafe-eval';" in csp
    assert "'unsafe-inline'" not in csp
    assert "'unsafe-eval'" not in csp


def test_csp_has_no_unsafe_inline_on_auth_and_error_pages(client):
    for path, expected in (('/login', 200), ('/does-not-exist', 404)):
        response = client.get(path)
        assert response.status_code == expected
        csp = response.headers['Content-Security-Policy']
        assert "'unsafe-inline'" not in csp
        assert "script-src 'self'" in csp


def test_templates_have_no_inline_script_or_style(client):
    login(client, make_user('alice@example.com'))
    page = client.get('/').data.decode()
    # No inline <script> (one without src) and no <style> blocks or attributes.
    assert not re.search(r'<script(?![^>]*\bsrc=)', page, re.I)
    assert '<style' not in page.lower()
    assert not re.search(r'\sstyle=', page, re.I)
    assert not re.search(r'\son[a-z]+=', page, re.I)
    # The external bundles the workspace actually loads are referenced from the
    # page (the legacy app.css/app.js demo bundle is no longer shipped to it).
    assert '/static/css/workspace.css' in page
    assert '/static/js/workspace.js' in page


def test_auth_page_uses_external_stylesheet(client):
    page = client.get('/login').data.decode()
    assert '<style' not in page.lower()
    assert not re.search(r'\sstyle=', page, re.I)
    assert '/static/auth.css' in page


def test_static_bundles_are_served(client):
    css = client.get('/static/app.css')
    assert css.status_code == 200
    assert 'text/css' in css.headers['Content-Type']
    assert b'unsafe-inline' not in css.data

    js = client.get('/static/app.js')
    assert js.status_code == 200
    assert 'javascript' in js.headers['Content-Type']
    source = js.data.decode()
    # Stage 1 CSRF contract still lives in the moved helper, verbatim.
    assert 'async function api(path,options={})' in source
    assert "'X-CSRFToken':CSRF_TOKEN" in source
    assert "if((opts.method||'GET')!=='GET')" in source


# --- audit read API -------------------------------------------------------

def seed_audit(uid, event, when, meta_json=None):
    row = Audit(event=event, user_id=uid, timestamp=when, meta_json=meta_json)
    db.session.add(row)
    db.session.commit()
    return row


def test_audit_api_scoped(client):
    assert auditor_get(client, '/api/audit').status_code == 200

    # P1 rule: every authenticated user reads their own events; operators do
    # not see anyone else's trail (verified below), and audit:read roles see
    # the whole workspace.
    login_role(client, 'admin')
    assert client.get('/api/audit').status_code == 200

    anonymous = flask_app.test_client().get('/api/audit')
    assert anonymous.status_code == 401
    assert anonymous.get_json()['error'] == 'authentication required'


def test_operator_audit_scope_is_own_rows_only(client):
    alice = make_user('alice-scope@example.com', role='operator')
    bob = make_user('bob-scope@example.com', role='operator')
    base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    db.session.add_all([
        Audit(event='alice_event', user_id=alice, timestamp=base),
        Audit(event='bob_event', user_id=bob, timestamp=base + timedelta(minutes=1)),
    ])
    db.session.commit()

    login(client, alice)
    payload = client.get('/api/audit').get_json()
    events = payload['events']
    assert events
    assert all(row['user_id'] == alice for row in events)
    assert {row['event'] for row in events} == {'alice_event'}


def test_audit_api_returns_safe_fields_only(client):
    uid = make_user('alice@example.com')
    seed_audit(uid, 'device_created', datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
               meta_json='{"host": "10.0.0.5", "email": "alice@example.com"}')

    response = auditor_get(client, '/api/audit')
    assert response.status_code == 200
    payload = response.get_json()['events']
    assert len(payload) == 1
    assert {'id', 'event', 'user_id', 'timestamp'} == set(payload[0])
    assert payload[0]['event'] == 'device_created'
    assert payload[0]['user_id'] == uid
    # No metadata, correlation id, email, host or credential is exposed.
    body = response.data.decode()
    for secret in ('10.0.0.5', 'alice@example.com', 'meta_json', 'correlation_id'):
        assert secret not in body


def test_audit_api_orders_newest_first(client):
    uid = make_user('alice@example.com')
    base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    seed_audit(uid, 'old_event', base)
    seed_audit(uid, 'new_event', base + timedelta(hours=1))

    payload = auditor_get(client, '/api/audit').get_json()['events']
    assert [row['event'] for row in payload] == ['new_event', 'old_event']
    assert payload[0]['timestamp'].startswith('2026-01-01T13:00:00')


def test_audit_api_rejects_invalid_pagination(client):
    login_role(client, 'auditor')
    for bad in ('0', '-1', 'abc', '1.5', '201'):
        response = client.get('/api/audit?' + urlencode({'limit': bad}))
        assert response.status_code == 400, bad
        assert 'error' in response.get_json()
    assert client.get('/api/audit?limit=200').status_code == 200
    assert client.get('/api/audit?offset=-1').status_code == 400
    assert client.get('/api/audit?offset=abc').status_code == 400


def test_audit_api_limit_pages_with_metadata(client):
    uid = make_user('alice@example.com')
    base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    for index in range(5):
        seed_audit(uid, 'event_%d' % index, base + timedelta(minutes=index))

    first = auditor_get(client, '/api/audit?' + urlencode({'limit': 2}))
    assert first.status_code == 200
    first_payload = first.get_json()
    assert [row['event'] for row in first_payload['events']] == ['event_4', 'event_3']
    assert first_payload['pagination'] == {
        'limit': 2, 'offset': 0, 'count': 2, 'has_more': True}

    rest = auditor_get(client, '/api/audit?' + urlencode({'limit': 10, 'offset': 2}))
    rest_payload = rest.get_json()
    assert [row['event'] for row in rest_payload['events']] == [
        'event_2', 'event_1', 'event_0']
    assert rest_payload['pagination']['has_more'] is False


def test_audit_api_default_page_is_bounded(client):
    uid = make_user('alice@example.com')
    base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    db.session.bulk_insert_mappings(Audit, [
        {'event': 'bulk_%d' % index, 'user_id': uid,
         'timestamp': base + timedelta(seconds=index)}
        for index in range(205)])
    db.session.commit()

    response = auditor_get(client, '/api/audit')
    payload = response.get_json()
    assert len(payload['events']) == 50
    assert payload['pagination']['has_more'] is True


def test_audit_api_allows_directly_provisioned_owner(client):
    # The CLI only creates admin/operator/auditor, but the role set accepts an
    # owner provisioned directly.
    login(client, make_user('owner@example.com', role='owner'))
    assert client.get('/api/audit').status_code == 200


def test_audit_reader_roles_are_single_sourced():
    # app/main.py imports this instead of redefining its own set.
    assert AUDIT_READER_ROLES == frozenset({'auditor', 'admin', 'owner'})


def test_audit_timestamp_is_not_nullable():
    column = Audit.__table__.c.timestamp
    assert column.nullable is False
    assert column.default is not None
