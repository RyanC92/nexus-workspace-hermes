"""Server-side session store: opaque tokens, logout and revocation.

Pins the Task 3 review focus: replaying a logged-out (or otherwise revoked)
session cookie must not reach the workspace. The Flask cookie only carries an
opaque session id; the authoritative record lives in the `sessions` table as a
SHA-256 hash, never as the plaintext token.
"""
import hashlib
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

# Configure the app before importing it, mirroring tests/test_inventory.py.
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-sessions-tests-')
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

import pytest  # noqa: E402
import pyotp  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402
from flask import g  # noqa: E402

from app.main import (  # noqa: E402
    ServerSession,
    User,
    app as flask_app,
    db,
    limiter,
)
from app.sessions import (  # noqa: E402
    create_server_session,
    lookup_session,
    revoke_user_sessions,
)

PASSWORD = 'correct horse battery staple'
_hasher = PasswordHasher()


@pytest.fixture()
def app_ctx():
    flask_app.config['RATELIMIT_ENABLED'] = False
    limiter.enabled = False  # read once at init; config alone is not enough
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
    user = User(email=email, password_hash=_hasher.hash(PASSWORD), role=role, active=True)
    db.session.add(user)
    db.session.commit()
    return user.id


def csrf_token(client, path='/'):
    # The fixture keeps one app context for the whole test, so Flask-WTF's
    # per-app-context g cache must be dropped after session.clear().
    g.pop('csrf_token', None)
    response = client.get(path)
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match, 'page %s must expose a CSRF token' % path
    return match.group(1).decode()


def login_password(client, email):
    token = csrf_token(client, '/login')
    response = client.post('/login', data={'email': email, 'password': PASSWORD,
                                           'csrf_token': token})
    assert response.status_code == 302, response.data
    return response


def enroll(client, email):
    """Drive password + first TOTP verification; returns the plaintext seed."""
    login_password(client, email)
    page = client.get('/mfa')
    match = re.search(rb'<code>([A-Z2-7]{16,})</code>', page.data)
    assert match, 'first enrollment must show the provisioning secret once'
    secret = match.group(1).decode()
    token = csrf_token(client, '/mfa')
    response = client.post('/mfa', data={'code': pyotp.TOTP(secret).now(),
                                         'csrf_token': token})
    assert response.status_code == 302, response.data
    return secret


def mfa_login(client, email, secret):
    login_password(client, email)
    token = csrf_token(client, '/mfa')
    response = client.post('/mfa', data={'code': pyotp.TOTP(secret).now(),
                                         'csrf_token': token})
    assert response.status_code == 302, response.data


def logout(client):
    token = csrf_token(client)
    response = client.post('/logout', headers={'X-CSRFToken': token})
    assert response.status_code == 302


def session_id(client):
    with client.session_transaction() as sess:
        return sess['sid']


def rows(uid):
    return db.session.query(ServerSession).filter_by(user_id=uid).all()


def test_logout_revokes_server_side(client):
    uid = make_user('logout@example.com')
    enroll(client, 'logout@example.com')
    sid = session_id(client)
    cookie = client.get_cookie('session')
    assert lookup_session(sid) is not None
    assert len(rows(uid)) == 1

    logout(client)

    assert lookup_session(sid) is None
    assert rows(uid) == []

    # Replaying the pre-logout cookie must not authenticate.
    replay = flask_app.test_client()
    replay.set_cookie('session', cookie.value)
    response = replay.get('/')
    assert response.status_code == 302
    assert '/login' in response.headers['Location']


def test_admin_revoke_kills_all_sessions(client):
    uid = make_user('revoke@example.com')
    secret = enroll(client, 'revoke@example.com')

    second = flask_app.test_client()
    mfa_login(second, 'revoke@example.com', secret)

    sid_a = session_id(client)
    sid_b = session_id(second)
    cookie_a = client.get_cookie('session')
    cookie_b = second.get_cookie('session')
    assert lookup_session(sid_a) is not None
    assert lookup_session(sid_b) is not None
    assert len(rows(uid)) == 2

    token = csrf_token(client)
    response = client.delete('/api/auth/sessions', headers={'X-CSRFToken': token})
    assert response.status_code == 200, response.data
    assert response.get_json() == {'ok': True, 'revoked': 2}
    assert lookup_session(sid_a) is None
    assert lookup_session(sid_b) is None
    assert rows(uid) == []

    for cookie in (cookie_a, cookie_b):
        replay = flask_app.test_client()
        replay.set_cookie('session', cookie.value)
        redirected = replay.get('/')
        assert redirected.status_code == 302
        assert '/login' in redirected.headers['Location']


def test_store_hashes_tokens_and_revoke_user_sessions(app_ctx):
    uid = make_user('store@example.com')

    token = create_server_session(uid)
    row = rows(uid)[0]
    assert row.token_hash == hashlib.sha256(token.encode()).hexdigest()
    assert token != row.token_hash
    assert token not in row.token_hash
    assert row.created_at is not None

    record = lookup_session(token)
    assert record is not None and record.user_id == uid
    assert lookup_session('not-a-real-token') is None

    create_server_session(uid)
    assert revoke_user_sessions(uid) == 2
    assert lookup_session(token) is None
    assert rows(uid) == []


@pytest.mark.parametrize('legacy_session', [{}, {'sv': 0}])
def test_legacy_cookie_revoked_by_version_bump(client, legacy_session):
    uid = make_user('legacy%s@example.com' % len(legacy_session))
    user = db.session.get(User, uid)
    user.totp_enabled = True  # isolate the epoch check from forced enrollment
    db.session.commit()

    # The 46 legacy fixtures authenticate with uid/mfa_verified (optionally a
    # Task-2 'sv' epoch the cookie carries) and no server-side record.
    with client.session_transaction() as sess:
        sess['uid'] = uid
        sess['mfa_verified'] = True
        sess.update(legacy_session)
        sess.permanent = True
    assert client.get('/').status_code == 200

    # Any reset/revoke bumps session_version. A missing 'sv' counts as epoch 0,
    # so a credential-less legacy cookie must die immediately, not in an hour.
    user = db.session.get(User, uid)
    user.session_version = 1
    db.session.commit()
    response = client.get('/')
    assert response.status_code == 302
    assert '/login' in response.headers['Location']


def test_create_prunes_this_users_expired_rows(app_ctx):
    uid = make_user('prune@example.com')
    stale = create_server_session(uid)
    row = rows(uid)[0]
    row.created_at = datetime.now(timezone.utc) - timedelta(hours=2)
    db.session.commit()

    fresh = create_server_session(uid)
    remaining = rows(uid)
    assert [item.token_hash for item in remaining] == [
        hashlib.sha256(fresh.encode()).hexdigest()]
    assert lookup_session(stale) is None


def test_cookie_user_must_match_session_record(client):
    make_user('owner@example.com')
    other = make_user('other@example.com')
    enroll(client, 'owner@example.com')
    owner_cookie = client.get_cookie('session')

    # A signed cookie may only authenticate the user its server record names.
    with client.session_transaction() as sess:
        sess['uid'] = other
    response = client.get('/')
    assert response.status_code == 302
    assert '/login' in response.headers['Location']

    # Clearing the mismatched cookie does not revoke the legitimate owner's.
    replay = flask_app.test_client()
    replay.set_cookie('session', owner_cookie.value)
    assert replay.get('/').status_code == 200
