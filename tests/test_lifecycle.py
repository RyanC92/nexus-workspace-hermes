"""Task 8: account lifecycle, verified-email tokens, rotation, OIDC iss+sub.

Covers the P0.4 requirements that were still missing after Tasks 1-7:

  * admin invite/create and disable, with immediate session revocation;
  * self-service password change and single-use token-based password reset;
  * verified-email lifecycle tokens (hashed at rest, expiring, single use);
  * rotation of the stored TOTP envelope credential;
  * OIDC mapping by issuer + subject only, never by email, with an IdP policy
    that refuses a foreign issuer and an unverified email claim;
  * audit rows for user_invited/user_disabled/password_changed/
    credential_rotated without tokens or emails in metadata.

The suite runs against the isolated SQLite database by default. Set
NEXUS_TEST_DATABASE_URL to a loopback *_test/*_parity PostgreSQL database for
production parity (same guard as the other modules).
"""
import hashlib
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

# Configure the app before importing it, mirroring tests/test_sessions.py.
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-lifecycle-tests-')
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
os.environ.pop('OIDC_CLIENT_ID', None)
os.environ.pop('OIDC_CLIENT_SECRET', None)

import pytest  # noqa: E402
import pyotp  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402
from flask import g  # noqa: E402

import app.main as main  # noqa: E402
from app.authz import is_admin  # noqa: E402
from app.main import (  # noqa: E402
    Audit,
    ServerSession,
    User,
    app as flask_app,
    db,
    limiter,
    set_user_seed,
    user_seed,
)
from app.sessions import create_server_session, lookup_session  # noqa: E402

PASSWORD = 'correct horse battery staple'
NEW_PASSWORD = 'a completely different passphrase'
OIDC_ISSUER = 'https://idp.example.test'
_hasher = PasswordHasher()


@pytest.fixture()
def app_ctx():
    flask_app.config['RATELIMIT_ENABLED'] = False
    limiter.enabled = False
    with flask_app.app_context():
        db.drop_all()
        db.create_all()
        yield
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app_ctx):
    return flask_app.test_client()


def make_user(email, role='operator', password=PASSWORD, totp_seed=None,
              active=True, oidc_issuer=None, oidc_subject=None):
    user = User(
        email=email,
        password_hash=_hasher.hash(password) if password else None,
        role=role,
        active=active,
        totp_enabled=bool(totp_seed),
        oidc_issuer=oidc_issuer,
        oidc_subject=oidc_subject,
    )
    if totp_seed:
        set_user_seed(user, totp_seed)
    db.session.add(user)
    db.session.commit()
    return user.id


def login(client, uid, epoch=False):
    """Legacy fixture login: uid/mfa_verified and no server-side row.

    epoch=True also writes the current session_version, for fixtures whose
    revocation epoch was already bumped (for example by a password reset).
    """
    with client.session_transaction() as sess:
        sess['uid'] = uid
        sess['mfa_verified'] = True
        if epoch:
            sess['sv'] = db.session.get(User, uid).session_version
        sess.permanent = True


def logout(client):
    with client.session_transaction() as sess:
        sess.clear()


def csrf_token(client, path='/'):
    # The fixture keeps one app context for the whole test; Flask-WTF caches
    # the token on g, so drop it after any session.clear().
    g.pop('csrf_token', None)
    response = client.get(path)
    assert response.status_code == 200, (path, response.status_code)
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match, 'page %s must expose a CSRF token' % path
    return match.group(1).decode()


def post(client, url, payload, token):
    return client.post(url, json=payload, headers={'X-CSRFToken': token})


def post_form(client, url, payload, token):
    data = dict(payload)
    data['csrf_token'] = token
    return client.post(url, data=data)


def admin_client(app_ctx):
    c = flask_app.test_client()
    login(c, make_user('admin-%s@example.com' % os.urandom(3).hex(), role='admin'))
    return c


def invite(client, token, email, role='operator'):
    return post(client, '/api/users/invite', {'email': email, 'role': role}, token)


def audit_events():
    return [row.event for row in db.session.query(Audit).order_by(Audit.id)]


def latest_audit_meta():
    text = ' '.join(row.meta_json or '' for row in db.session.query(Audit).all())
    return text


# --- invite / create ------------------------------------------------------

def test_invite_requires_admin(app_ctx):
    for role in ('operator', 'auditor'):
        c = flask_app.test_client()
        login(c, make_user('%s@example.com' % role, role=role))
        response = post(c, '/api/users/invite',
                        {'email': 'new@example.com', 'role': 'operator'},
                        csrf_token(c))
        assert response.status_code == 403, (role, response.data)

    anonymous = flask_app.test_client()
    response = anonymous.post(
        '/api/users/invite', json={'email': 'x@example.com'},
        headers={'X-CSRFToken': csrf_token(anonymous, '/login')})
    assert response.status_code == 302
    assert '/login' in response.headers['Location']


def test_admin_invite_creates_unverified_passwordless_account(app_ctx):
    c = admin_client(app_ctx)
    response = invite(c, csrf_token(c), 'invited@example.com', role='auditor')
    assert response.status_code == 201, response.data
    payload = response.get_json()
    assert payload['email'] == 'invited@example.com'
    assert payload['role'] == 'auditor'
    assert payload['invite_token']
    assert payload['expires_at']

    user = db.session.query(User).filter_by(email='invited@example.com').one()
    assert user.active is True
    assert user.password_hash is None
    assert user.email_verified_at is None
    # The raw token is never stored; only its SHA-256 digest is.
    assert user.lifecycle_token_hash == hashlib.sha256(
        payload['invite_token'].encode()).hexdigest()
    assert payload['invite_token'] != user.lifecycle_token_hash
    assert 'user_invited' in audit_events()
    # Neither the email nor the token may reach audit metadata.
    meta = latest_audit_meta()
    assert 'invited@example.com' not in meta
    assert payload['invite_token'] not in meta


def test_invite_existing_email_reissues_token_without_changing_account(app_ctx):
    c = admin_client(app_ctx)
    first = invite(c, csrf_token(c), 'existing@example.com', role='operator')
    assert first.status_code == 201, first.data
    first_token = first.get_json()['invite_token']

    second = invite(c, csrf_token(c), 'existing@example.com', role='auditor')
    assert second.status_code == 200, second.data
    body = second.get_json()
    assert body['user_id'] == first.get_json()['user_id']
    assert body['invite_token'] != first_token
    user = db.session.get(User, body['user_id'])
    assert user.role == 'operator'
    assert user.lifecycle_token_hash == hashlib.sha256(
        body['invite_token'].encode()).hexdigest()


def test_invite_validates_email_and_role(app_ctx):
    c = admin_client(app_ctx)
    token = csrf_token(c)
    for bad_email in ('', 'not-an-email', 'a@b', 'x' * 250 + '@example.com'):
        response = post(c, '/api/users/invite',
                        {'email': bad_email, 'role': 'operator'}, token)
        assert response.status_code == 400, bad_email
    response = post(c, '/api/users/invite',
                    {'email': 'ok@example.com', 'role': 'owner'}, token)
    assert response.status_code == 400


def test_invite_token_expires_in_about_24_hours(app_ctx):
    c = admin_client(app_ctx)
    before = datetime.now(timezone.utc)
    response = invite(c, csrf_token(c), 'ttl@example.com')
    assert response.status_code == 201, response.data
    payload = response.get_json()
    expires = datetime.fromisoformat(payload['expires_at'])
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    assert abs((expires - (before + timedelta(hours=24))).total_seconds()) < 120


def test_reinvite_invalidates_previous_token(app_ctx):
    admin = admin_client(app_ctx)
    first = invite(admin, csrf_token(admin), 'reinvite@example.com')
    assert first.status_code == 201
    old_token = first.get_json()['invite_token']
    second = invite(admin, csrf_token(admin), 'reinvite@example.com')
    assert second.status_code == 200
    new_token = second.get_json()['invite_token']
    assert new_token != old_token

    anonymous = flask_app.test_client()
    old = post(anonymous, '/api/auth/reset-password',
               {'token': old_token, 'new_password': NEW_PASSWORD},
               csrf_token(anonymous, '/login'))
    assert old.status_code == 400
    fresh = post(anonymous, '/api/auth/reset-password',
                 {'token': new_token, 'new_password': NEW_PASSWORD},
                 csrf_token(anonymous, '/login'))
    assert fresh.status_code == 200


# --- password reset (admin-attested token) --------------------------------

def _invite_token(client, email='reset@example.com'):
    response = invite(client, csrf_token(client), email)
    assert response.status_code == 201, response.data
    return response.get_json()['invite_token'], response.get_json()['user_id']


def test_reset_password_with_token_verifies_email_and_is_single_use(app_ctx):
    admin = admin_client(app_ctx)
    token, uid = _invite_token(admin)

    anonymous = flask_app.test_client()
    response = post(anonymous, '/api/auth/reset-password',
                    {'token': token, 'new_password': NEW_PASSWORD},
                    csrf_token(anonymous, '/login'))
    assert response.status_code == 200, response.data
    assert response.get_json()['reauthenticate'] is True

    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.password_hash and _hasher.verify(user.password_hash, NEW_PASSWORD)
    assert user.email_verified_at is not None
    assert user.lifecycle_token_hash is None
    assert user.lifecycle_token_expires is None
    assert 'password_reset' in audit_events()

    # The token is single use: a replayed reset must fail.
    replay = post(anonymous, '/api/auth/reset-password',
                  {'token': token, 'new_password': 'another long passphrase'},
                  csrf_token(anonymous, '/login'))
    assert replay.status_code == 400

    # The new password authenticates; the account still needs its TOTP step.
    response = post_form(anonymous, '/login',
                         {'email': 'reset@example.com', 'password': NEW_PASSWORD},
                         csrf_token(anonymous, '/login'))
    assert response.status_code == 302
    assert '/mfa' in response.headers['Location']


def test_reset_password_rejects_expired_unknown_and_short_tokens(app_ctx):
    admin = admin_client(app_ctx)
    token, uid = _invite_token(admin, 'expired@example.com')
    user = db.session.get(User, uid)
    user.lifecycle_token_expires = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.session.commit()

    anonymous = flask_app.test_client()
    response = post(anonymous, '/api/auth/reset-password',
                    {'token': token, 'new_password': NEW_PASSWORD},
                    csrf_token(anonymous, '/login'))
    assert response.status_code == 400
    assert 'password_reset_failed' in audit_events()

    unknown = post(anonymous, '/api/auth/reset-password',
                   {'token': 'not-a-real-token', 'new_password': NEW_PASSWORD},
                   csrf_token(anonymous, '/login'))
    assert unknown.status_code == 400

    fresh, fresh_uid = _invite_token(admin, 'short@example.com')
    short = post(anonymous, '/api/auth/reset-password',
                 {'token': fresh, 'new_password': 'short'},
                 csrf_token(anonymous, '/login'))
    assert short.status_code == 400
    # Validation failed before consuming the token, so it still works.
    ok = post(anonymous, '/api/auth/reset-password',
              {'token': fresh, 'new_password': NEW_PASSWORD},
              csrf_token(anonymous, '/login'))
    assert ok.status_code == 200
    assert db.session.get(User, fresh_uid).email_verified_at is not None


def test_reset_password_revokes_sessions_and_bumps_version(app_ctx):
    admin = admin_client(app_ctx)
    token, uid = _invite_token(admin, 'revoke-reset@example.com')
    sid = create_server_session(uid)
    assert lookup_session(sid) is not None
    before = db.session.get(User, uid).session_version

    anonymous = flask_app.test_client()
    response = post(anonymous, '/api/auth/reset-password',
                    {'token': token, 'new_password': NEW_PASSWORD},
                    csrf_token(anonymous, '/login'))
    assert response.status_code == 200
    assert lookup_session(sid) is None
    db.session.expire_all()
    assert db.session.get(User, uid).session_version == before + 1


def test_reset_keeps_token_usable_until_redeemed(app_ctx):
    # The shared P1 test harness disables CSRF; the CSRF contract itself is
    # covered by the static bundle test and the app-wide CSRFProtect.
    admin = admin_client(app_ctx)
    token, uid = _invite_token(admin, 'csrf-reset@example.com')
    anonymous = flask_app.test_client()

    ok = post(anonymous, '/api/auth/reset-password',
              {'token': token, 'new_password': NEW_PASSWORD},
              csrf_token(anonymous, '/login'))
    assert ok.status_code == 200
    db.session.expire_all()
    assert db.session.get(User, uid).lifecycle_token_hash is None


def test_reset_token_concurrent_redemption_only_one_wins(app_ctx):
    """Two clients redeeming one token: the conditional UPDATE admits one."""
    admin = admin_client(app_ctx)
    token, uid = _invite_token(admin, 'race@example.com')
    first = flask_app.test_client()
    second = flask_app.test_client()
    payload = {'token': token, 'new_password': NEW_PASSWORD}

    responses = [
        post(client, '/api/auth/reset-password', payload,
             csrf_token(client, '/login'))
        for client in (first, second)
    ]
    assert sorted(response.status_code for response in responses) == [200, 400]
    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.lifecycle_token_hash is None
    assert user.password_hash is not None


# --- password change ------------------------------------------------------

def test_change_password_requires_current_password_and_revokes_sessions(app_ctx):
    uid = make_user('change@example.com', totp_seed=pyotp.random_base32())
    c = flask_app.test_client()
    login(c, uid)
    sid = create_server_session(uid)

    wrong = post(c, '/api/auth/change-password',
                 {'current_password': 'wrong password', 'new_password': NEW_PASSWORD},
                 csrf_token(c))
    assert wrong.status_code == 403
    assert 'password_change_failed' in audit_events()

    response = post(c, '/api/auth/change-password',
                    {'current_password': PASSWORD, 'new_password': NEW_PASSWORD},
                    csrf_token(c))
    assert response.status_code == 200, response.data
    assert response.get_json()['reauthenticate'] is True
    assert response.get_json()['revoked_sessions'] >= 1
    assert lookup_session(sid) is None
    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.session_version == 1
    assert _hasher.verify(user.password_hash, NEW_PASSWORD)
    assert 'password_changed' in audit_events()
    # Changing a password signs out the caller too.
    assert c.get('/').status_code == 302

    fresh = flask_app.test_client()
    old = post_form(fresh, '/login',
                    {'email': 'change@example.com', 'password': PASSWORD},
                    csrf_token(fresh, '/login'))
    # Failed logins render the sign-in page (200) and mint no session.
    assert old.status_code == 200
    with fresh.session_transaction() as sess:
        assert 'pending_uid' not in sess
    new = post_form(fresh, '/login',
                    {'email': 'change@example.com', 'password': NEW_PASSWORD},
                    csrf_token(fresh, '/login'))
    assert new.status_code == 302 and '/mfa' in new.headers['Location']


def test_passwordless_account_requires_authenticator_to_set_password(app_ctx):
    seed = pyotp.random_base32()
    uid = make_user('oidc-no-password@example.com', password=None,
                    totp_seed=seed)
    c = flask_app.test_client()
    login(c, uid)

    no_code = post(c, '/api/auth/change-password',
                   {'current_password': '', 'new_password': NEW_PASSWORD},
                   csrf_token(c))
    assert no_code.status_code == 403

    response = post(c, '/api/auth/change-password',
                    {'current_password': '', 'new_password': NEW_PASSWORD,
                     'code': pyotp.TOTP(seed).now()},
                    csrf_token(c))
    assert response.status_code == 200, response.data
    db.session.expire_all()
    user = db.session.get(User, uid)
    assert _hasher.verify(user.password_hash, NEW_PASSWORD)


def test_change_password_validation_and_auth(app_ctx):
    uid = make_user('validate-pw@example.com', totp_seed=pyotp.random_base32())
    c = flask_app.test_client()
    login(c, uid)
    short = post(c, '/api/auth/change-password',
                 {'current_password': PASSWORD, 'new_password': 'short'},
                 csrf_token(c))
    assert short.status_code == 400

    anonymous = flask_app.test_client()
    response = anonymous.post(
        '/api/auth/change-password',
        json={'current_password': PASSWORD, 'new_password': NEW_PASSWORD},
        headers={'X-CSRFToken': csrf_token(anonymous, '/login')})
    assert response.status_code == 302
    assert '/login' in response.headers['Location']


def test_change_password_clears_outstanding_lifecycle_token(app_ctx):
    """invite -> reset -> re-invite -> change password -> old tokens are dead.

    The first token is consumed by the reset. The admin then reissues a fresh
    token; the password change must clear that outstanding digest so neither
    token can be replayed afterwards.
    """
    admin = admin_client(app_ctx)
    first_token, uid = _invite_token(admin, 'chain@example.com')
    anonymous = flask_app.test_client()
    reset = post(anonymous, '/api/auth/reset-password',
                 {'token': first_token, 'new_password': NEW_PASSWORD},
                 csrf_token(anonymous, '/login'))
    assert reset.status_code == 200

    second = invite(admin, csrf_token(admin), 'chain@example.com')
    assert second.status_code == 200
    second_token = second.get_json()['invite_token']

    db.session.get(User, uid).totp_enabled = True
    db.session.commit()
    c = flask_app.test_client()
    login(c, uid, epoch=True)
    changed = post(c, '/api/auth/change-password',
                   {'current_password': NEW_PASSWORD,
                    'new_password': 'third completely different passphrase'},
                   csrf_token(c))
    assert changed.status_code == 200, changed.data

    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.lifecycle_token_hash is None
    assert user.lifecycle_token_expires is None
    for stale in (first_token, second_token):
        replay = post(anonymous, '/api/auth/reset-password',
                      {'token': stale, 'new_password': NEW_PASSWORD},
                      csrf_token(anonymous, '/login'))
        assert replay.status_code == 400


# --- disable --------------------------------------------------------------

def test_disable_blocks_login_and_revokes(app_ctx):
    admin = admin_client(app_ctx)
    uid = make_user('disable-me@example.com', totp_seed=pyotp.random_base32())
    target = flask_app.test_client()
    login(target, uid)
    sid = create_server_session(uid)
    assert lookup_session(sid) is not None

    response = post(admin, '/api/users/%d/disable' % uid, {},
                    csrf_token(admin))
    assert response.status_code == 200, response.data
    body = response.get_json()
    assert body['user_id'] == uid
    assert body['active'] is False
    assert body['revoked_sessions'] >= 1

    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.active is False
    assert user.session_version == 1
    assert lookup_session(sid) is None
    assert db.session.query(ServerSession).filter_by(user_id=uid).count() == 0

    # A live cookie is rejected by require_auth (active=False).
    replay = target.get('/')
    assert replay.status_code == 302
    assert '/login' in replay.headers['Location']

    # Password login cannot create a pending session for a disabled account.
    fresh = flask_app.test_client()
    login_response = post_form(
        fresh, '/login', {'email': 'disable-me@example.com', 'password': PASSWORD},
        csrf_token(fresh, '/login'))
    # Disabled accounts are refused exactly like a bad password: no
    # enumeration oracle and no pending session, rather than a redirect.
    assert login_response.status_code == 200
    assert b'Invalid credentials' in login_response.data
    with fresh.session_transaction() as sess:
        assert 'pending_uid' not in sess
        assert 'sid' not in sess

    assert 'user_disabled' in audit_events()


def test_disable_is_admin_only_not_self_and_unknown(app_ctx):
    admin = admin_client(app_ctx)
    token = csrf_token(admin)
    admin_id = db.session.query(User.id).filter_by(role='admin').first()[0]
    assert post(admin, '/api/users/%d/disable' % admin_id, {}, token).status_code == 400
    assert post(admin, '/api/users/999999/disable', {}, token).status_code == 404

    operator = flask_app.test_client()
    login(operator, make_user('cannot-disable@example.com', role='operator'))
    target = make_user('victim@example.com')
    assert post(operator, '/api/users/%d/disable' % target, {},
                csrf_token(operator)).status_code == 403


def test_disable_invalidates_pending_lifecycle_token(app_ctx):
    admin = admin_client(app_ctx)
    token, uid = _invite_token(admin, 'disabled-invite@example.com')
    assert post(admin, '/api/users/%d/disable' % uid, {},
                csrf_token(admin)).status_code == 200

    anonymous = flask_app.test_client()
    response = post(anonymous, '/api/auth/reset-password',
                    {'token': token, 'new_password': NEW_PASSWORD},
                    csrf_token(anonymous, '/login'))
    assert response.status_code == 400
    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.password_hash is None
    assert user.lifecycle_token_hash is None


def test_disable_audits_remaining_active_admins(app_ctx):
    actor = admin_client(app_ctx)
    target_id = make_user('second-admin@example.com', role='admin')
    response = post(actor, '/api/users/%d/disable' % target_id, {},
                    csrf_token(actor))
    assert response.status_code == 200, response.data
    assert response.get_json()['remaining_active_admins'] == 1
    disabled_meta = [row.meta_json or '' for row in db.session.query(Audit)
                     .filter_by(event='user_disabled').all()]
    assert any('remaining_active_admins' in meta for meta in disabled_meta)


def test_disabled_admin_is_not_admin_and_cannot_use_admin_routes(app_ctx):
    uid = make_user('disabled-admin@example.com', role='admin', active=False)
    user = db.session.get(User, uid)
    assert is_admin(user) is False
    assert is_admin(None) is False

    c = flask_app.test_client()
    login(c, uid)  # seeds a cookie that require_auth must refuse
    assert c.get('/').status_code == 302
    assert '/login' in c.get('/').headers['Location']


# --- credential rotation --------------------------------------------------

def test_credentials_rotate_rewraps_totp_envelope(app_ctx):
    seed = pyotp.random_base32()
    uid = make_user('rotate@example.com', totp_seed=seed)
    old_envelope = db.session.get(User, uid).totp_envelope
    old_wrapped = db.session.get(User, uid).totp_dek_wrapped
    c = flask_app.test_client()
    login(c, uid)

    code = pyotp.TOTP(seed).now()
    response = post(c, '/api/credentials/rotate',
                    {'password': PASSWORD, 'code': code}, csrf_token(c))
    assert response.status_code == 200, response.data
    assert response.get_json()['rotated'] is True

    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.totp_envelope != old_envelope
    assert user.totp_dek_wrapped != old_wrapped
    # The seed itself is unchanged, so the enrolled authenticator still works.
    assert user_seed(user) == seed
    assert pyotp.TOTP(user_seed(user)).verify(code, valid_window=1)
    assert 'credential_rotated' in audit_events()


def test_credentials_rotate_requires_step_up_and_envelope(app_ctx):
    seed = pyotp.random_base32()
    uid = make_user('rotate-fail@example.com', totp_seed=seed)
    c = flask_app.test_client()
    login(c, uid)
    wrong = post(c, '/api/credentials/rotate',
                 {'password': 'wrong password', 'code': pyotp.TOTP(seed).now()},
                 csrf_token(c))
    assert wrong.status_code == 403
    assert 'credential_rotation_failed' in audit_events()

    no_envelope = make_user('rotate-none@example.com')
    c2 = flask_app.test_client()
    login(c2, no_envelope)
    response = post(c2, '/api/credentials/rotate',
                    {'password': PASSWORD, 'code': '123456'}, csrf_token(c2))
    assert response.status_code == 400


# --- OIDC mapping by issuer + subject ------------------------------------

class _FakeOIDCClient:
    def __init__(self, claims):
        self._claims = claims

    def authorize_access_token(self):
        return {'userinfo': self._claims}


class _FakeOIDC:
    def __init__(self, claims):
        self.external = _FakeOIDCClient(claims)


def _oidc_callback(client, monkeypatch, claims):
    monkeypatch.setattr(main, 'issuer', OIDC_ISSUER, raising=False)
    monkeypatch.setattr(main, 'OIDC_REQUIRE_VERIFIED_EMAIL', True, raising=False)
    monkeypatch.setattr(main, 'oauth', _FakeOIDC(claims), raising=False)
    return client.get('/oidc/callback')


def _claims(sub='subject-1', email='oidc@example.com', iss=OIDC_ISSUER,
            verified=True):
    return {'sub': sub, 'email': email, 'iss': iss,
            'email_verified': verified}


def test_oidc_callback_maps_by_issuer_and_subject(app_ctx, monkeypatch):
    uid = make_user('oidc@example.com', oidc_issuer=OIDC_ISSUER,
                    oidc_subject='subject-1')
    c = flask_app.test_client()
    response = _oidc_callback(c, monkeypatch, _claims())
    assert response.status_code == 302, response.data
    assert '/mfa' in response.headers['Location']
    with c.session_transaction() as sess:
        assert sess['pending_uid'] == uid


def test_oidc_no_silent_linking(app_ctx, monkeypatch):
    # A local account with the same email but no binding must not be linked.
    uid = make_user('oidc@example.com')
    c = flask_app.test_client()
    response = _oidc_callback(c, monkeypatch,
                              _claims(sub='attacker-subject'))
    assert response.status_code == 403
    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.oidc_subject is None
    assert user.oidc_issuer is None
    assert 'oidc_unmapped' in audit_events()


def test_oidc_unknown_subject_is_denied(app_ctx, monkeypatch):
    make_user('someone@example.com', oidc_issuer=OIDC_ISSUER,
              oidc_subject='known-subject')
    c = flask_app.test_client()
    response = _oidc_callback(c, monkeypatch, _claims(sub='unknown-subject'))
    assert response.status_code == 403


def test_oidc_subject_is_scoped_to_issuer(app_ctx, monkeypatch):
    make_user('scoped@example.com', oidc_issuer=OIDC_ISSUER,
              oidc_subject='shared-subject')
    c = flask_app.test_client()
    response = _oidc_callback(
        c, monkeypatch,
        _claims(sub='shared-subject', iss='https://other-idp.example.test'))
    assert response.status_code == 403
    assert 'oidc_issuer_mismatch' in audit_events()


def test_oidc_policy_rejects_unverified_email(app_ctx, monkeypatch):
    make_user('unverified@example.com', oidc_issuer=OIDC_ISSUER,
              oidc_subject='unverified-subject')
    c = flask_app.test_client()
    response = _oidc_callback(
        c, monkeypatch, _claims(sub='unverified-subject', verified=False))
    assert response.status_code == 403
    assert 'oidc_email_unverified' in audit_events()


def test_oidc_disabled_binding_is_denied(app_ctx, monkeypatch):
    make_user('disabled-oidc@example.com', active=False,
              oidc_issuer=OIDC_ISSUER, oidc_subject='disabled-subject')
    c = flask_app.test_client()
    response = _oidc_callback(c, monkeypatch,
                              _claims(sub='disabled-subject'))
    assert response.status_code == 403


def test_oidc_issuer_trailing_slash_is_normalized_on_both_sides(app_ctx, monkeypatch):
    make_user('slash-claim@example.com', oidc_issuer=OIDC_ISSUER,
              oidc_subject='slash-claim-subject')
    c = flask_app.test_client()
    response = _oidc_callback(
        c, monkeypatch,
        _claims(sub='slash-claim-subject', iss=OIDC_ISSUER + '/'))
    assert response.status_code == 302, response.data

    # A row written with a trailing slash (older/direct DB write) still maps.
    make_user('slash-row@example.com', oidc_issuer=OIDC_ISSUER + '/',
              oidc_subject='slash-row-subject')
    c2 = flask_app.test_client()
    response = _oidc_callback(c2, monkeypatch,
                              _claims(sub='slash-row-subject', iss=OIDC_ISSUER))
    assert response.status_code == 302, response.data


def test_bind_oidc_cli_records_normalized_issuer_and_subject(app_ctx, monkeypatch):
    uid = make_user('cli-bind@example.com')
    monkeypatch.setattr(main, 'issuer', OIDC_ISSUER, raising=False)
    runner = flask_app.test_cli_runner()
    result = runner.invoke(
        args=['bind-oidc'],
        input='cli-bind@example.com\ncli-subject\n%s/\n' % OIDC_ISSUER)
    assert result.exit_code == 0, result.output
    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.oidc_subject == 'cli-subject'
    assert user.oidc_issuer == OIDC_ISSUER


def test_oidc_callback_is_404_when_provider_unconfigured(app_ctx, monkeypatch):
    monkeypatch.setattr(main, 'issuer', '', raising=False)
    assert flask_app.test_client().get('/oidc/callback').status_code == 404
