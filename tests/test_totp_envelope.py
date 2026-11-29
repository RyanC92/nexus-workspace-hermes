"""TOTP envelope encryption, recovery codes, forced enrollment and revocation.

Pins the Task 2 review focus:
  * the base32 seed is never rendered once TOTP is enabled;
  * the seed is stored encrypted (per-user DEK wrapped by the env KEK);
  * recovery codes are argon2-hashed at rest and single-use;
  * a verified reset and an admin recovery clear TOTP and revoke sessions;
  * sessions without a completed enrollment cannot reach the workspace;
  * password -> TOTP -> success audit events share one correlation id;
  * POST /api/auth/revoke-sessions invalidates a replayed cookie.
"""
import os
import re
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken

# Configure the app before importing it, mirroring tests/test_inventory.py.
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-totp-tests-')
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
os.environ['NEXUS_TOTP_KEK'] = Fernet.generate_key().decode()
os.environ.pop('OIDC_ISSUER', None)

import pytest  # noqa: E402
import pyotp  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402
from flask import g  # noqa: E402

from app.main import (  # noqa: E402
    Audit,
    RecoveryCode,
    User,
    app as flask_app,
    db,
    limiter,
    log,
)
from app.totp_envelope import (  # noqa: E402
    decrypt_seed,
    encrypt_seed,
    generate_dek,
    hash_recovery,
    unwrap_dek,
    verify_recovery,
    wrap_dek,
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


def make_user(email, role='operator', password=PASSWORD):
    user = User(email=email, password_hash=_hasher.hash(password), role=role, active=True)
    db.session.add(user)
    db.session.commit()
    return user.id


def csrf_token(client, path='/'):
    # The fixture keeps one app context for the whole test, so Flask-WTF's
    # per-app-context g cache must be dropped; otherwise login's session.clear()
    # leaves g holding a token the cleared session no longer backs.
    g.pop('csrf_token', None)
    response = client.get(path)
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match, 'page %s must expose a CSRF token' % path
    return match.group(1).decode()


def login_password(client, email, password=PASSWORD):
    token = csrf_token(client, '/login')
    response = client.post('/login', data={'email': email, 'password': password,
                                           'csrf_token': token})
    assert response.status_code == 302, response.data
    return response


def enroll(client, email, password=PASSWORD):
    """Drive password + first TOTP verification; returns the plaintext seed."""
    login_password(client, email, password)
    page = client.get('/mfa')
    match = re.search(rb'<code>([A-Z2-7]{16,})</code>', page.data)
    assert match, 'first enrollment must show the provisioning secret once'
    secret = match.group(1).decode()
    token = csrf_token(client, '/mfa')
    code = pyotp.TOTP(secret).now()
    response = client.post('/mfa', data={'code': code, 'csrf_token': token})
    assert response.status_code == 302, response.data
    return secret


def logout(client):
    token = csrf_token(client)
    response = client.post('/logout', headers={'X-CSRFToken': token})
    assert response.status_code == 302


def test_seed_never_rendered_after_enrollment(client):
    uid = make_user('seed@example.com')
    secret = enroll(client, 'seed@example.com')
    user = db.session.get(User, uid)
    assert user.totp_enabled is True

    # The plaintext column is gone and the stored envelope is not the seed.
    # The reconciled P1 model retains the legacy Fernet column next to the
    # P0 envelope; new enrollments write both.
    assert 'totp_envelope' in User.__table__.columns
    assert 'totp_dek_wrapped' in User.__table__.columns
    assert user.totp_envelope is not None and user.totp_dek_wrapped is not None
    assert secret.encode() not in bytes(user.totp_envelope)
    assert secret.encode() not in bytes(user.totp_dek_wrapped)

    # Device JSON never exposes authenticator material.
    token = csrf_token(client)
    device = client.post('/api/devices',
                         json={'name': 'box', 'host': '10.0.0.5', 'protocol': 'SSH'},
                         headers={'X-CSRFToken': token}).get_json()
    assert 'totp_secret' not in device
    assert 'totp_envelope' not in device

    # A later login must not render the seed again.
    logout(client)
    login_password(client, 'seed@example.com')
    page = client.get('/mfa').data
    assert secret.encode() not in page
    assert b'provisioning_uri' not in page


def test_envelope_roundtrip_and_kek_required():
    seed = 'JBSWY3DPEHPK3PXP'
    kek = os.environ['NEXUS_TOTP_KEK'].encode()
    token = encrypt_seed(seed, kek)
    assert seed.encode() not in token
    assert decrypt_seed(token, kek) == seed

    wrong_kek = Fernet.generate_key()
    with pytest.raises(InvalidToken):
        decrypt_seed(token, wrong_kek)

    dek = generate_dek()
    wrapped = wrap_dek(dek, kek)
    assert dek not in wrapped
    assert unwrap_dek(wrapped, kek) == dek

    digest = hash_recovery('ABCDE-FGHIJ')
    assert digest.startswith('$argon2')
    assert 'ABCDE' not in digest
    assert verify_recovery('abcde fghij', digest) is True
    assert verify_recovery('ABCDE-FGHIK', digest) is False


def issue_recovery_codes(client, secret):
    token = csrf_token(client)
    return client.post('/api/auth/recovery-codes',
                       json={'password': PASSWORD, 'code': pyotp.TOTP(secret).now()},
                       headers={'X-CSRFToken': token})


def test_recovery_code_login_is_single_use(client):
    uid = make_user('recovery@example.com')
    secret = enroll(client, 'recovery@example.com')

    response = issue_recovery_codes(client, secret)
    assert response.status_code == 200, response.data
    codes = response.get_json()['codes']
    assert len(codes) == 10

    rows = db.session.query(RecoveryCode).filter_by(user_id=uid).all()
    assert len(rows) == 10
    assert all(row.code_hash.startswith('$argon2') for row in rows)
    stored = ' '.join(row.code_hash for row in rows)
    for code in codes:
        assert code not in stored

    logout(client)
    login_password(client, 'recovery@example.com')
    mfa_token = csrf_token(client, '/mfa')
    first = client.post('/mfa', data={'code': codes[0], 'csrf_token': mfa_token},
                        follow_redirects=True)
    assert first.status_code == 200
    assert b'data-user="recovery@example.com"' in first.data

    used = db.session.query(RecoveryCode).filter_by(user_id=uid).all()
    assert sum(1 for row in used if row.used_at is not None) == 1
    assert any(event.event == 'recovery_code_used'
               for event in db.session.query(Audit).filter_by(user_id=uid).all())

    # Replaying the consumed code must not authenticate a second time.
    logout(client)
    login_password(client, 'recovery@example.com')
    mfa_token = csrf_token(client, '/mfa')
    replay = client.post('/mfa', data={'code': codes[0], 'csrf_token': mfa_token})
    assert replay.status_code in (401, 403)
    assert client.get('/').status_code == 302


def test_verified_reset_clears_totp_and_revokes_sessions(client):
    uid = make_user('reset@example.com')
    secret = enroll(client, 'reset@example.com')
    token = csrf_token(client)
    assert issue_recovery_codes(client, secret).status_code == 200

    bad = client.post('/api/auth/totp/reset',
                      json={'password': 'wrong', 'code': pyotp.TOTP(secret).now()},
                      headers={'X-CSRFToken': token})
    assert bad.status_code == 403
    assert db.session.get(User, uid).totp_enabled is True

    good = client.post('/api/auth/totp/reset',
                       json={'password': PASSWORD, 'code': pyotp.TOTP(secret).now()},
                       headers={'X-CSRFToken': token})
    assert good.status_code == 200, good.data

    user = db.session.get(User, uid)
    assert user.totp_enabled is False
    assert user.totp_envelope is None and user.totp_dek_wrapped is None
    assert db.session.query(RecoveryCode).filter_by(user_id=uid).count() == 0
    assert any(event.event == 'totp_reset_verified'
               for event in db.session.query(Audit).filter_by(user_id=uid).all())
    # The reset revokes the current session.
    assert client.get('/').status_code == 302


def test_admin_recovery_requires_admin_and_clears_target(client):
    target = make_user('target@example.com')
    enroll(client, 'target@example.com')
    target_cookie = client.get_cookie('session')

    admin = make_user('admin@example.com', role='admin')
    with client.session_transaction() as sess:
        sess.clear()
        sess['uid'] = admin
        sess['mfa_verified'] = True
        sess.permanent = True
    token = csrf_token(client)
    assert client.post('/api/admin/users/%d/totp-recovery' % target,
                       headers={'X-CSRFToken': token}).status_code == 200

    db.session.expire_all()
    recovered = db.session.get(User, target)
    assert recovered.totp_enabled is False
    assert recovered.totp_envelope is None and recovered.totp_dek_wrapped is None
    assert any(event.event == 'totp_admin_recovery'
               for event in db.session.query(Audit).filter_by(user_id=admin).all())

    # The target's previously issued cookie is revoked.
    replay = flask_app.test_client()
    replay.set_cookie('session', target_cookie.value)
    assert replay.get('/').status_code == 302

    # Non-admins cannot reset another account.
    operator = make_user('operator@example.com', role='operator')
    with client.session_transaction() as sess:
        sess.clear()
        sess['uid'] = operator
        sess['mfa_verified'] = True
        sess.permanent = True
    token = csrf_token(client)
    assert client.post('/api/admin/users/%d/totp-recovery' % target,
                       headers={'X-CSRFToken': token}).status_code == 403


def test_forced_enrollment_gate(client):
    uid = make_user('forced@example.com')
    login_password(client, 'forced@example.com')
    # Enrollment is mandatory before any authenticated page.
    assert client.get('/').status_code == 302
    assert b'<code>' in client.get('/mfa').data

    # Even a session flagged mfa_verified is forced back to enrollment while
    # TOTP is disabled (only Task-2-style sessions carry 'sv'; legacy fixture
    # sessions without it are handled by Task 3's server-side store).
    with client.session_transaction() as sess:
        sess.clear()
        sess['uid'] = uid
        sess['mfa_verified'] = True
        sess['sv'] = 0
        sess.permanent = True
    response = client.get('/')
    assert response.status_code == 302
    assert '/mfa' in response.headers['Location']


def test_login_event_correlation(client):
    uid = make_user('correlation@example.com')
    enroll(client, 'correlation@example.com')
    rows = db.session.query(Audit).filter_by(user_id=uid).all()
    password_valid = [row for row in rows if row.event == 'password_valid']
    enrolled = [row for row in rows if row.event == 'totp_enrolled']
    success = [row for row in rows if row.event == 'login_success']
    assert password_valid and enrolled and success
    cid = password_valid[-1].correlation_id
    assert cid
    assert enrolled[-1].correlation_id == cid
    assert success[-1].correlation_id == cid
    assert log('correlation_probe', uid) is None  # log() remains callable


def test_revoke_sessions_invalidates_replayed_cookie(client):
    make_user('revoke@example.com')
    enroll(client, 'revoke@example.com')
    cookie = client.get_cookie('session')
    assert cookie is not None

    token = csrf_token(client)
    response = client.post('/api/auth/revoke-sessions', headers={'X-CSRFToken': token})
    assert response.status_code == 200, response.data
    assert response.get_json()['ok'] is True

    replay = flask_app.test_client()
    replay.set_cookie('session', cookie.value)
    redirected = replay.get('/')
    assert redirected.status_code == 302
    assert '/login' in redirected.headers['Location']
    assert client.get('/').status_code == 302


def test_recovery_codes_require_step_up(client):
    uid = make_user('stepup@example.com')
    secret = enroll(client, 'stepup@example.com')
    token = csrf_token(client)

    # No body: the password factor is required.
    assert client.post('/api/auth/recovery-codes',
                       headers={'X-CSRFToken': token}).status_code == 403
    # A valid TOTP is not enough when the password is wrong.
    assert client.post('/api/auth/recovery-codes',
                       json={'password': 'wrong', 'code': pyotp.TOTP(secret).now()},
                       headers={'X-CSRFToken': token}).status_code == 403
    # A valid password alone mints nothing either.
    assert client.post('/api/auth/recovery-codes',
                       json={'password': PASSWORD},
                       headers={'X-CSRFToken': token}).status_code == 403
    assert db.session.query(RecoveryCode).filter_by(user_id=uid).count() == 0
    assert any(event.event == 'recovery_codes_step_up_failed'
               for event in db.session.query(Audit).filter_by(user_id=uid).all())

    assert issue_recovery_codes(client, secret).status_code == 200
    assert db.session.query(RecoveryCode).filter_by(user_id=uid).count() == 10


def test_recovery_code_concurrent_use_only_one_wins(client, monkeypatch):
    uid = make_user('race@example.com')
    secret = enroll(client, 'race@example.com')
    codes = issue_recovery_codes(client, secret).get_json()['codes']
    code = codes[0]

    import app.main as main_module
    from app.totp_envelope import verify_recovery as real_verify

    barrier = threading.Barrier(2)

    def synchronized_verify(raw, digest):
        matched = real_verify(raw, digest)
        if matched:
            # Force both callers past verification before either burns the row,
            # so the test exercises the atomic UPDATE, not timing luck.
            try:
                barrier.wait(timeout=10)
            except threading.BrokenBarrierError:
                pass
        return matched

    monkeypatch.setattr(main_module, 'verify_recovery', synchronized_verify)

    results = []

    def attempt():
        with flask_app.app_context():
            user = db.session.get(User, uid)
            results.append(main_module.consume_recovery_code(user, code))
            db.session.remove()

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: attempt(), range(2)))

    assert sorted(results) == [False, True]
    db.session.expire_all()
    used = (db.session.query(RecoveryCode)
            .filter(RecoveryCode.user_id == uid,
                    RecoveryCode.used_at.isnot(None)).count())
    assert used == 1


def test_enabled_row_without_envelope_requires_admin_recovery(client):
    """An adopted/partial row must never be silently re-enrolled.

    The Alembic baseline drops the plaintext seed but keeps totp_enabled, so a
    user can exist with totp_enabled=1 and no envelope. mfa() must not mint a
    replacement seed behind their back: the account is unusable until an
    administrator runs recovery, and the attempt is audited.
    """
    uid = make_user('adopted-envelope@example.com')
    user = db.session.get(User, uid)
    user.totp_enabled = True
    db.session.commit()

    login_password(client, 'adopted-envelope@example.com')
    page = client.get('/mfa')
    assert page.status_code == 409, page.data
    assert b'administrator must run account recovery' in page.data
    assert re.search(rb'<code>[A-Z2-7]{16,}</code>', page.data) is None, (
        'no seed may be rendered')
    assert b'Enroll in your authenticator' not in page.data

    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.totp_enabled is True
    assert user.totp_envelope is None and user.totp_dek_wrapped is None, (
        'missing envelope must not be replaced on an enabled account')
    events = [event.event for event in
              db.session.query(Audit).filter_by(user_id=uid).all()]
    assert 'totp_envelope_missing' in events

    # A submitted code (even a well-formed one) is refused the same way and
    # still never enrolls a seed.
    token = csrf_token(client, '/mfa')
    response = client.post('/mfa', data={'code': '123456', 'csrf_token': token})
    assert response.status_code == 409
    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.totp_enabled is True
    assert user.totp_envelope is None and user.totp_dek_wrapped is None


def test_first_enrollment_still_generates_seed(client):
    """The guard must not stop a normal, not-yet-enrolled account."""
    uid = make_user('first-enrollment@example.com')
    login_password(client, 'first-enrollment@example.com')
    page = client.get('/mfa')
    assert page.status_code == 200
    assert b'<code>' in page.data
    db.session.expire_all()
    user = db.session.get(User, uid)
    assert user.totp_enabled is False
    assert user.totp_envelope is not None and user.totp_dek_wrapped is not None


def test_decrypt_failure_renders_admin_recovery_path(client):
    uid = make_user('corrupt@example.com')
    secret = enroll(client, 'corrupt@example.com')
    user = db.session.get(User, uid)
    user.totp_envelope = b'not-a-fernet-token-with-a-valid-shape'
    db.session.commit()

    token = csrf_token(client)
    reset = client.post('/api/auth/totp/reset',
                        json={'password': PASSWORD, 'code': pyotp.TOTP(secret).now()},
                        headers={'X-CSRFToken': token})
    assert reset.status_code == 409, reset.data
    assert 'administrator' in reset.get_json()['error']
    events = [event.event for event in db.session.query(Audit).filter_by(user_id=uid).all()]
    assert 'totp_decrypt_failed' in events
    assert 'totp_reset_failed' in events

    # The login MFA page must render an admin-recovery path, never a 500.
    logout(client)
    login_password(client, 'corrupt@example.com')
    page = client.get('/mfa')
    assert page.status_code == 409
    assert b'administrator must run account recovery' in page.data


def test_failed_reset_and_admin_attempts_are_audited(client):
    target = make_user('audit-target@example.com')
    enroll(client, 'audit-target@example.com')
    token = csrf_token(client)
    bad = client.post('/api/auth/totp/reset',
                      json={'password': 'wrong', 'code': '000000'},
                      headers={'X-CSRFToken': token})
    assert bad.status_code == 403
    reset_cid = bad.get_json()['correlation_id']
    assert reset_cid
    failed = [event for event in db.session.query(Audit).filter_by(user_id=target).all()
              if event.event == 'totp_reset_failed']
    assert failed and failed[-1].correlation_id == reset_cid

    operator = make_user('audit-operator@example.com')
    with client.session_transaction() as sess:
        sess.clear()
        sess['uid'] = operator
        sess['mfa_verified'] = True
        sess.permanent = True
    token = csrf_token(client)
    denied = client.post('/api/admin/users/%d/totp-recovery' % target,
                         headers={'X-CSRFToken': token})
    assert denied.status_code == 403
    admin_cid = denied.get_json()['correlation_id']
    rows = db.session.query(Audit).all()
    actor_events = [event for event in rows
                    if event.event == 'totp_admin_recovery_failed'
                    and event.user_id == operator]
    target_events = [event for event in rows
                     if event.event == 'totp_admin_recovery_failed_target'
                     and event.user_id == target]
    assert actor_events and target_events
    assert actor_events[-1].correlation_id == admin_cid
    assert target_events[-1].correlation_id == admin_cid


def test_invalid_kek_fails_import(tmp_path):
    env = dict(os.environ)
    env.update({
        'DATABASE_URL': 'sqlite:///' + str(tmp_path / 'bad-kek.sqlite'),
        'NEXUS_SECRET_KEY': 'x' * 32,
        'NEXUS_SECURE_COOKIES': '0',
        'NEXUS_TOTP_KEK': 'not-a-valid-fernet-key',
    })
    env.pop('NEXUS_ENV', None)
    completed = subprocess.run(
        [sys.executable, '-c', 'import app.main'],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        env=env, capture_output=True, text=True, timeout=60)
    assert completed.returncode != 0
    assert 'not a valid Fernet key' in completed.stderr
