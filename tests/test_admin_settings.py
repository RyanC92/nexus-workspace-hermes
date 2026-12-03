"""Admin-configurable native-remote session cap (migration 0003).

One global setting, app_setting key 'remote_max_sessions_per_user'. The cap is
read only through app.remote_gateway.max_sessions_per_user(): default 2 with
no row, the admin value as soon as the route commits, and the built-in default
again when the stored value is unusable.
"""
import json
import re
import uuid

import pyotp
import pytest

PASSWORD = 'correct horse battery staple'
CAP_KEY = 'remote_max_sessions_per_user'
CAP_URL = '/admin/settings/remote-session-cap'
NOAUTH_KEY = 'auth_noauth_enabled'
NOAUTH_URL = '/admin/settings/no-auth'
PAGE_URL = '/admin/settings'


@pytest.fixture(autouse=True)
def clean_setting(app):
    """Isolate the one-row setting and the module cache between tests."""
    from app.main import AppSetting, db, invalidate_noauth_cache
    import app.remote_gateway as gateway

    def _clear():
        with app.app_context():
            AppSetting.query.delete()
            db.session.commit()
        gateway.invalidate_session_cap_cache()
        invalidate_noauth_cache()

    _clear()
    yield
    _clear()


def make_user(app, role='operator'):
    from app.main import User, db, encrypt_secret, ph, totp_fernet

    secret = pyotp.random_base32()
    with app.app_context():
        user = User(
            email='%s@example.test' % uuid.uuid4().hex,
            password_hash=ph.hash(PASSWORD),
            role=role,
            active=True,
            totp_enabled=True,
            totp_secret=encrypt_secret(totp_fernet, secret),
        )
        db.session.add(user)
        db.session.commit()
        return user.id, user.email, secret


def login(client, email, secret):
    response = client.post('/login',
                           data={'email': email, 'password': PASSWORD})
    assert response.status_code == 302
    assert '/mfa' in response.headers['Location']
    return client.post('/mfa', data={'code': pyotp.TOTP(secret).now()})


def test_default_cap_is_two_with_no_setting_row(app, client):
    import app.remote_gateway as gateway

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    with app.app_context():
        assert gateway.max_sessions_per_user() == 2

    response = client.get(CAP_URL)
    assert response.status_code == 200
    body = response.get_json()
    assert body['value'] == 2
    assert body['min'] == 1 and body['max'] == 10
    assert body['key'] == CAP_KEY


def test_admin_change_applies_immediately_to_admission(app, client):
    import app.remote_gateway as gateway

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    # Prime the cache at the default so the assertion after the POST proves
    # the route invalidated it (rather than merely reading an empty cache).
    with app.app_context():
        assert gateway.max_sessions_per_user() == 2

    response = client.post(CAP_URL, json={'value': 1})
    assert response.status_code == 200
    assert response.get_json()['value'] == 1

    uid = 424242
    with app.app_context():
        assert gateway.max_sessions_per_user() == 1
        assert gateway._acquire_session_slot(uid) is True
        assert gateway._acquire_session_slot(uid) is False


def test_cap_post_requires_a_csrf_token_when_enabled(app, client, monkeypatch):
    """The admin JSON POST is CSRF-protected: token required, 400 without.

    The shared app fixture disables CSRF for the whole suite, so this test
    turns it back on for this request only (the pattern tests/test_groups.py
    uses). Login runs first with CSRF still off, then the admin page supplies
    the token the real JS client reads from its meta tag.
    """
    from app.main import AppSetting, app as flask_app, db

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    monkeypatch.setitem(flask_app.config, 'WTF_CSRF_ENABLED', True)

    page = client.get(PAGE_URL)
    assert page.status_code == 200
    match = re.search(rb'name="csrf-token" content="([^"]+)"', page.data)
    assert match, 'admin settings page must expose a CSRF token'
    token = match.group(1).decode()

    # Without the header the request is refused before the view runs, so the
    # setting is untouched.
    refused = client.post(CAP_URL, json={'value': 3})
    assert refused.status_code == 400
    with app.app_context():
        assert db.session.get(AppSetting, CAP_KEY) is None

    accepted = client.post(CAP_URL, json={'value': 3},
                           headers={'X-CSRFToken': token})
    assert accepted.status_code == 200
    assert accepted.get_json()['value'] == 3
    with app.app_context():
        assert db.session.get(AppSetting, CAP_KEY).value == '3'


def test_non_admin_cannot_change_the_cap(app, client):
    from app.main import AppSetting, db

    operator_id, email, secret = make_user(app, role='operator')
    login(client, email, secret)

    assert client.get(CAP_URL).status_code == 403
    assert client.post(CAP_URL, json={'value': 4}).status_code == 403
    with app.app_context():
        assert db.session.get(AppSetting, CAP_KEY) is None


@pytest.mark.parametrize('value', [0, -1, 11, 99, 'abc', None, 2.5, True])
def test_invalid_cap_values_are_rejected(app, client, value):
    from app.main import AppSetting, db
    import app.remote_gateway as gateway

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    response = client.post(CAP_URL, json={'value': value})
    assert response.status_code == 400, value
    with app.app_context():
        assert db.session.get(AppSetting, CAP_KEY) is None
        gateway.invalidate_session_cap_cache()
        assert gateway.max_sessions_per_user() == 2


def test_cap_accepts_bounds(app, client):
    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    for value in (1, 10):
        response = client.post(CAP_URL, json={'value': value})
        assert response.status_code == 200
        assert response.get_json()['value'] == value


def test_cap_change_is_audited_with_old_and_new(app, client):
    from app.main import Audit

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    assert client.post(CAP_URL, json={'value': 3}).status_code == 200
    assert client.post(CAP_URL, json={'value': 5}).status_code == 200

    with app.app_context():
        rows = (Audit.query
                .filter_by(event='remote_session_cap_update', user_id=admin_id)
                .order_by(Audit.id).all())
        assert [json.loads(row.meta_json) for row in rows] == [
            {'old': 2, 'new': 3}, {'old': 3, 'new': 5}]
        assert all(row.user_id == admin_id for row in rows)


def test_unusable_stored_value_falls_back_to_default(app):
    from app.main import AppSetting, db
    import app.remote_gateway as gateway

    for stored in ('not-a-number', '0', '11'):
        with app.app_context():
            row = db.session.get(AppSetting, CAP_KEY)
            if row is None:
                row = AppSetting(key=CAP_KEY)
                db.session.add(row)
            row.value = stored
            db.session.commit()
            gateway.invalidate_session_cap_cache()
            assert gateway.max_sessions_per_user() == 2, stored


def test_unreadable_setting_falls_back_to_default(app, monkeypatch):
    import app.remote_gateway as gateway

    def broken():
        raise RuntimeError('database is down')

    monkeypatch.setattr(gateway, '_read_stored_session_cap', broken)
    with app.app_context():
        gateway.invalidate_session_cap_cache()
        assert gateway.max_sessions_per_user() == 2


# --- admin settings HTML page -------------------------------------------

def test_admin_settings_page_renders_cap_form(app, client):
    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    response = client.get(PAGE_URL)
    assert response.status_code == 200
    assert 'text/html' in response.headers['Content-Type']
    page = response.data.decode()
    assert 'Remote session cap' in page
    assert 'id="capValue"' in page and 'type="number"' in page
    assert 'min="1"' in page and 'max="10"' in page and 'step="1"' in page
    assert 'id="capForm"' in page and 'id="capSave"' in page
    # The page renders the effective cap and uses the shared CSRF meta tag.
    assert 'name="csrf-token"' in page
    assert 'value="2"' in page
    assert '/static/js/admin-settings.js' in page
    assert '/static/css/admin_settings.css' in page


def test_admin_settings_page_forbidden_for_non_admin(app, client):
    operator_id, email, secret = make_user(app, role='operator')
    login(client, email, secret)

    assert client.get(PAGE_URL).status_code == 403


def test_admin_settings_page_has_no_inline_script_or_style(app, client):
    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    page = client.get(PAGE_URL).data.decode()
    assert not re.search(r'<script(?![^>]*\bsrc=)', page, re.I)
    assert '<style' not in page.lower()
    assert not re.search(r'\sstyle=', page, re.I)
    assert not re.search(r'\son[a-z]+=', page, re.I)


# --- workspace navigation link -----------------------------------------

WORKSPACE_URL = '/'
ADMIN_LINK = 'href="/admin/settings"'


def test_workspace_links_admin_settings_for_admin(app, client):
    """A global admin reaches the page from the workspace header."""
    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    page = client.get(WORKSPACE_URL)
    assert page.status_code == 200
    html = page.data.decode()
    assert ADMIN_LINK in html
    assert 'Admin settings' in html
    # The link is plain HTML with no inline script or style (strict CSP).
    assert not re.search(r'<a[^>]*' + re.escape(ADMIN_LINK) + r'[^>]*\sstyle=', html, re.I)


@pytest.mark.parametrize('role', ['operator', 'auditor'])
def test_workspace_hides_admin_settings_for_non_admin(app, client, role):
    """Operators and auditors never see the admin entry point."""
    user_id, email, secret = make_user(app, role=role)
    login(client, email, secret)

    page = client.get(WORKSPACE_URL)
    assert page.status_code == 200
    html = page.data.decode()
    assert ADMIN_LINK not in html
    assert 'Admin settings' not in html


def test_admin_settings_static_assets_are_served(client):
    js = client.get('/static/js/admin-settings.js')
    assert js.status_code == 200
    assert 'javascript' in js.headers['Content-Type']
    source = js.data.decode()
    assert "'X-CSRFToken'" in source
    assert 'remote-session-cap' in source

    css = client.get('/static/css/admin_settings.css')
    assert css.status_code == 200
    assert 'text/css' in css.headers['Content-Type']


# --- single-admin no-auth mode (key 'auth_noauth_enabled') -----------------


def test_no_auth_defaults_off(app, client):
    from app.main import AppSetting, db

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    response = client.get(NOAUTH_URL)
    assert response.status_code == 200
    assert response.get_json() == {'enabled': False}
    with app.app_context():
        assert db.session.get(AppSetting, NOAUTH_KEY) is None


def test_admin_toggles_no_auth_and_it_is_audited(app, client):
    from app.main import AppSetting, Audit, db

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)
    with app.app_context():
        previous = (Audit.query.order_by(Audit.id.desc()).first())
        baseline = previous.id if previous else 0

    enabled = client.post(NOAUTH_URL, json={'enabled': True})
    assert enabled.status_code == 200
    assert enabled.get_json() == {'enabled': True}
    with app.app_context():
        assert db.session.get(AppSetting, NOAUTH_KEY).value == '1'

    # The toggle-off request is already in no-auth mode, so it runs as the
    # single main administrator rather than the original session account.
    disabled = client.post(NOAUTH_URL, json={'enabled': False})
    assert disabled.status_code == 200
    assert disabled.get_json() == {'enabled': False}
    with app.app_context():
        assert db.session.get(AppSetting, NOAUTH_KEY).value == '0'
        rows = (Audit.query
                .filter(Audit.event == 'auth_noauth_update', Audit.id > baseline)
                .order_by(Audit.id).all())
        assert [json.loads(row.meta_json) for row in rows] == [
            {'old': False, 'new': True, 'stored': True},
            {'old': True, 'new': False, 'stored': False}]
        assert all(row.user_id is not None for row in rows)

    assert client.get(NOAUTH_URL).get_json() == {'enabled': False}


@pytest.mark.parametrize('value', [1, 0, 'true', 'on', None, []])
def test_no_auth_post_rejects_non_boolean(app, client, value):
    from app.main import AppSetting, db

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    response = client.post(NOAUTH_URL, json={'enabled': value})
    assert response.status_code == 400, value
    with app.app_context():
        assert db.session.get(AppSetting, NOAUTH_KEY) is None


def test_no_auth_refused_in_production(app, client, monkeypatch):
    from app.main import AppSetting, db

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    monkeypatch.setenv('NEXUS_ENV', 'production')
    # Production wins even when the lab override is set.
    monkeypatch.setenv('NEXUS_TEST_NO_AUTH', '1')
    assert client.get(NOAUTH_URL).get_json() == {'enabled': False}
    refused = client.post(NOAUTH_URL, json={'enabled': True})
    assert refused.status_code == 403
    assert 'production' in refused.get_json()['error']
    with app.app_context():
        assert db.session.get(AppSetting, NOAUTH_KEY) is None


def test_non_admin_cannot_change_no_auth(app, client):
    from app.main import AppSetting, db

    operator_id, email, secret = make_user(app, role='operator')
    login(client, email, secret)

    assert client.get(NOAUTH_URL).status_code == 403
    assert client.post(NOAUTH_URL, json={'enabled': True}).status_code == 403
    with app.app_context():
        assert db.session.get(AppSetting, NOAUTH_KEY) is None


def test_enabled_no_auth_auto_logs_in_main_admin_with_server_session(app, client):
    from app.main import User, db

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)
    assert client.post(NOAUTH_URL, json={'enabled': True}).status_code == 200

    # Drop the browser cookie: the next protected request must authenticate
    # itself as the main administrator without any login form.
    with client.session_transaction() as sess:
        sess.clear()
    page = client.get(PAGE_URL)
    assert page.status_code == 200

    with client.session_transaction() as sess:
        uid = sess.get('uid')
        sid = sess.get('sid')
        assert sess.get('mfa_verified') is True
        assert uid is not None and sid

    with app.app_context():
        principal = db.session.get(User, uid)
        assert principal is not None and principal.active
        assert principal.role in ('owner', 'admin')
        # A real server-side session is minted so remote handshakes work.
        from app.sessions import lookup_session
        record = lookup_session(sid)
        assert record is not None and record.user_id == uid


def test_env_override_enables_no_auth(app, client, monkeypatch):
    from app.main import AppSetting, db, invalidate_noauth_cache

    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)

    monkeypatch.setenv('NEXUS_TEST_NO_AUTH', '1')
    invalidate_noauth_cache()
    assert client.get(NOAUTH_URL).get_json() == {'enabled': True}
    with app.app_context():
        # The environment override is effective but is not persisted as a row.
        assert db.session.get(AppSetting, NOAUTH_KEY) is None


def test_turning_no_auth_off_restores_login_required(app, client):
    """The DB flag is read live: after OFF, no session means no auto-login."""
    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)
    assert client.post(NOAUTH_URL, json={'enabled': True}).status_code == 200
    assert client.post(NOAUTH_URL, json={'enabled': False}).status_code == 200

    with client.session_transaction() as sess:
        sess.clear()
    protected = client.get(PAGE_URL)
    assert protected.status_code == 302
    assert '/login' in protected.headers['Location']
    assert client.get('/login').status_code == 200


def test_no_auth_hides_the_login_screen(app, client):
    admin_id, email, secret = make_user(app, role='admin')
    login(client, email, secret)
    assert client.post(NOAUTH_URL, json={'enabled': True}).status_code == 200

    with client.session_transaction() as sess:
        sess.clear()
    page = client.get('/login')
    assert page.status_code == 302
    assert page.headers['Location'] == '/'
    # Even a password POST never reaches the credential form.
    posted = client.post('/login', data={'email': email, 'password': 'wrong'})
    assert posted.status_code == 302
    assert posted.headers['Location'] == '/'
