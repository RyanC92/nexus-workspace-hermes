"""P2: IronRDP Gateway preflight endpoint tests."""
import json
import os
import tempfile

_TEST_DIR = tempfile.mkdtemp(prefix='nexus-p2-tests-')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TEST_DIR, 'test.sqlite'))
os.environ.setdefault('NEXUS_SECRET_KEY', 'test-secret-key-not-for-production')
os.environ.setdefault('NEXUS_SECURE_COOKIES', '0')
os.environ.pop('NEXUS_RDP_CREDENTIALS', None)

import pytest  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

from app.main import (  # noqa: E402
    Device,
    User,
    app as flask_app,
    db,
)
from app.sessions import create_server_session  # noqa: E402


@pytest.fixture()
def app_ctx():
    flask_app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    with flask_app.app_context():
        db.create_all()
        yield flask_app
        db.session.remove()
        db.drop_all()


def _user():
    u = User(email='p2@example.com', password_hash='x', role='operator',
             active=True, totp_enabled=True)
    db.session.add(u)
    db.session.commit()
    return u


def _device(owner_id):
    d = Device(name='rdp-box', host='10.0.0.9', protocol='RDP', owner_id=owner_id,
               validated_addresses='["10.0.0.9"]')
    db.session.add(d)
    db.session.commit()
    return d


def _sign_in(client, uid):
    token = create_server_session(uid)
    with client.session_transaction() as sess:
        sess['uid'] = uid
        sess['sid'] = token
        sess['sv'] = 0
        sess['mfa_verified'] = True
        sess['login_at'] = __import__('time').time()
    return token


def test_preflight_disabled_by_default(app_ctx):
    owner = _user()
    device = _device(owner.id)
    client = flask_app.test_client()
    _sign_in(client, owner.id)
    flask_app.config['NEXUS_RDP_PROVIDER'] = 'guacamole'
    resp = client.post(f'/api/devices/{device.id}/rdp-preflight')
    assert resp.status_code == 404


def test_preflight_requires_proxy_url(app_ctx):
    owner = _user()
    device = _device(owner.id)
    client = flask_app.test_client()
    _sign_in(client, owner.id)
    flask_app.config['NEXUS_RDP_PROVIDER'] = 'ironrdp'
    flask_app.config['NEXUS_IRONRDP_PROXY_URL'] = ''
    resp = client.post(f'/api/devices/{device.id}/rdp-preflight')
    assert resp.status_code == 503


def test_preflight_happy_path(app_ctx, monkeypatch, tmp_path):
    owner = _user()
    device = _device(owner.id)
    client = flask_app.test_client()
    _sign_in(client, owner.id)

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_path = tmp_path / 'prov.pem'
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    flask_app.config.update(
        NEXUS_RDP_PROVIDER='ironrdp',
        NEXUS_IRONRDP_PROXY_URL='wss://gateway.example/jet/rdp',
        NEXUS_IRONRDP_PROVISIONER_KEY_FILE=str(key_path),
        NEXUS_IRONRDP_GATEWAY_ID='gw1',
        NEXUS_IRONRDP_PREFLIGHT_VERIFY=False,
    )
    # Stored RDP credential for device id (env-based store).
    store = {str(device.id): {'host': '10.0.0.9', 'username': 'Administrator',
                              'password': 'real-secret'}}
    monkeypatch.setenv('NEXUS_RDP_CREDENTIALS', json.dumps(store))
    # Mock Gateway preflight.
    import app.ironrdp as ironrdp
    monkeypatch.setattr(ironrdp, 'provision_credentials',
                        lambda app, tok, u, p: ('nexus-proxy', 'proxy-pass'))

    resp = client.post(f'/api/devices/{device.id}/rdp-preflight')
    assert resp.status_code == 200, resp.get_data(as_text=True)
    payload = resp.get_json()
    assert payload['kind'] == 'ironrdp'
    assert payload['proxy_url'] == 'wss://gateway.example/jet/rdp'
    assert payload['destination'] == '10.0.0.9:3389'
    assert payload['username'] == 'nexus-proxy'
    assert payload['password'] == 'proxy-pass'
    assert 'real-secret' not in json.dumps(payload)
