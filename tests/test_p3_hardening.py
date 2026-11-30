"""P3 hardening: protocol-scoped grants and remote MFA gate (unit level)."""
import os
import tempfile

_TEST_DIR = tempfile.mkdtemp(prefix='nexus-p3-tests-')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TEST_DIR, 'test.sqlite'))
os.environ.setdefault('NEXUS_SECRET_KEY', 'test-secret-key-not-for-production')
os.environ.setdefault('NEXUS_SECURE_COOKIES', '0')

import pytest  # noqa: E402

from app.main import (  # noqa: E402
    Device,
    DeviceShare,
    User,
    app as flask_app,
    db,
)
from app.remote_gateway import (  # noqa: E402
    RemoteMfaRequired,
    RemoteProtocolNotAllowed,
    validate_remote_connect,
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


def _user(email, totp_enabled=False):
    u = User(email=email, password_hash='x', role='operator', active=True,
             totp_enabled=totp_enabled)
    db.session.add(u)
    db.session.commit()
    return u


def _device(owner_id, protocol='RDP'):
    d = Device(name='d', host='10.0.0.7', protocol=protocol, owner_id=owner_id,
               validated_addresses='["10.0.0.7"]')
    db.session.add(d)
    db.session.commit()
    return d


def test_remote_requires_enrolled_mfa(app_ctx):
    owner = _user('owner@example.com', totp_enabled=False)
    device = _device(owner.id)
    token = create_server_session(owner.id)
    with pytest.raises(RemoteMfaRequired):
        validate_remote_connect(token, device.id, 'rdp')


def test_protocol_scoped_grant_blocks_other_protocol(app_ctx):
    owner = _user('o@example.com', totp_enabled=True)
    recipient = _user('r@example.com', totp_enabled=True)
    device = _device(owner.id, protocol='RDP')
    db.session.add(DeviceShare(device_id=device.id, user_id=recipient.id,
                              permission='read', protocols=['vnc']))
    db.session.commit()
    token = create_server_session(recipient.id)
    with pytest.raises(RemoteProtocolNotAllowed):
        validate_remote_connect(token, device.id, 'rdp')


def test_protocol_scoped_grant_allows_listed_protocol(app_ctx):
    owner = _user('o2@example.com', totp_enabled=True)
    recipient = _user('r2@example.com', totp_enabled=True)
    device = _device(owner.id, protocol='VNC')
    db.session.add(DeviceShare(device_id=device.id, user_id=recipient.id,
                              permission='read', protocols=['vnc']))
    db.session.commit()
    token = create_server_session(recipient.id)
    target = validate_remote_connect(token, device.id, 'vnc')
    assert target.protocol == 'vnc'


def test_owner_unrestricted_by_share_protocols(app_ctx):
    owner = _user('owner3@example.com', totp_enabled=True)
    device = _device(owner.id, protocol='RDP')
    token = create_server_session(owner.id)
    target = validate_remote_connect(token, device.id, 'rdp')
    assert target.protocol == 'rdp'
