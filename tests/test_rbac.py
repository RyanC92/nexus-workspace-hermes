"""RBAC matrix tests for device/group operations.

Matrix under test (group-scoped roles):
  owner   -> manage members, share/revoke any group-member device
  admin   -> manage members, share/revoke any group-member device
  operator-> share/revoke only devices they own
  auditor -> read-only
  none    -> 404 (never 403: non-members must not learn a group exists)

Global role `auditor` is read-only for every mutating API endpoint.
"""
import os
import re
import tempfile
from urllib.parse import urlparse

# Configure the app before importing it, mirroring tests/test_inventory.py.
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-rbac-tests-')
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
from werkzeug.exceptions import HTTPException  # noqa: E402

from app.authz import AUDITOR_READ_ONLY, actor_group_role, require_group_perm  # noqa: E402
from app.main import (  # noqa: E402
    Device,
    Group,
    GroupDevice,
    GroupMember,
    User,
    app as flask_app,
    db,
)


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


def csrf_token(client):
    response = client.get('/')
    assert response.status_code == 200
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match, 'workspace page must expose a CSRF token'
    return match.group(1).decode()


def post(client, url, payload, token):
    return client.post(url, json=payload, headers={'X-CSRFToken': token})


def delete(client, url, token):
    return client.delete(url, headers={'X-CSRFToken': token})


def create_device(client, token, name='rbac-box', host='10.0.0.7', protocol='SSH'):
    response = post(client, '/api/devices', {'name': name, 'host': host, 'protocol': protocol}, token)
    assert response.status_code == 201, response.data
    return response.get_json()


def build_group(client, owner_id):
    """Owner creates a group through the API; returns (group_id, member ids)."""
    login(client, owner_id)
    token = csrf_token(client)
    group_id = post(client, '/api/groups', {'name': 'RBAC'}, token).get_json()['id']
    roles = {'admin': 'admin@example.com', 'operator': 'operator@example.com',
             'auditor': 'group-auditor@example.com'}
    ids = {}
    for role, email in roles.items():
        uid = make_user(email)
        response = post(client, '/api/groups/%d/members' % group_id,
                        {'user_id': uid, 'role': role}, token)
        assert response.status_code == 200, response.data
        ids[role] = uid
    return group_id, ids


def test_auditor_cannot_create_device(client):
    auditor = make_user('auditor@example.com', role='auditor')
    owner = make_user('owner@example.com')

    login(client, auditor)
    token = csrf_token(client)
    assert post(client, '/api/devices',
                {'name': 'x', 'host': 'h1.local', 'protocol': 'SSH'}, token).status_code == 403
    assert post(client, '/api/groups', {'name': 'nope'}, token).status_code == 403
    assert db.session.query(Device).count() == 0
    assert db.session.query(Group).count() == 0

    login(client, owner)
    token = csrf_token(client)
    assert post(client, '/api/devices',
                {'name': 'x', 'host': 'h1.local', 'protocol': 'SSH'}, token).status_code == 201


def test_operator_cannot_share_without_ownership_or_admin(client):
    owner = make_user('owner@example.com')
    group_id, ids = build_group(client, owner)
    operator = ids['operator']

    login(client, owner)
    token = csrf_token(client)
    owner_device = create_device(client, token, name='owner-box', host='10.0.0.11')
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': owner_device['id']}, token).status_code == 200

    login(client, operator)
    operator_token = csrf_token(client)
    # A member operator may not share another user's device.
    response = post(client, '/api/groups/%d/devices' % group_id,
                    {'device_id': owner_device['id']}, operator_token)
    assert response.status_code in (403, 404)
    assert db.session.query(GroupDevice).filter_by(device_id=owner_device['id']).count() == 1

    # ...but may share a device they own.
    own_device = create_device(client, operator_token, name='operator-box', host='10.0.0.12')
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': own_device['id']}, operator_token).status_code == 200


def test_non_member_gets_404_not_403(client):
    owner = make_user('owner@example.com')
    outsider = make_user('outsider@example.com')
    login(client, owner)
    token = csrf_token(client)
    device = create_device(client, token, name='owner-box')
    group_id = post(client, '/api/groups', {'name': 'Private'}, token).get_json()['id']
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': device['id']}, token).status_code == 200

    login(client, outsider)
    outsider_token = csrf_token(client)
    attempts = [
        post(client, '/api/groups/%d/members' % group_id,
             {'user_id': outsider}, outsider_token),
        post(client, '/api/groups/%d/devices' % group_id,
             {'device_id': device['id']}, outsider_token),
        delete(client, '/api/groups/%d/members/%d' % (group_id, owner), outsider_token),
        delete(client, '/api/groups/%d/devices/%d' % (group_id, device['id']), outsider_token),
    ]
    for response in attempts:
        assert response.status_code == 404, response.status_code
    # Non-members never see the group or its shared devices.
    assert client.get('/api/groups').get_json() == []
    assert client.get('/api/devices').get_json() == {'devices': []}


def test_group_role_matrix(client):
    owner = make_user('owner@example.com')
    group_id, ids = build_group(client, owner)
    admin, operator, auditor = ids['admin'], ids['operator'], ids['auditor']

    login(client, owner)
    token = csrf_token(client)
    owner_device = create_device(client, token, name='owner-box', host='10.0.0.21')
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': owner_device['id']}, token).status_code == 200

    # An operator-owned device is shared by the admin (owner/admin may share a
    # group member's device without taking ownership of it).
    login(client, operator)
    operator_token = csrf_token(client)
    operator_device = create_device(client, operator_token, name='operator-box', host='10.0.0.22')
    login(client, admin)
    admin_token = csrf_token(client)
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': operator_device['id']}, admin_token).status_code == 200
    # Admin: revokes another member's device and manages membership.
    assert delete(client, '/api/groups/%d/devices/%d' % (group_id, operator_device['id']),
                  admin_token).status_code == 200
    newcomer = make_user('newcomer@example.com')
    assert post(client, '/api/groups/%d/members' % group_id,
                {'user_id': newcomer}, admin_token).status_code == 200
    assert db.session.query(GroupMember).filter_by(
        group_id=group_id, user_id=newcomer).first() is not None
    assert delete(client, '/api/groups/%d/members/%d' % (group_id, newcomer),
                  admin_token).status_code == 200

    # Operator: cannot administer membership or revoke someone else's device.
    login(client, operator)
    operator_token = csrf_token(client)
    assert post(client, '/api/groups/%d/members' % group_id,
                {'email': 'operator2@example.com'}, operator_token).status_code == 403
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': owner_device['id']}, operator_token).status_code in (403, 404)
    assert delete(client, '/api/groups/%d/devices/%d' % (group_id, owner_device['id']),
                  operator_token).status_code == 403
    # Operator may share and revoke only the device it owns.
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': operator_device['id']}, operator_token).status_code == 200
    assert delete(client, '/api/groups/%d/devices/%d' % (group_id, operator_device['id']),
                  operator_token).status_code == 200

    # Admin revokes a device still linked to the group.
    login(client, admin)
    admin_token = csrf_token(client)
    assert delete(client, '/api/groups/%d/devices/%d' % (group_id, owner_device['id']),
                  admin_token).status_code == 200

    # Owner/admin may share a *member's* device, but never a non-member's:
    # otherwise group membership would leak another user's inventory.
    outsider = make_user('outsider@example.com')
    outsider_device = Device(name='outsider-box', host='10.0.0.99',
                             protocol='SSH', owner_id=outsider)
    db.session.add(outsider_device)
    db.session.commit()
    login(client, owner)
    owner_token = csrf_token(client)
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': outsider_device.id}, owner_token).status_code == 404
    assert db.session.query(GroupDevice).filter_by(
        device_id=outsider_device.id).first() is None

    # Auditor: read-only; can still read the group and its role.
    login(client, auditor)
    auditor_token = csrf_token(client)
    groups = client.get('/api/groups').get_json()
    assert [g['id'] for g in groups] == [group_id]
    assert groups[0]['role'] == 'auditor'
    own = create_device(client, auditor_token, name='auditor-box', host='10.0.0.24')
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': own['id']}, auditor_token).status_code == 403
    assert post(client, '/api/groups/%d/members' % group_id,
                {'email': 'someone@example.com'}, auditor_token).status_code == 403
    assert delete(client, '/api/groups/%d/members/%d' % (group_id, operator),
                  auditor_token).status_code == 403


def test_auditor_can_leave_group(client):
    owner = make_user('owner@example.com')
    auditor = make_user('auditor@example.com', role='auditor')
    login(client, owner)
    token = csrf_token(client)
    group_id = post(client, '/api/groups', {'name': 'Audited'}, token).get_json()['id']
    assert post(client, '/api/groups/%d/members' % group_id,
                {'user_id': auditor, 'role': 'auditor'}, token).status_code == 200

    login(client, auditor)
    auditor_token = csrf_token(client)
    # Read-only: cannot remove another member...
    assert delete(client, '/api/groups/%d/members/%d' % (group_id, owner),
                  auditor_token).status_code == 403
    # ...but self-leave is allowed (exit, not a group-content mutation).
    assert delete(client, '/api/groups/%d/members/%d' % (group_id, auditor),
                  auditor_token).status_code == 200
    assert db.session.query(GroupMember).filter_by(
        group_id=group_id, user_id=auditor).first() is None


def test_admin_cannot_remove_group_owner(client):
    owner = make_user('owner@example.com')
    group_id, ids = build_group(client, owner)
    admin = ids['admin']

    login(client, admin)
    token = csrf_token(client)
    response = delete(client, '/api/groups/%d/members/%d' % (group_id, owner), token)
    assert response.status_code == 400
    assert db.session.query(GroupMember).filter_by(
        group_id=group_id, user_id=owner).first() is not None


def test_actor_group_role_and_require_group_perm(app_ctx, client):
    owner = make_user('owner@example.com')
    group_id, ids = build_group(client, owner)
    outsider = make_user('outsider@example.com')
    group = db.session.get(Group, group_id)

    assert AUDITOR_READ_ONLY is True
    assert actor_group_role(group, owner) == 'owner'
    assert actor_group_role(group, ids['admin']) == 'admin'
    assert actor_group_role(group, ids['operator']) == 'operator'
    assert actor_group_role(group, ids['auditor']) == 'auditor'
    assert actor_group_role(group, outsider) == 'none'
    assert actor_group_role(None, owner) == 'none'

    assert require_group_perm(group_id, ids['admin'], 'manage_members').id == group_id
    with pytest.raises(HTTPException) as exc:
        require_group_perm(group_id, ids['operator'], 'manage_members')
    assert exc.value.code == 403
    with pytest.raises(HTTPException) as exc:
        require_group_perm(group_id, outsider, 'read')
    assert exc.value.code == 404
    with pytest.raises(HTTPException) as exc:
        require_group_perm(99999, owner, 'read')
    assert exc.value.code == 404
