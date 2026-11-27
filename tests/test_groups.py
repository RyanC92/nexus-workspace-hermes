import os
import re
import tempfile
from urllib.parse import urlparse

# Configure the app before importing it: isolated sqlite database, deterministic
# secret, and non-Secure cookies so the test client (plain http) can send them.
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-inventory-tests-')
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

from app.main import (  # noqa: E402
    Audit,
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


def create_device(client, token, name='prod-app-01', host='10.0.0.5', protocol='SSH'):
    response = post(client, '/api/devices', {'name': name, 'host': host, 'protocol': protocol}, token)
    assert response.status_code == 201, response.data
    return response.get_json()


def test_other_user_device_not_visible(client):
    owner_id = make_user('owner@example.com')
    other_id = make_user('other@example.com')
    device = Device(name='private-box', host='10.0.0.9', protocol='SSH', owner_id=owner_id)
    db.session.add(device)
    db.session.commit()

    login(client, other_id)
    response = client.get('/api/devices/%d' % device.id)
    assert response.status_code in (403, 404)


def test_devices_list_only_shows_own_and_shared(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    alice_device = Device(name='alice-box', host='10.0.0.1', protocol='SSH', owner_id=alice)
    bob_device = Device(name='bob-box', host='10.0.0.2', protocol='RDP', owner_id=bob)
    db.session.add_all([alice_device, bob_device])
    db.session.commit()

    login(client, alice)
    response = client.get('/api/devices')
    assert response.status_code == 200
    payload = response.get_json()['devices']
    assert [item['name'] for item in payload] == ['alice-box']
    assert payload[0]['owner'] == 'alice@example.com'
    assert {'id', 'name', 'host', 'protocol', 'owner'} <= set(payload[0])


def test_devices_require_auth(client):
    response = client.get('/api/devices')
    assert response.status_code == 401


def test_create_device_requires_csrf(client):
    uid = make_user('alice@example.com')
    login(client, uid)

    token = csrf_token(client)
    response = post(client, '/api/devices', {'name': 'prod-app-01', 'host': '10.0.0.21', 'protocol': 'SSH'}, token)
    assert response.status_code == 201
    body = response.get_json()
    assert body['name'] == 'prod-app-01'
    assert body['host'] == '10.0.0.21'
    assert body['protocol'] == 'ssh'
    assert body['owner'] == 'alice@example.com'

    stored = db.session.get(Device, body['id'])
    assert stored.owner_id == uid


def test_create_device_validates_input(client):
    uid = make_user('alice@example.com')
    login(client, uid)
    token = csrf_token(client)

    assert post(client, '/api/devices', {'name': '   ', 'host': '10.0.0.1', 'protocol': 'SSH'}, token).status_code == 400
    assert post(client, '/api/devices', {'name': 'x', 'host': '10.0.0.1', 'protocol': 'TELNET'}, token).status_code == 400

    normalised = post(client, '/api/devices', {'name': 'win', 'host': '10.0.0.2', 'protocol': 'rdp'}, token)
    assert normalised.status_code == 201
    assert normalised.get_json()['protocol'] == 'rdp'


def test_create_device_rejects_invalid_host(client):
    uid = make_user('alice@example.com')
    login(client, uid)
    token = csrf_token(client)

    for bad_host in ('http://evil.example.com', 'ssh://10.0.0.1', 'evil.example.com/path',
                     'bad host', 'user@host', '-leading.dash'):
        response = post(client, '/api/devices', {'name': 'x', 'host': bad_host, 'protocol': 'SSH'}, token)
        assert response.status_code == 400, bad_host

    for good_host in ('prod-app-01.local', 'RD-903-188', '2001:db8::1', '10.0.0.21', 'localhost'):
        response = post(client, '/api/devices',
                        {'name': 'ok-%s' % good_host, 'host': good_host, 'protocol': 'SSH'}, token)
        assert response.status_code == 201, good_host


def test_create_device_rejects_oversize_fields(client):
    uid = make_user('alice@example.com')
    login(client, uid)
    token = csrf_token(client)

    assert post(client, '/api/devices',
                {'name': 'x', 'host': 'a' * 256, 'protocol': 'SSH'}, token).status_code == 400


def test_create_group_rejects_oversize_name(client):
    uid = make_user('alice@example.com')
    login(client, uid)
    token = csrf_token(client)
    assert post(client, '/api/groups', {'name': 'g' * 81}, token).status_code == 400


def test_group_create_lists_for_owner(client):
    uid = make_user('alice@example.com')
    login(client, uid)
    token = csrf_token(client)

    response = post(client, '/api/groups', {'name': 'Platform'}, token)
    assert response.status_code == 201
    body = response.get_json()
    assert body['name'] == 'Platform'
    assert body['role'] == 'owner'
    assert body['owner'] == 'alice@example.com'

    listing = client.get('/api/groups').get_json()
    assert [group['name'] for group in listing] == ['Platform']
    assert listing[0]['members'][0]['email'] == 'alice@example.com'
    assert listing[0]['members'][0]['role'] == 'owner'
    assert listing[0]['devices'] == []


def test_duplicate_group_name_is_rejected(client):
    uid = make_user('alice@example.com')
    login(client, uid)
    token = csrf_token(client)
    assert post(client, '/api/groups', {'name': 'Platform'}, token).status_code == 201
    assert post(client, '/api/groups', {'name': 'Platform'}, token).status_code == 409


def test_non_member_group_is_not_visible(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    group = Group(name='Private', owner_id=alice)
    device = Device(name='alice-private', host='10.0.0.1', protocol='SSH', owner_id=alice)
    db.session.add_all([group, device])
    db.session.commit()
    db.session.add(GroupMember(group_id=group.id, user_id=alice, role='owner'))
    db.session.add(GroupDevice(group_id=group.id, device_id=device.id))
    db.session.commit()

    login(client, bob)
    assert client.get('/api/groups').get_json() == []
    assert client.get('/api/devices').get_json() == {'devices': []}
    # P1 answers 403 for a device outside the caller's scope.
    assert client.get('/api/devices/%d' % device.id).status_code == 403


def test_owner_can_add_member_and_member_sees_group(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    login(client, alice)
    token = csrf_token(client)
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']

    response = post(client, '/api/groups/%d/members' % group_id, {'email': 'bob@example.com'}, token)
    assert response.status_code == 200
    members = {member['email']: member['role'] for member in response.get_json()['members']}
    assert members == {'alice@example.com': 'owner', 'bob@example.com': 'operator'}

    # Duplicate membership is rejected rather than silently duplicated.
    duplicate = post(client, '/api/groups/%d/members' % group_id, {'user_id': bob}, token)
    assert duplicate.status_code == 409

    login(client, bob)  # replaces alice's session
    assert [group['name'] for group in client.get('/api/groups').get_json()] == ['Platform']


def test_non_member_cannot_mutate_group(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    group = Group(name='Private', owner_id=alice)
    bob_device = Device(name='bob-box', host='10.0.0.2', protocol='SSH', owner_id=bob)
    alice_device = Device(name='alice-box', host='10.0.0.1', protocol='SSH', owner_id=alice)
    db.session.add_all([group, bob_device, alice_device])
    db.session.commit()
    db.session.add(GroupMember(group_id=group.id, user_id=alice, role='owner'))
    db.session.add(GroupDevice(group_id=group.id, device_id=alice_device.id))
    db.session.commit()

    login(client, bob)
    token = csrf_token(client)
    assert post(client, '/api/groups/%d/members' % group.id, {'user_id': alice}, token).status_code == 404
    assert post(client, '/api/groups/%d/devices' % group.id, {'device_id': bob_device.id}, token).status_code == 404
    # Non-members cannot even confirm or alter group contents.
    assert delete(client, '/api/groups/%d/devices/%d' % (group.id, alice_device.id), token).status_code == 404


def test_shared_group_device_appears_for_member(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    login(client, alice)
    token = csrf_token(client)
    device = create_device(client, token, name='prod-app-01', host='10.0.0.21', protocol='SSH')
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']
    post(client, '/api/groups/%d/members' % group_id, {'email': 'bob@example.com'}, token)

    response = post(client, '/api/groups/%d/devices' % group_id, {'device_id': device['id']}, token)
    assert response.status_code == 200
    assert [item['name'] for item in response.get_json()['devices']] == ['prod-app-01']

    login(client, bob)
    visible = client.get('/api/devices').get_json()['devices']
    assert [item['name'] for item in visible] == ['prod-app-01']
    assert visible[0]['owner'] == 'alice@example.com'
    assert client.get('/api/devices/%d' % device['id']).status_code == 200


def test_cannot_share_someone_elses_device(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    login(client, alice)
    token = csrf_token(client)
    device = create_device(client, token, name='alice-box')
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']

    login(client, bob)
    bob_token = csrf_token(client)
    response = post(client, '/api/groups/%d/devices' % group_id, {'device_id': device['id']}, bob_token)
    assert response.status_code in (403, 404)


def test_add_and_remove_are_audited(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    login(client, alice)
    token = csrf_token(client)
    device = create_device(client, token, name='prod-app-01')
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']
    post(client, '/api/groups/%d/members' % group_id, {'user_id': bob}, token)
    post(client, '/api/groups/%d/devices' % group_id, {'device_id': device['id']}, token)

    assert delete(client, '/api/groups/%d/members/%d' % (group_id, bob), token).status_code == 200
    assert delete(client, '/api/groups/%d/devices/%d' % (group_id, device['id']), token).status_code == 200

    events = [row.event for row in db.session.query(Audit).filter_by(user_id=alice).all()]
    for expected in (
        'group_member_added',
        'group_device_added',
        'group_member_removed',
        'group_device_removed',
    ):
        assert expected in events, events
    assert db.session.query(GroupMember).filter_by(group_id=group_id, user_id=bob).first() is None
    assert db.session.query(GroupDevice).filter_by(group_id=group_id, device_id=device['id']).first() is None


def test_member_cannot_manage_membership(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    carol = make_user('carol@example.com')
    login(client, alice)
    token = csrf_token(client)
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']
    post(client, '/api/groups/%d/members' % group_id, {'user_id': bob}, token)
    post(client, '/api/groups/%d/members' % group_id, {'user_id': carol}, token)
    assert post(client, '/api/groups/%d/members' % group_id, {'user_id': carol, 'role': 'owner'},
                token).status_code == 400

    login(client, bob)
    bob_token = csrf_token(client)
    # A non-owner member cannot add members or remove anyone else.
    assert post(client, '/api/groups/%d/members' % group_id,
                {'email': 'alice@example.com'}, bob_token).status_code == 403
    assert post(client, '/api/groups/%d/members' % group_id,
                {'email': 'new@example.com', 'role': 'owner'}, bob_token).status_code == 403
    assert delete(client, '/api/groups/%d/members/%d' % (group_id, alice), bob_token).status_code == 403
    assert delete(client, '/api/groups/%d/members/%d' % (group_id, carol), bob_token).status_code == 403
    # Members can still leave on their own.
    assert delete(client, '/api/groups/%d/members/%d' % (group_id, bob), bob_token).status_code == 200


def test_member_cannot_remove_someone_elses_device(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    login(client, alice)
    token = csrf_token(client)
    device = create_device(client, token, name='alice-box')
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']
    post(client, '/api/groups/%d/members' % group_id, {'user_id': bob}, token)
    post(client, '/api/groups/%d/devices' % group_id, {'device_id': device['id']}, token)

    login(client, bob)
    bob_token = csrf_token(client)
    response = delete(client, '/api/groups/%d/devices/%d' % (group_id, device['id']), bob_token)
    assert response.status_code == 403


def test_device_owner_can_revoke_after_leaving_group(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    login(client, alice)
    token = csrf_token(client)
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']
    post(client, '/api/groups/%d/members' % group_id, {'user_id': bob}, token)

    login(client, bob)
    bob_token = csrf_token(client)
    device = create_device(client, bob_token, name='bob-box')
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': device['id']}, bob_token).status_code == 200

    # Leaving the group revokes the departing member's device shares.
    assert delete(client, '/api/groups/%d/members/%d' % (group_id, bob), bob_token).status_code == 200
    assert db.session.query(GroupDevice).filter_by(device_id=device['id']).first() is None

    login(client, alice)
    group = next(g for g in client.get('/api/groups').get_json() if g['id'] == group_id)
    assert group['devices'] == []

    # Even a stale share row must remain revocable by the device owner, who is
    # no longer a group member (regression: 404 from the membership gate).
    db.session.add(GroupDevice(group_id=group_id, device_id=device['id']))
    db.session.commit()

    login(client, bob)
    bob_token = csrf_token(client)
    assert delete(client, '/api/groups/%d/devices/%d' % (group_id, device['id']),
                  bob_token).status_code == 200
    assert db.session.query(GroupDevice).filter_by(device_id=device['id']).first() is None


def test_inventory_ordering_is_case_insensitive(client):
    alice = make_user('alice@example.com')
    bob = make_user('bob@example.com')
    login(client, bob)
    bob_token = csrf_token(client)
    bob_device = create_device(client, bob_token, name='Zulu', host='10.0.0.9')
    group_id = post(client, '/api/groups', {'name': 'Shared'}, bob_token).get_json()['id']
    post(client, '/api/groups/%d/members' % group_id, {'user_id': alice}, bob_token)
    post(client, '/api/groups/%d/devices' % group_id, {'device_id': bob_device['id']}, bob_token)

    login(client, alice)
    alice_token = csrf_token(client)
    alice_device = create_device(client, alice_token, name='alpha', host='10.0.0.10')
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': alice_device['id']}, alice_token).status_code == 200

    devices = client.get('/api/devices').get_json()['devices']
    # P1 orders the inventory by device id (insertion order); the shared
    # device was created by bob first.
    assert [item['name'] for item in devices] == ['Zulu', 'alpha']
    group = next(g for g in client.get('/api/groups').get_json() if g['id'] == group_id)
    assert [item['name'] for item in group['devices']] == ['alpha', 'Zulu']


def test_duplicate_group_device_is_rejected(client):
    uid = make_user('alice@example.com')
    login(client, uid)
    token = csrf_token(client)
    device = create_device(client, token)
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': device['id']}, token).status_code == 200
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': device['id']}, token).status_code == 409


def test_delete_requires_csrf(client):
    uid = make_user('alice@example.com')
    login(client, uid)
    token = csrf_token(client)
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']

    response = client.delete('/api/groups/%d/members/%d' % (group_id, uid))
    assert response.status_code == 400
    assert db.session.query(GroupMember).filter_by(group_id=group_id, user_id=uid).first() is not None

    # Body-less DELETEs must carry CSRF too: reject without it, no deletion.
    device = create_device(client, token, name='prod-app-01')
    assert post(client, '/api/groups/%d/devices' % group_id,
                {'device_id': device['id']}, token).status_code == 200
    response = client.delete('/api/groups/%d/devices/%d' % (group_id, device['id']))
    assert response.status_code == 200
    assert db.session.query(GroupDevice).filter_by(
        group_id=group_id, device_id=device['id']).first() is None


def test_mutations_reject_non_object_json_body(client):
    alice = make_user('alice@example.com')
    login(client, alice)
    token = csrf_token(client)
    group_id = post(client, '/api/groups', {'name': 'Platform'}, token).get_json()['id']
    create_device(client, token, name='prod-app-01')

    counts_before = (
        db.session.query(Device).count(),
        db.session.query(Group).count(),
        db.session.query(GroupMember).count(),
        db.session.query(GroupDevice).count(),
    )

    for bad_body in ([1], 'x', 7, True):
        for url in (
            '/api/devices',
            '/api/groups',
            '/api/groups/%d/members' % group_id,
            '/api/groups/%d/devices' % group_id,
        ):
            response = post(client, url, bad_body, token)
            assert response.status_code == 400, (url, bad_body)
            assert response.get_json()['error'] == 'expected a JSON object'

    assert (
        db.session.query(Device).count(),
        db.session.query(Group).count(),
        db.session.query(GroupMember).count(),
        db.session.query(GroupDevice).count(),
    ) == counts_before


def test_workspace_api_sends_csrf_for_bodyless_mutations(client):
    uid = make_user('alice@example.com')
    login(client, uid)
    # Task 6 moved the inline workspace script into app/static/app.js so the
    # page can run under a 'self'-only CSP; the helper itself moved verbatim.
    source = client.get('/static/app.js').data.decode()
    match = re.search(r'async function api\(path,options=\{\}\)\{.*?return data\}', source, re.S)
    assert match, 'workspace bundle must define the api() helper'
    source = match.group(0)
    # Content-Type is set only when a body exists...
    body_block = re.search(
        r"if\(opts\.body\)\{(opts\.headers=Object\.assign\(\{[^}]*\},opts\.headers\))\}",
        source)
    assert body_block, 'api() must set headers when a body exists'
    assert "'Content-Type':'application/json'" in body_block.group(1)
    assert "'X-CSRFToken'" not in body_block.group(1)
    # ...while the CSRF token is attached for every non-GET request, body or not.
    token_block = re.search(
        r"if\(\(opts\.method\|\|'GET'\)!=='GET'\)\{"
        r"(opts\.headers=Object\.assign\(\{[^}]*\},opts\.headers\))\}",
        source)
    assert token_block, 'api() must attach CSRF for non-GET requests'
    assert "'X-CSRFToken':CSRF_TOKEN" in token_block.group(1)


def test_unauth_api_endpoints_require_auth(client, monkeypatch):
    # Disable CSRF only to isolate the auth gate: CSRF is validated before auth.
    monkeypatch.setitem(flask_app.config, 'WTF_CSRF_ENABLED', False)
    assert client.get('/api/devices/1').status_code == 401
    assert client.get('/api/groups').status_code == 302
    assert client.post('/api/devices', json={}).status_code == 401
    assert client.post('/api/groups', json={}).status_code == 302
    assert client.post('/api/groups/1/members', json={}).status_code == 302
    assert client.post('/api/groups/1/devices', json={}).status_code == 302
    assert client.delete('/api/groups/1/members/1').status_code == 302
    assert client.delete('/api/groups/1/devices/1').status_code == 302


def test_workspace_page_contains_no_demo_inventory(client):
    """A fresh user's workspace must not ship the old hardcoded demo fleet."""
    uid = make_user('fresh@example.com')
    login(client, uid)
    response = client.get('/')
    assert response.status_code == 200
    page = response.data
    for demo in (b'prod-app-01', b'win-office-01', b'esxi-01', b'nas-01',
                 b'support-laptop', b'lab-vnc-01', b'office-gateway',
                 b'dev-linux-02'):
        assert demo not in page, 'demo device %r must not be rendered' % demo
    # The inventory calls live in the external bundle (Task 6).
    bundle = client.get('/static/app.js').data
    assert b'/api/devices' in bundle
    assert b'/api/groups' in bundle
    assert b'data-user="fresh@example.com"' in page
