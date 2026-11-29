"""SSRF/egress tests: device hosts must never reach intranet or metadata addresses.

Task 4 makes `POST /api/devices` validate the destination instead of trusting
the syntax-only `valid_host`: private, loopback, link-local, CGNAT and
cloud-metadata destinations are refused unless `NEXUS_EGRESS_ALLOWLIST`
names them, and a hostname whose DNS answers change between checks (a
rebinding attempt) is refused.

The suite-wide allowlist lives in `tests/conftest.py` and pins the private
hosts the inventory/RBAC/TOTP fixtures use. This module empties it per test
so the deny-by-default path is exercised, then sets only what a test needs.
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
from urllib.parse import urlparse

from cryptography.fernet import Fernet

# Configure the app before importing it, mirroring tests/test_inventory.py.
_TEST_DIR = tempfile.mkdtemp(prefix='nexus-ssrf-tests-')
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

from app.egress import (  # noqa: E402
    PROTOCOL_PORTS,
    is_ambiguous_ip_literal,
    is_host_allowed,
    is_port_allowed,
    resolve_and_validate,
    validate_allowlist_config,
)
from app.main import Device, PROTOCOLS, User, app as flask_app, db  # noqa: E402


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


@pytest.fixture(autouse=True)
def deny_by_default(monkeypatch):
    """Start every test with no egress allowlist; each test opts in as needed."""
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', '')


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


@pytest.fixture()
def device_client(client):
    uid = make_user('ssrf@example.com')
    login(client, uid)
    return client, csrf_token(client)


def post_device(client, token, host, name='ssrf-box', protocol='SSH'):
    return client.post('/api/devices',
                       json={'name': name, 'host': host, 'protocol': protocol},
                       headers={'X-CSRFToken': token})


def fake_getaddrinfo(plan):
    """Return a getaddrinfo replacement driven by per-host answer lists.

    plan maps a hostname to a list of answers; each answer is a list of
    addresses returned for one call. The last answer repeats, so a single
    entry models stable DNS and two entries model a rebinding flip.
    """
    remaining = {host.lower(): [list(answer) for answer in answers]
                 for host, answers in plan.items()}

    def _fake(host, port, *args, **kwargs):
        answers = remaining.get(host.lower())
        if not answers:
            raise socket.gaierror(socket.EAI_NONAME, 'name not known')
        addresses = answers.pop(0) if len(answers) > 1 else answers[0]
        result = []
        for address in addresses:
            if ':' in address:
                result.append((socket.AF_INET6, socket.SOCK_STREAM,
                               socket.IPPROTO_TCP, '',
                               (address, port or 0, 0, 0)))
            else:
                result.append((socket.AF_INET, socket.SOCK_STREAM,
                               socket.IPPROTO_TCP, '', (address, port or 0)))
        return result

    return _fake


@pytest.mark.parametrize('bad_host', [
    '10.0.0.5',             # RFC1918
    '172.16.0.9',           # RFC1918
    '192.168.1.1',          # RFC1918
    '169.254.169.254',      # cloud metadata (link-local)
    '100.100.100.200',      # cloud metadata (CGNAT)
    '127.0.0.1',            # loopback
    '0.0.0.0',              # unspecified
    '::1',                  # IPv6 loopback
    'fe80::1',              # IPv6 link-local
    'fd00:ec2::254',        # IPv6 metadata (ULA)
    '2130706433',           # 127.0.0.1 as an integer
    '0x7f.0.0.1',           # 127.0.0.1 in hex form
    '127.1',                # 127.0.0.1 short form
    '::ffff:10.0.0.5',      # IPv4-mapped RFC1918
    '::ffff:127.0.0.1',     # IPv4-mapped loopback
])
def test_intranet_and_metadata_hosts_rejected(device_client, bad_host):
    client, token = device_client
    response = post_device(client, token, bad_host)
    assert response.status_code == 400, (bad_host, response.get_json())


def test_public_literal_allowed(device_client):
    client, token = device_client
    response = post_device(client, token, '93.184.216.34')
    assert response.status_code == 201, response.get_json()


def test_create_device_persists_validated_addresses(device_client, monkeypatch):
    """The create-time pin is stored, but never returned by the API."""
    client, token = device_client
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', '10.0.0.5')
    response = post_device(client, token, '10.0.0.5')
    assert response.status_code == 201, response.get_json()

    body = response.get_json()
    assert {'id', 'name', 'host', 'protocol', 'owner'} <= set(body)
    assert 'validated_addresses' not in body
    stored = db.session.get(Device, body['id'])
    assert json.loads(stored.validated_addresses) == ['10.0.0.5']


def test_create_device_persists_every_validated_answer(device_client, monkeypatch):
    """Both lookups' public round-robin answers are kept, sorted for stability."""
    client, token = device_client
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'allowed.example.com')
    monkeypatch.setattr(
        socket, 'getaddrinfo',
        fake_getaddrinfo({'allowed.example.com': [['93.184.216.35'],
                                                  ['93.184.216.34']]}))
    response = post_device(client, token, 'allowed.example.com')
    assert response.status_code == 201, response.get_json()

    stored = db.session.get(Device, response.get_json()['id'])
    assert json.loads(stored.validated_addresses) == [
        '93.184.216.34', '93.184.216.35']


def test_split_horizon_name_stores_null_not_empty_list(device_client, monkeypatch):
    """No address was validated, so stored=None (not '[]') is persisted.

    resolve_validated_address(stored=None) re-resolves under the policy; an
    empty stored set would refuse every answer.
    """
    client, token = device_client
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'jump.internal')
    monkeypatch.setattr(socket, 'getaddrinfo', fake_getaddrinfo({}))
    response = post_device(client, token, 'jump.internal')
    assert response.status_code == 201, response.get_json()

    body = response.get_json()
    stored = db.session.get(Device, body['id'])
    assert stored.validated_addresses is None
    assert 'validated_addresses' not in body


def test_dns_rebind_rejected(device_client, monkeypatch):
    """A name that answers public then private must not be stored."""
    client, token = device_client
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'allowed.example.com')
    monkeypatch.setattr(
        socket, 'getaddrinfo',
        fake_getaddrinfo({'allowed.example.com': [['93.184.216.34'], ['10.0.0.9']]}))
    assert post_device(client, token, 'allowed.example.com').status_code == 400


def test_hostname_pointing_into_intranet_rejected(device_client, monkeypatch):
    client, token = device_client
    monkeypatch.setattr(
        socket, 'getaddrinfo',
        fake_getaddrinfo({'evil.example.com': [['10.0.0.9']]}))
    assert post_device(client, token, 'evil.example.com').status_code == 400


def test_all_answers_must_pass(device_client, monkeypatch):
    """One private A/AAAA record poisons the whole name, even alongside a public one."""
    client, token = device_client
    monkeypatch.setattr(
        socket, 'getaddrinfo',
        fake_getaddrinfo({'mixed.example.com': [['93.184.216.34', '10.0.0.9']]}))
    assert post_device(client, token, 'mixed.example.com').status_code == 400


def test_unresolvable_hostname_rejected(device_client, monkeypatch):
    client, token = device_client
    monkeypatch.setattr(
        socket, 'getaddrinfo',
        fake_getaddrinfo({}))  # every lookup raises gaierror
    assert post_device(client, token, 'ghost.example.com').status_code == 400


def test_allowlisted_private_literal_allowed(device_client, monkeypatch):
    client, token = device_client
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', '10.0.0.5, 127.0.0.0/8')
    assert post_device(client, token, '10.0.0.5', name='a').status_code == 201
    assert post_device(client, token, '127.0.0.1', name='b').status_code == 201


def test_allowlisted_name_resolving_public_allowed(device_client, monkeypatch):
    client, token = device_client
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'allowed.example.com')
    monkeypatch.setattr(
        socket, 'getaddrinfo',
        fake_getaddrinfo({'allowed.example.com': [['93.184.216.34']]}))
    assert post_device(client, token, 'allowed.example.com').status_code == 201


def test_allowlisted_unresolvable_name_allowed(device_client, monkeypatch):
    """Operators may pin names the app container cannot resolve (split DNS)."""
    client, token = device_client
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'jump.internal')
    monkeypatch.setattr(socket, 'getaddrinfo', fake_getaddrinfo({}))
    assert post_device(client, token, 'jump.internal').status_code == 201


def test_allowlisted_name_does_not_authorize_private_address(device_client, monkeypatch):
    """A name entry trusts the name, not whatever it happens to resolve to."""
    client, token = device_client
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'internal.example.com')
    monkeypatch.setattr(
        socket, 'getaddrinfo',
        fake_getaddrinfo({'internal.example.com': [['10.0.0.9']]}))
    assert post_device(client, token, 'internal.example.com').status_code == 400


def test_is_host_allowed_matches_names_and_networks(monkeypatch):
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'Jump.Internal., 10.0.0.0/8')
    assert is_host_allowed('jump.internal')
    assert is_host_allowed('10.1.2.3')
    assert not is_host_allowed('11.0.0.1')
    assert not is_host_allowed('other.internal')


def test_is_host_allowed_ignores_malformed_entries(monkeypatch):
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', 'not-a-network/999, 10.0.0.5')
    assert is_host_allowed('10.0.0.5')
    assert not is_host_allowed('10.0.0.6')


def test_protocol_port_whitelist():
    assert is_port_allowed('SSH', 22)
    assert is_port_allowed('rdp', '3389')
    assert not is_port_allowed('SSH', 6379)
    assert not is_port_allowed('TELNET', 23)
    assert not is_port_allowed('SSH', 0)
    assert not is_port_allowed('SSH', 65536)
    assert not is_port_allowed('SSH', None)
    assert not is_port_allowed('SSH', True)


def test_resolve_and_validate_enforces_protocol_and_port(monkeypatch):
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', '10.0.0.5')
    assert resolve_and_validate('10.0.0.5', protocol='SSH', port=22)
    assert not resolve_and_validate('10.0.0.5', protocol='SSH', port=6379)
    assert not resolve_and_validate('10.0.0.5', protocol='TELNET', port=23)
    # A port with no protocol has no whitelist to consult.
    assert not resolve_and_validate('10.0.0.5', port=22)


def test_legacy_numeric_forms_are_ambiguous():
    for value in ('2130706433', '0x7f.0.0.1', '127.1', '017700000001'):
        assert is_ambiguous_ip_literal(value), value
        assert not resolve_and_validate(value), value
    for value in ('10.0.0.5', 'prod-app-01.local', '::1'):
        assert not is_ambiguous_ip_literal(value), value


def test_different_public_answers_both_allowed(device_client, monkeypatch):
    """Round-robin DNS is not rebinding: every address in either lookup is public."""
    client, token = device_client
    monkeypatch.setattr(
        socket, 'getaddrinfo',
        fake_getaddrinfo({'roundrobin.example.com': [['93.184.216.34'], ['93.184.216.35']]}))
    assert post_device(client, token, 'roundrobin.example.com').status_code == 201


def test_error_body_does_not_disclose_the_destination(device_client):
    client, token = device_client
    response = post_device(client, token, '169.254.169.254')
    assert response.status_code == 400
    # Generic body: never echo the host or name the matched block range.
    assert response.get_json() == {'error': 'host is not a permitted destination'}


def test_host_bits_cidr_entry_is_not_honoured(monkeypatch):
    """A network entry with host bits set is a config error, not a wider allow."""
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', '10.1.2.3/8')
    assert not is_host_allowed('10.0.0.5')


def test_validate_allowlist_config_ignores_malformed_entries_in_dev(monkeypatch):
    monkeypatch.delenv('NEXUS_ENV', raising=False)
    monkeypatch.setenv('NEXUS_EGRESS_ALLOWLIST', '10.0.0.0/33, jump.internal, 10.0.0.0/8')
    assert validate_allowlist_config() == ('10.0.0.0/33',)


def _import_app_main(tmp_path, name, extra_env):
    env = os.environ.copy()
    env.update({
        'DATABASE_URL': 'sqlite:///' + str(tmp_path / (name + '.sqlite')),
        'NEXUS_SECRET_KEY': 'x' * 32,
        'NEXUS_TOTP_KEK': Fernet.generate_key().decode(),
        # Task 5: production refuses per-worker rate-limit counters. Nothing
        # connects at import, so any redis URL satisfies this gate.
        'RATELIMIT_STORAGE_URI': 'redis://127.0.0.1:1/0',
    })
    env.update(extra_env)
    return subprocess.run(
        [sys.executable, '-c', 'import app.main'],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        env=env, capture_output=True, text=True, timeout=60)


def test_production_fails_fast_on_malformed_allowlist(tmp_path):
    failed = _import_app_main(
        tmp_path, 'bad-allowlist',
        {'NEXUS_ENV': 'production', 'NEXUS_EGRESS_ALLOWLIST': '10.0.0.0/33'})
    assert failed.returncode != 0, failed.stderr
    assert 'NEXUS_EGRESS_ALLOWLIST' in failed.stderr

    # Positive control: the same environment with valid entries starts.
    ok = _import_app_main(
        tmp_path, 'good-allowlist',
        {'NEXUS_ENV': 'development',
         'NEXUS_EGRESS_ALLOWLIST': '10.0.0.0/8,jump.internal,93.184.216.34'})
    assert ok.returncode == 0, ok.stderr


def test_protocol_port_whitelist_matches_supported_protocols():
    assert {name.upper() for name in PROTOCOLS.values()} == set(PROTOCOL_PORTS)
    for name in PROTOCOLS.values():
        ports = PROTOCOL_PORTS[name.upper()]
        assert ports, name
        assert all(is_port_allowed(name, port) for port in ports), name
    # Mixed-case protocol names must resolve through the whitelist.
    assert is_port_allowed('RustDesk', 21116)
    assert is_port_allowed('Guacamole', 8443)
    assert not is_port_allowed('Guacamole', 22)
