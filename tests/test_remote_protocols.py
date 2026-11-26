"""P1 protocol brokers: SSH stub, VNC through Guacamole, RustDesk deep link."""
import hashlib
import uuid
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest

PASSWORD = "correct horse battery staple"
ADMIN_PASS = "guac-admin-pass-should-never-leak"
GUAC_URL = "https://guac.example.test/guacamole"


@pytest.fixture()
def make_user(app):
    def _make(role="operator", active=True, mfa=True):
        from app.main import User, db, encrypt_secret, ph, totp_fernet

        secret = pyotp.random_base32()
        with app.app_context():
            user = User(
                email=f"{uuid.uuid4().hex}@example.test",
                password_hash=ph.hash(PASSWORD),
                role=role,
                active=active,
                totp_enabled=mfa,
                totp_secret=encrypt_secret(totp_fernet, secret) if mfa else None,
            )
            db.session.add(user)
            db.session.commit()
            return SimpleNamespace(id=user.id, email=user.email, password=PASSWORD, secret=secret)

    return _make


def login(client, user):
    response = client.post("/login", data={"email": user.email, "password": user.password})
    assert response.status_code == 302
    assert "/mfa" in response.headers["Location"]
    return client.post("/mfa", data={"code": pyotp.TOTP(user.secret).now()})


@pytest.fixture()
def guac_env(monkeypatch):
    monkeypatch.setenv("GUAC_API_URL", GUAC_URL)
    monkeypatch.setenv("GUAC_ADMIN_USER", "nexus-broker")
    monkeypatch.setenv("GUAC_ADMIN_PASS", ADMIN_PASS)
    monkeypatch.setenv("GUAC_TOKEN_TTL", "60")


@pytest.fixture()
def fake_guac(monkeypatch):
    import app.main as main

    calls = {}

    def fake_auth(config):
        calls["admin_user"] = config["admin_user"]
        return "short-lived-gateway-token", "postgresql"

    def fake_connection(config, auth_token, data_source, connection_id):
        calls["auth_token"] = auth_token
        calls["data_source"] = data_source
        calls["connection_id"] = connection_id
        return {"identifier": connection_id}

    monkeypatch.setattr(main, "_guac_authenticate", fake_auth)
    monkeypatch.setattr(main, "_guac_fetch_connection", fake_connection)
    return calls


@pytest.fixture(autouse=True)
def default_known_hosts_env(monkeypatch):
    # The default is strict; make the test independent of the shell.
    monkeypatch.delenv("SSH_KNOWN_HOSTS_STRICT", raising=False)


def create_device(client, protocol, name="target-01", host=None, **payload):
    body = {"name": name, "protocol": protocol}
    if host is not None:
        body["host"] = host
    body.update(payload)
    response = client.post("/api/devices", json=body)
    assert response.status_code == 201, response.get_json()
    return response.get_json()


def share_read(client, device_id, user_id):
    response = client.post(f"/api/devices/{device_id}/shares",
                           json={"user_id": user_id, "permission": "read"})
    assert response.status_code == 200, response.get_json()


def session_row(app, session_id):
    from app.main import RemoteSession, db

    with app.app_context():
        return db.session.get(RemoteSession, session_id)


def audit_events(app, user_id):
    from app.main import Audit

    with app.app_context():
        return [row.event for row in Audit.query.filter_by(user_id=user_id).all()]


# --- SSH --------------------------------------------------------------------------

def test_ssh_launch_requires_control_access(app, client, make_user):
    owner = make_user()
    viewer = make_user()
    stranger = make_user()
    login(client, owner)
    device = create_device(client, "ssh", host="10.0.0.5")
    share_read(client, device["id"], viewer.id)

    stranger_client = app.test_client()
    login(stranger_client, stranger)
    assert stranger_client.post(f"/api/devices/{device['id']}/ssh-launch").status_code == 403

    viewer_client = app.test_client()
    login(viewer_client, viewer)
    assert viewer_client.post(f"/api/devices/{device['id']}/ssh-launch").status_code == 403


def test_ssh_launch_rejects_unvalidated_host(app, client, make_user):
    user = make_user()
    from app.main import Device, db

    with app.app_context():
        device = Device(name="metadata", protocol="ssh", host="169.254.169.254", owner_id=user.id)
        db.session.add(device)
        db.session.commit()
        device_id = device.id

    login(client, user)
    response = client.post(f"/api/devices/{device_id}/ssh-launch")
    assert response.status_code == 400
    assert response.get_json()["error"] == "host is not permitted"
    assert "ssh_launch_rejected" in audit_events(app, user.id)


def test_ssh_launch_creates_real_session_and_stub(app, client, make_user):
    user = make_user()
    login(client, user)
    device = create_device(client, "ssh", host="10.0.0.5")

    response = client.post(f"/api/devices/{device['id']}/ssh-launch")
    assert response.status_code == 200, response.get_json()
    payload = response.get_json()
    assert payload["websocket_url"] == f"/ssh/{payload['session_id']}"
    assert payload["protocol"] == "ssh"
    assert payload["transport"] == "pending"
    assert payload["known_hosts_mode"] == "strict"
    assert payload["expires_in"] == 3600
    assert PASSWORD not in response.get_data(as_text=True)

    with app.app_context():
        row = session_row(app, payload["session_id"])
        assert row.status == "active"
        assert row.protocol == "ssh"
        assert row.user_id == user.id
        assert row.device_id == device["id"]
        assert row.guac_token_ref is None
    assert "session_start" in audit_events(app, user.id)


def test_ssh_launch_strict_rejects_browser_supplied_host_key(app, client, make_user):
    user = make_user()
    login(client, user)
    device = create_device(client, "ssh", host="10.0.0.5")

    rejected = client.post(f"/api/devices/{device['id']}/ssh-launch",
                           json={"host_key": "ssh-ed25519 AAAAattacker"})
    assert rejected.status_code == 400
    assert "known-host" in rejected.get_json()["error"]
    assert "ssh_launch_rejected" in audit_events(app, user.id)


def test_ssh_known_hosts_policy_can_be_relaxed_explicitly(app, client, make_user, monkeypatch):
    monkeypatch.setenv("SSH_KNOWN_HOSTS_STRICT", "0")
    user = make_user()
    login(client, user)
    device = create_device(client, "ssh", host="10.0.0.5")

    response = client.post(f"/api/devices/{device['id']}/ssh-launch")
    assert response.status_code == 200
    assert response.get_json()["known_hosts_mode"] == "accept-new"


def test_ssh_launch_rejects_wrong_protocol_and_missing_host(app, client, make_user):
    user = make_user()
    login(client, user)
    rdp = create_device(client, "rdp", name="win", host="10.0.0.9")
    assert client.post(f"/api/devices/{rdp['id']}/ssh-launch").status_code == 400

    with app.app_context():
        from app.main import Device, db

        device = Device(name="no-host", protocol="ssh", host=None, owner_id=user.id)
        db.session.add(device)
        db.session.commit()
        device_id = device.id
    assert client.post(f"/api/devices/{device_id}/ssh-launch").status_code == 400


def test_ssh_attach_gate_and_lifecycle(app, client, make_user):
    owner = make_user()
    stranger = make_user()
    login(client, owner)
    device = create_device(client, "ssh", host="10.0.0.5")
    payload = client.post(f"/api/devices/{device['id']}/ssh-launch").get_json()
    url = payload["websocket_url"]

    anonymous = app.test_client().get(url)
    assert anonymous.status_code == 302
    assert "/login" in anonymous.headers["Location"]

    stranger_client = app.test_client()
    login(stranger_client, stranger)
    assert stranger_client.get(url).status_code == 404

    pending = client.get(url)
    assert pending.status_code == 501
    assert pending.get_json()["error"] == "ssh_transport_pending"

    assert client.delete(f"/api/sessions/{payload['session_id']}/close").status_code == 200
    closed = client.get(url)
    assert closed.status_code == 410
    assert closed.get_json()["error"] == "session_closed"

    second = client.post(f"/api/devices/{device['id']}/ssh-launch").get_json()
    from app.main import RemoteSession, _utcnow, db

    with app.app_context():
        row = db.session.get(RemoteSession, second["session_id"])
        row.expires_at = _utcnow() - timedelta(seconds=1)
        db.session.commit()
    expired = client.get(second["websocket_url"])
    assert expired.status_code == 410
    assert expired.get_json()["error"] == "session_expired"


# --- VNC --------------------------------------------------------------------------

def test_vnc_launch_reuses_guac_gate(app, client, make_user, guac_env, fake_guac):
    user = make_user()
    login(client, user)
    device = create_device(client, "vnc", host="10.0.0.20", guac_connection_id="vnc-lab-conn")

    response = client.post(f"/api/devices/{device['id']}/vnc-launch")
    assert response.status_code == 200, response.get_json()
    payload = response.get_json()
    assert f"/guac/{payload['session_id']}" in payload["launch_url"]
    assert payload["expires_in"] == 60
    assert ADMIN_PASS not in response.get_data(as_text=True)

    token = parse_qs(urlparse(payload["launch_url"]).query)["t"][0]
    with app.app_context():
        row = session_row(app, payload["session_id"])
        assert row.protocol == "vnc"
        assert row.guac_token_ref == hashlib.sha256(token.encode()).hexdigest()

    authorized = client.get(payload["launch_url"], follow_redirects=False)
    assert authorized.status_code == 302
    assert "id=vnc-lab-conn" in authorized.headers["Location"]
    assert fake_guac["connection_id"] == "vnc-lab-conn"
    assert "session_start" in audit_events(app, user.id)


def test_vnc_launch_requires_control_access(app, client, make_user, guac_env, fake_guac):
    owner = make_user()
    viewer = make_user()
    stranger = make_user()
    login(client, owner)
    device = create_device(client, "vnc", host="10.0.0.20", guac_connection_id="vnc-lab-conn")
    share_read(client, device["id"], viewer.id)

    stranger_client = app.test_client()
    login(stranger_client, stranger)
    assert stranger_client.post(f"/api/devices/{device['id']}/vnc-launch").status_code == 403

    viewer_client = app.test_client()
    login(viewer_client, viewer)
    assert viewer_client.post(f"/api/devices/{device['id']}/vnc-launch").status_code == 403


def test_vnc_launch_503_when_gateway_unconfigured(app, client, make_user, monkeypatch):
    for name in ("GUAC_API_URL", "GUAC_ADMIN_USER", "GUAC_ADMIN_PASS", "GUAC_TOKEN_TTL"):
        monkeypatch.delenv(name, raising=False)
    user = make_user()
    login(client, user)
    device = create_device(client, "vnc", host="10.0.0.20", guac_connection_id="vnc-lab-conn")

    response = client.post(f"/api/devices/{device['id']}/vnc-launch")
    assert response.status_code == 503
    assert response.get_json()["error"] == "guac_unconfigured"
    assert ADMIN_PASS not in response.get_data(as_text=True)

    from app.main import RemoteSession

    with app.app_context():
        assert RemoteSession.query.filter_by(device_id=device["id"]).count() == 0


def test_vnc_launch_rejects_bad_host_and_protocol(app, client, make_user, guac_env, fake_guac):
    user = make_user()
    login(client, user)
    rdp = create_device(client, "rdp", name="win", host="10.0.0.9", guac_connection_id="win-conn")
    assert client.post(f"/api/devices/{rdp['id']}/vnc-launch").status_code == 400

    from app.main import Device, db

    with app.app_context():
        device = Device(name="metadata-vnc", protocol="vnc", host="169.254.169.254",
                        owner_id=user.id, guac_connection_id="meta-conn")
        db.session.add(device)
        db.session.commit()
        device_id = device.id
    rejected = client.post(f"/api/devices/{device_id}/vnc-launch")
    assert rejected.status_code == 400
    assert rejected.get_json()["error"] == "host is not permitted"


# --- RustDesk ---------------------------------------------------------------------

def test_rustdesk_launch_returns_client_url_without_session(app, client, make_user):
    user = make_user()
    login(client, user)
    device = create_device(client, "rustdesk", host="903188")

    response = client.post(f"/api/devices/{device['id']}/rustdesk-launch")
    assert response.status_code == 200, response.get_json()
    payload = response.get_json()
    assert payload["client_url"] == "rustdesk://903188"
    assert payload["protocol"] == "rustdesk"
    assert "instructions" in payload
    assert PASSWORD not in response.get_data(as_text=True)

    from app.main import RemoteSession

    with app.app_context():
        assert RemoteSession.query.filter_by(device_id=device["id"]).count() == 0
    assert "rustdesk_launch" in audit_events(app, user.id)


def test_rustdesk_launch_authz_id_and_protocol(app, client, make_user):
    owner = make_user()
    viewer = make_user()
    stranger = make_user()
    login(client, owner)
    device = create_device(client, "rustdesk", host="903188")
    share_read(client, device["id"], viewer.id)

    stranger_client = app.test_client()
    login(stranger_client, stranger)
    assert stranger_client.post(f"/api/devices/{device['id']}/rustdesk-launch").status_code == 403

    viewer_client = app.test_client()
    login(viewer_client, viewer)
    assert viewer_client.post(f"/api/devices/{device['id']}/rustdesk-launch").status_code == 403

    rdp = create_device(client, "rdp", name="win", host="10.0.0.9")
    assert client.post(f"/api/devices/{rdp['id']}/rustdesk-launch").status_code == 400

    invalid = client.post("/api/devices", json={"name": "bad-client", "protocol": "rustdesk",
                                                "host": "bad/id"})
    assert invalid.status_code == 400
    assert invalid.get_json()["error"] == "RustDesk ID is invalid"

    no_host = create_device(client, "rustdesk", name="no-id")
    assert client.post(f"/api/devices/{no_host['id']}/rustdesk-launch").status_code == 400


# --- session inventory ------------------------------------------------------------

def test_session_list_includes_ssh_and_vnc(app, client, make_user, guac_env, fake_guac):
    user = make_user()
    login(client, user)
    ssh = create_device(client, "ssh", name="linux", host="10.0.0.5")
    vnc = create_device(client, "vnc", name="lab", host="10.0.0.20", guac_connection_id="lab-conn")

    ssh_session = client.post(f"/api/devices/{ssh['id']}/ssh-launch").get_json()["session_id"]
    vnc_session = client.post(f"/api/devices/{vnc['id']}/vnc-launch").get_json()["session_id"]

    sessions = client.get("/api/sessions").get_json()["sessions"]
    by_id = {row["id"]: row for row in sessions}
    assert by_id[ssh_session]["protocol"] == "ssh"
    assert by_id[vnc_session]["protocol"] == "vnc"
    assert {ssh_session, vnc_session}.issubset(by_id)
