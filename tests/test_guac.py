"""Native RDP authorization: NEXUS decides before Guacamole sees a session."""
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


def create_rdp(client, **payload):
    body = {"name": "win-office-01", "protocol": "rdp", "host": "10.0.0.9",
            "guac_connection_id": "win-office-conn"}
    body.update(payload)
    response = client.post("/api/devices", json=body)
    assert response.status_code == 201, response.get_json()
    return response.get_json()


def launch(client, device_id):
    response = client.post(f"/api/devices/{device_id}/rdp-launch")
    assert response.status_code == 200, response.get_json()
    payload = response.get_json()
    token = parse_qs(urlparse(payload["launch_url"]).query)["t"][0]
    return payload, token


def test_rdp_launch_requires_control_access(app, client, make_user, guac_env):
    owner = make_user(role="operator")
    viewer = make_user(role="operator")
    stranger = make_user(role="operator")
    login(client, owner)
    device = create_rdp(client)
    client.post(f"/api/devices/{device['id']}/shares",
                json={"user_id": viewer.id, "permission": "read"})

    stranger_client = app.test_client()
    login(stranger_client, stranger)
    assert stranger_client.post(f"/api/devices/{device['id']}/rdp-launch").status_code == 403

    viewer_client = app.test_client()
    login(viewer_client, viewer)
    # Read-only sharing is not enough to start a remote-control session.
    assert viewer_client.post(f"/api/devices/{device['id']}/rdp-launch").status_code == 403


def test_rdp_launch_rejects_unvalidated_host(app, client, make_user, guac_env):
    user = make_user(role="operator")
    from app.main import Device, db

    with app.app_context():
        device = Device(name="metadata", protocol="rdp", host="169.254.169.254",
                        owner_id=user.id, guac_connection_id="metadata-conn")
        db.session.add(device)
        db.session.commit()
        device_id = device.id

    login(client, user)
    response = client.post(f"/api/devices/{device_id}/rdp-launch")
    assert response.status_code == 400
    assert response.get_json()["error"] == "host is not permitted"


def test_rdp_launch_503_when_gateway_unconfigured(app, client, make_user, monkeypatch):
    for name in ("GUAC_API_URL", "GUAC_ADMIN_USER", "GUAC_ADMIN_PASS", "GUAC_TOKEN_TTL"):
        monkeypatch.delenv(name, raising=False)
    user = make_user(role="operator")
    login(client, user)
    device = create_rdp(client)

    response = client.post(f"/api/devices/{device['id']}/rdp-launch")
    assert response.status_code == 503
    assert response.get_json()["error"] == "guac_unconfigured"
    assert ADMIN_PASS not in response.get_data(as_text=True)

    from app.main import RemoteSession

    with app.app_context():
        assert RemoteSession.query.count() == 0


def test_rdp_launch_creates_session_and_audit(app, client, make_user, guac_env, fake_guac):
    user = make_user(role="operator")
    login(client, user)
    device = create_rdp(client)

    payload, token = launch(client, device["id"])
    assert payload["session_id"] > 0
    assert payload["expires_in"] == 60
    assert f"/guac/{payload['session_id']}" in payload["launch_url"]

    body = client.post(f"/api/devices/{device['id']}/rdp-launch").get_data(as_text=True)
    assert ADMIN_PASS not in body
    assert "short-lived-gateway-token" not in body

    from app.main import Audit, Device, RemoteSession

    with app.app_context():
        session = db_session_get(RemoteSession, payload["session_id"])
        assert session.status == "active"
        assert session.user_id == user.id
        assert session.device_id == device["id"]
        assert session.protocol == "rdp"
        assert session.guac_token_ref == hashlib.sha256(token.encode()).hexdigest()
        assert session.guac_token_ref != token
        events = [row.event for row in Audit.query.filter_by(user_id=user.id).all()]
        assert "session_start" in events
        assert db_session_get(Device, device["id"]).guac_connection_id == "win-office-conn"


def test_close_session_ends_it_and_is_owner_or_admin_only(app, client, make_user, guac_env, fake_guac):
    owner = make_user(role="operator")
    stranger = make_user(role="operator")
    admin = make_user(role="admin")
    login(client, owner)
    device = create_rdp(client)
    payload, _ = launch(client, device["id"])
    session_id = payload["session_id"]

    stranger_client = app.test_client()
    login(stranger_client, stranger)
    assert stranger_client.delete(f"/api/sessions/{session_id}/close").status_code == 403

    closed = client.delete(f"/api/sessions/{session_id}/close")
    assert closed.status_code == 200
    assert closed.get_json()["status"] == "closed"
    assert closed.get_json()["ended_at"] is not None

    # Closing is idempotent: the first close already ended the session.
    assert client.delete(f"/api/sessions/{session_id}/close").status_code == 200

    second, _ = launch(client, device["id"])
    admin_client = app.test_client()
    login(admin_client, admin)
    assert admin_client.delete(f"/api/sessions/{second['session_id']}/close").status_code == 200

    from app.main import Audit

    with app.app_context():
        events = [row.event for row in Audit.query.filter_by(user_id=owner.id).all()]
    assert "session_end" in events


def test_session_listing_is_scoped(app, client, make_user, guac_env, fake_guac):
    owner = make_user(role="operator")
    stranger = make_user(role="operator")
    admin = make_user(role="admin")
    login(client, owner)
    device = create_rdp(client)
    payload, _ = launch(client, device["id"])

    own = client.get("/api/sessions").get_json()["sessions"]
    assert [row["id"] for row in own] == [payload["session_id"]]

    stranger_client = app.test_client()
    login(stranger_client, stranger)
    assert stranger_client.get("/api/sessions").get_json() == {"sessions": []}

    admin_client = app.test_client()
    login(admin_client, admin)
    assert payload["session_id"] in [row["id"] for row in admin_client.get("/api/sessions").get_json()["sessions"]]


def test_guac_proxy_is_a_real_authorization_gate(app, client, make_user, guac_env, fake_guac):
    user = make_user(role="operator")
    login(client, user)
    device = create_rdp(client)
    payload, token = launch(client, device["id"])
    url = payload["launch_url"]

    bad = client.get(f"/guac/{payload['session_id']}?t=wrong", follow_redirects=False)
    assert bad.status_code == 403

    authorized = client.get(url, follow_redirects=False)
    assert authorized.status_code == 302
    location = authorized.headers["Location"]
    assert location.startswith(GUAC_URL + "/#/?token=short-lived-gateway-token")
    assert "id=win-office-conn" in location
    assert ADMIN_PASS not in location
    assert fake_guac["connection_id"] == "win-office-conn"
    assert fake_guac["data_source"] == "postgresql"

    # Expired authorizations fail closed and are marked closed.
    from app.main import RemoteSession, _utcnow, db

    with app.app_context():
        session = db.session.get(RemoteSession, payload["session_id"])
        session.expires_at = _utcnow() - timedelta(seconds=1)
        db.session.commit()
    expired = client.get(url, follow_redirects=False)
    assert expired.status_code == 410
    assert expired.get_json()["error"] == "session_expired"
    with app.app_context():
        assert db.session.get(RemoteSession, payload["session_id"]).status == "closed"


def test_closed_session_cannot_use_launch_link(app, client, make_user, guac_env, fake_guac):
    login(client, make_user(role="operator"))
    device = create_rdp(client)
    payload, _ = launch(client, device["id"])
    assert client.delete(f"/api/sessions/{payload['session_id']}/close").status_code == 200

    response = client.get(payload["launch_url"], follow_redirects=False)
    assert response.status_code == 410
    assert response.get_json()["error"] == "session_closed"


def test_guac_token_request_is_form_encoded(monkeypatch, guac_env):
    import app.main as main

    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, limit):
            return b'{"authToken": "gateway-token", "dataSource": "postgresql"}'

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["data"] = request.data
        captured["headers"] = {key.lower(): value for key, value in request.header_items()}
        return FakeResponse()

    monkeypatch.setattr(main.urllib.request, "urlopen", fake_urlopen)
    auth_token, data_source = main._guac_authenticate(main.guac_config())

    assert auth_token == "gateway-token"
    assert data_source == "postgresql"
    assert captured["url"] == GUAC_URL + "/api/tokens"
    assert captured["data"] == (
        "username=nexus-broker&password=" + ADMIN_PASS
    ).encode()
    assert captured["headers"]["content-type"] == "application/x-www-form-urlencoded"


def test_guac_connection_lookup_uses_reported_data_source(monkeypatch, guac_env):
    import app.main as main

    captured = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, limit):
            return b'{"identifier": "conn-1"}'

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        return FakeResponse()

    monkeypatch.setattr(main.urllib.request, "urlopen", fake_urlopen)
    connection = main._guac_fetch_connection(main.guac_config(), "gateway-token", "postgresql", "conn-1")

    assert connection == {"identifier": "conn-1"}
    assert captured["url"] == (
        GUAC_URL + "/api/session/data/postgresql/connections/conn-1?token=gateway-token"
    )


def test_guac_native_migration_created_schema(app):
    from sqlalchemy import inspect

    from app.main import db

    with app.app_context():
        inspector = inspect(db.engine)
        tables = set(inspector.get_table_names())
        device_columns = {column["name"] for column in inspector.get_columns("device")}
    assert "remote_session" in tables
    assert "guac_connection_id" in device_columns


def db_session_get(model, primary_key):
    from app.main import db

    return db.session.get(model, primary_key)
