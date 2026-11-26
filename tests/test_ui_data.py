"""P1 UI integration: real workspace data, scoped audit, sessions and launch errors.

The browser UI cannot run inside the Flask test client, so these tests verify
the two halves of the contract:

* the JSON endpoints the workspace binds to, using disposable SQLite rows and
  RFC 5737 documentation addresses only (no real infrastructure data), and
* the static workspace assets, which must contain real API wiring and honest
  transport placeholders instead of synthetic fleet, shell or file payloads.
"""
import uuid
from types import SimpleNamespace

import pyotp
import pytest

PASSWORD = "correct horse battery staple"
DOC_HOST_A = "192.0.2.10"
DOC_HOST_B = "192.0.2.20"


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


def make_device(client, **payload):
    body = {"name": "doc-target", "protocol": "ssh", "host": DOC_HOST_A}
    body.update(payload)
    response = client.post("/api/devices", json=body)
    assert response.status_code == 201, response.get_json()
    return response.get_json()


def test_workspace_binds_real_data_and_keeps_transports_honest(client, make_user):
    user = make_user(role="operator")
    login(client, user)
    make_device(client, name="doc-ssh", protocol="ssh", host=DOC_HOST_A)
    make_device(client, name="doc-rdp", protocol="rdp", host=DOC_HOST_B)

    page = client.get("/")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    # Screens that render live data expose stable mount points.
    assert 'id="sessionTabs"' in html
    assert 'role="tablist"' in html
    assert 'id="events"' in html
    assert 'id="metricDevices"' in html
    # No synthetic fleet or demo copy is server-rendered.
    assert "Demo data" not in html
    assert "10.10.10.21" not in html
    assert "prod-app-01" not in html
    assert "uptime" not in html.lower()

    script = client.get("/static/js/workspace.js").get_data(as_text=True)
    for endpoint in ("/api/devices", "/api/sessions", "/api/audit", "/api/me"):
        assert endpoint in script
    # Transport placeholders are stated explicitly and nothing is faked.
    assert "auditList" in script
    assert "DEMO_DEVICES" not in script
    assert "prod-app-01" not in script
    assert "systemctl status nginx" not in script
    assert "Transport pending" in script
    assert "Unavailable" in script
    assert "open authorized" in script.lower()

    devices = client.get("/api/devices").get_json()["devices"]
    assert {device["name"] for device in devices} == {"doc-ssh", "doc-rdp"}
    assert {device["host"] for device in devices} == {DOC_HOST_A, DOC_HOST_B}


def test_audit_api_is_scoped_paginated_and_admin_wide(app, client, make_user):
    alice = make_user(role="operator")
    bob = make_user(role="operator")
    admin = make_user(role="admin")

    alice_client = app.test_client()
    bob_client = app.test_client()
    admin_client = app.test_client()
    login(alice_client, alice)
    login(bob_client, bob)
    login(admin_client, admin)

    make_device(alice_client, name="alice-device", host=DOC_HOST_A)
    make_device(bob_client, name="bob-device", host=DOC_HOST_B)

    alice_page = alice_client.get("/api/audit", query_string={"limit": 100})
    assert alice_page.status_code == 200
    alice_events = alice_page.get_json()["events"]
    assert alice_events
    assert all(event["user_id"] == alice.id for event in alice_events)
    assert {"login_success", "device_created"} <= {event["event"] for event in alice_events}
    assert all("email" not in event for event in alice_events)

    bob_events = bob_client.get("/api/audit", query_string={"limit": 100}).get_json()["events"]
    assert bob_events
    assert all(event["user_id"] == bob.id for event in bob_events)
    assert alice.id not in {event["user_id"] for event in bob_events}

    admin_events = admin_client.get("/api/audit", query_string={"limit": 200}).get_json()["events"]
    admin_user_ids = {event["user_id"] for event in admin_events}
    assert {alice.id, bob.id} <= admin_user_ids

    first = alice_client.get("/api/audit", query_string={"limit": 1})
    first_payload = first.get_json()
    assert len(first_payload["events"]) == 1
    assert first_payload["pagination"] == {"limit": 1, "offset": 0, "count": 1, "has_more": True}

    second = alice_client.get("/api/audit", query_string={"limit": 1, "offset": 1}).get_json()
    assert len(second["events"]) == 1
    assert second["events"][0]["id"] != first_payload["events"][0]["id"]
    assert second["pagination"]["offset"] == 1

    assert alice_client.get("/api/audit", query_string={"limit": 0}).status_code == 400
    assert alice_client.get("/api/audit", query_string={"limit": 201}).status_code == 400
    assert alice_client.get("/api/audit", query_string={"offset": -1}).status_code == 400
    assert alice_client.get("/api/audit", query_string={"limit": "many"}).status_code == 400

    anonymous = app.test_client().get("/api/audit")
    assert anonymous.status_code == 401


def test_sessions_api_lists_scoped_sessions_and_closes_them(app, client, make_user):
    owner = make_user(role="operator")
    stranger = make_user(role="operator")
    login(client, owner)
    device = make_device(client, name="ssh-target", protocol="ssh", host=DOC_HOST_A)

    launched = client.post(f"/api/devices/{device['id']}/ssh-launch")
    assert launched.status_code == 200, launched.get_json()
    session_id = launched.get_json()["session_id"]
    assert launched.get_json()["transport"] == "pending"

    rows = client.get("/api/sessions").get_json()["sessions"]
    row = next(item for item in rows if item["id"] == session_id)
    assert row["status"] == "active"
    assert row["protocol"] == "ssh"
    assert row["device_id"] == device["id"]
    assert row["ended_at"] is None

    stranger_client = app.test_client()
    login(stranger_client, stranger)
    assert stranger_client.get("/api/sessions").get_json() == {"sessions": []}
    forbidden = stranger_client.delete(f"/api/sessions/{session_id}/close")
    assert forbidden.status_code == 403
    assert forbidden.get_json()["error"] == "forbidden"

    closed = client.delete(f"/api/sessions/{session_id}/close")
    assert closed.status_code == 200
    assert closed.get_json()["status"] == "closed"
    assert closed.get_json()["ended_at"] is not None
    # Close is idempotent so a stale tab cannot resurrect an ended session.
    assert client.delete(f"/api/sessions/{session_id}/close").status_code == 200
    refreshed = client.get("/api/sessions").get_json()["sessions"]
    assert next(item for item in refreshed if item["id"] == session_id)["status"] == "closed"


def test_launch_errors_surface_403_503_and_410(app, client, make_user, monkeypatch):
    for name in ("GUAC_API_URL", "GUAC_ADMIN_USER", "GUAC_ADMIN_PASS"):
        monkeypatch.delenv(name, raising=False)

    owner = make_user(role="operator")
    stranger = make_user(role="operator")
    login(client, owner)
    rdp = make_device(client, name="rdp-target", protocol="rdp", host=DOC_HOST_A)

    unconfigured = client.post(f"/api/devices/{rdp['id']}/rdp-launch")
    assert unconfigured.status_code == 503
    payload = unconfigured.get_json()
    assert payload["error"] == "guac_unconfigured"
    assert "GUAC_API_URL" in payload["detail"]
    assert payload["instructions"]

    mismatch = client.post(f"/api/devices/{rdp['id']}/ssh-launch")
    assert mismatch.status_code == 400
    assert mismatch.get_json()["error"] == "ssh-launch requires an ssh device"

    assert client.post("/api/devices/999999/ssh-launch").status_code == 404

    stranger_client = app.test_client()
    login(stranger_client, stranger)
    forbidden = stranger_client.post(f"/api/devices/{rdp['id']}/rdp-launch")
    assert forbidden.status_code == 403
    assert forbidden.get_json()["error"] == "forbidden"

    ssh = make_device(client, name="ssh-target", protocol="ssh", host=DOC_HOST_B)
    session_id = client.post(f"/api/devices/{ssh['id']}/ssh-launch").get_json()["session_id"]
    assert client.delete(f"/api/sessions/{session_id}/close").status_code == 200

    attach = client.get(f"/ssh/{session_id}")
    assert attach.status_code == 410
    assert attach.get_json()["error"] == "session_closed"
    assert attach.get_json()["detail"]

    guac_closed = client.get(f"/guac/{session_id}?t=stale-token")
    assert guac_closed.status_code == 410
    assert guac_closed.get_json()["error"] == "session_closed"
