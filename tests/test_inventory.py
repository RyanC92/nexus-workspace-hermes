"""Persisted device inventory: tags, notes, protocol, search, favorites, sharing."""
import uuid
from types import SimpleNamespace

import pyotp
import pytest

PASSWORD = "correct horse battery staple"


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


def create_device(client, **payload):
    body = {"name": "device-01", "protocol": "ssh", "host": "10.0.0.5"}
    body.update(payload)
    return client.post("/api/devices", json=body)


def names(response):
    return [device["name"] for device in response.get_json()["devices"]]


def test_inventory_fields_roundtrip(client, make_user):
    user = make_user(role="operator")
    login(client, user)

    created = create_device(
        client,
        name="prod-app-01",
        protocol="VNC",
        tags="Prod, linux, prod",
        notes="  primary api node  ",
    )
    assert created.status_code == 201
    payload = created.get_json()
    assert payload["protocol"] == "vnc"
    assert payload["tags"] == ["linux", "prod"]
    assert payload["notes"] == "primary api node"
    assert payload["last_seen"] is None
    assert payload["favorite"] is False

    detail = client.get(f"/api/devices/{payload['id']}").get_json()
    assert detail["tags"] == ["linux", "prod"]
    assert detail["notes"] == "primary api node"

    updated = client.patch(
        f"/api/devices/{payload['id']}",
        json={"tags": ["Edge"], "notes": "updated"},
    )
    assert updated.status_code == 200
    assert updated.get_json()["tags"] == ["edge"]
    assert updated.get_json()["notes"] == "updated"
    assert updated.get_json()["host"] == "10.0.0.5"

    # Replacing a collection that keeps an existing tag must not violate the
    # (device_id, tag) unique constraint.
    same = client.patch(f"/api/devices/{payload['id']}", json={"tags": ["prod", "edge"]})
    assert same.status_code == 200
    assert same.get_json()["tags"] == ["edge", "prod"]

    cleared = client.patch(f"/api/devices/{payload['id']}", json={"tags": []})
    assert cleared.status_code == 200
    assert cleared.get_json()["tags"] == []

    assert client.delete(f"/api/devices/{payload['id']}").status_code == 200
    assert client.get(f"/api/devices/{payload['id']}").status_code == 404


def test_protocol_enum_and_field_limits(client, make_user):
    login(client, make_user(role="operator"))

    assert create_device(client, name="bad", protocol="sftp").status_code == 400
    assert create_device(client, name="bad2", protocol="guacamole").status_code == 400

    created = create_device(client, name="desk", protocol="rustdesk")
    assert created.status_code == 201
    device_id = created.get_json()["id"]
    assert created.get_json()["protocol"] == "rustdesk"

    rejected = client.patch(f"/api/devices/{device_id}", json={"protocol": "ssh2"})
    assert rejected.status_code == 400
    assert client.get(f"/api/devices/{device_id}").get_json()["protocol"] == "rustdesk"

    assert create_device(client, name="long-notes", notes="x" * 2001).status_code == 400
    too_many_tags = [f"tag-{index}" for index in range(21)]
    assert create_device(client, name="many-tags", tags=too_many_tags).status_code == 400


def test_search_and_filter_combinations_respect_visibility(client, make_user):
    owner = make_user(role="operator")
    other = make_user(role="operator")
    admin = make_user(role="admin")
    auditor = make_user(role="auditor")
    login(client, owner)
    folder_id = client.post("/api/folders", json={"name": "Prod"}).get_json()["id"]
    suffix = uuid.uuid4().hex[:8]
    prod_tag = f"prod-{suffix}"

    prod = create_device(
        client, name=f"prod-app-{suffix}", protocol="ssh", host="10.0.0.5",
        tags=[prod_tag, "linux"], notes="primary api", folder_id=folder_id,
    ).get_json()
    office = create_device(
        client, name=f"win-office-{suffix}", protocol="rdp", host="10.0.0.9",
        tags=["office"], folder_id=folder_id,
    ).get_json()
    lab = create_device(client, name=f"lab-vnc-{suffix}", protocol="vnc", host="10.0.0.20", tags=["lab"]).get_json()

    other_client = client.application.test_client()
    login(other_client, other)
    create_device(other_client, name=f"secret-{suffix}", protocol="ssh", tags=[prod_tag])

    assert set(names(client.get("/api/devices"))) == {prod["name"], office["name"], lab["name"]}
    assert names(client.get(f"/api/devices?q={suffix}")) == [prod["name"], office["name"], lab["name"]]
    assert names(client.get("/api/devices?q=api")) == [prod["name"]]
    assert names(client.get("/api/devices?q=10.0.0.5")) == [prod["name"]]
    assert names(client.get("/api/devices?protocol=RDP")) == [office["name"]]
    assert names(client.get(f"/api/devices?tag={prod_tag.upper()}")) == [prod["name"]]
    assert names(client.get(f"/api/devices?folder={folder_id}")) == [prod["name"], office["name"]]
    assert names(client.get(f"/api/devices?protocol=ssh&tag={prod_tag}")) == [prod["name"]]
    assert client.get("/api/devices?protocol=sftp").status_code == 400
    assert client.get("/api/devices?folder=nope").status_code == 400
    # LIKE wildcards in user input are literals, never a match-all.
    assert names(client.get("/api/devices?q=%25")) == []

    assert names(other_client.get("/api/devices")) == [f"secret-{suffix}"]
    assert names(other_client.get(f"/api/devices?q={suffix}")) == [f"secret-{suffix}"]

    admin_client = client.application.test_client()
    login(admin_client, admin)
    assert set(names(admin_client.get(f"/api/devices?tag={prod_tag}"))) == {prod["name"], f"secret-{suffix}"}

    auditor_client = client.application.test_client()
    login(auditor_client, auditor)
    auditor_devices = names(auditor_client.get("/api/devices"))
    assert {prod["name"], office["name"], lab["name"], f"secret-{suffix}"} <= set(auditor_devices)
    assert names(auditor_client.get(f"/api/devices?q={suffix}&protocol=vnc")) == [lab["name"]]
    assert auditor_client.post("/api/devices", json={"name": "nope"}).status_code == 403


def test_favorites_are_per_user_and_filterable(client, make_user):
    owner = make_user(role="operator")
    viewer = make_user(role="operator")
    stranger = make_user(role="operator")
    login(client, owner)
    device_id = create_device(client, name="fav-01").get_json()["id"]

    assert client.post(f"/api/devices/{device_id}/favorite").status_code == 200
    listing = client.get("/api/devices?favorite=1").get_json()["devices"]
    assert [d["id"] for d in listing] == [device_id]
    assert listing[0]["favorite"] is True
    assert names(client.get("/api/devices?favorite=0")) == []
    assert client.get("/api/devices?favorite=maybe").status_code == 400

    client.post(f"/api/devices/{device_id}/shares", json={"user_id": viewer.id, "permission": "read"})
    viewer_client = client.application.test_client()
    login(viewer_client, viewer)
    viewer_listing = viewer_client.get("/api/devices").get_json()["devices"]
    assert [(d["id"], d["favorite"]) for d in viewer_listing] == [(device_id, False)]
    assert viewer_client.post(f"/api/devices/{device_id}/favorite").status_code == 200
    assert [d["id"] for d in viewer_client.get("/api/devices?favorite=1").get_json()["devices"]] == [device_id]

    stranger_client = client.application.test_client()
    login(stranger_client, stranger)
    assert stranger_client.post(f"/api/devices/{device_id}/favorite").status_code == 403

    assert client.delete(f"/api/devices/{device_id}/favorite").status_code == 200
    assert names(client.get("/api/devices?favorite=1")) == []
    assert client.delete(f"/api/devices/{device_id}/favorite").status_code == 200


def test_device_share_access_and_isolation(client, make_user):
    owner = make_user(role="operator")
    viewer = make_user(role="operator")
    stranger = make_user(role="operator")
    admin = make_user(role="admin")
    login(client, owner)
    device_id = create_device(client, name="shared-01").get_json()["id"]

    response = client.post(f"/api/devices/{device_id}/shares", json={"user_id": viewer.id, "permission": "read"})
    assert response.status_code == 200
    shares = client.get(f"/api/devices/{device_id}/shares").get_json()["shares"]
    assert shares == [{"user_id": viewer.id, "permission": "read", "protocols": None}]

    viewer_client = client.application.test_client()
    login(viewer_client, viewer)
    assert viewer_client.get(f"/api/devices/{device_id}").status_code == 200
    assert device_id in [d["id"] for d in viewer_client.get("/api/devices").get_json()["devices"]]
    assert viewer_client.get(f"/api/devices/{device_id}/shares").status_code == 403
    assert viewer_client.post(f"/api/devices/{device_id}/shares", json={"user_id": stranger.id}).status_code == 403
    assert viewer_client.delete(f"/api/devices/{device_id}/shares/{viewer.id}").status_code == 403
    assert viewer_client.patch(f"/api/devices/{device_id}", json={"name": "hijacked"}).status_code == 403

    stranger_client = client.application.test_client()
    login(stranger_client, stranger)
    assert stranger_client.get(f"/api/devices/{device_id}").status_code == 403
    assert device_id not in [d["id"] for d in stranger_client.get("/api/devices").get_json()["devices"]]

    admin_client = client.application.test_client()
    login(admin_client, admin)
    assert admin_client.get(f"/api/devices/{device_id}/shares").status_code == 200


def test_unshare_revokes_access(client, make_user):
    owner = make_user(role="operator")
    viewer = make_user(role="operator")
    login(client, owner)
    device_id = create_device(client, name="revoked-01").get_json()["id"]
    client.post(f"/api/devices/{device_id}/shares", json={"user_id": viewer.id, "permission": "read"})

    viewer_client = client.application.test_client()
    login(viewer_client, viewer)
    assert viewer_client.get(f"/api/devices/{device_id}").status_code == 200

    assert client.delete(f"/api/devices/{device_id}/shares/{viewer.id}").status_code == 200
    assert viewer_client.get(f"/api/devices/{device_id}").status_code == 403
    assert device_id not in [d["id"] for d in viewer_client.get("/api/devices").get_json()["devices"]]
    assert client.delete(f"/api/devices/{device_id}/shares/{viewer.id}").status_code == 404


def test_share_validation_hardening(client, make_user):
    owner = make_user(role="operator")
    admin = make_user(role="admin")
    inactive = make_user(role="operator", active=False)
    login(client, owner)
    device_id = create_device(client, name="guarded-01").get_json()["id"]

    assert client.post(f"/api/devices/{device_id}/shares", json={"user_id": owner.id}).status_code == 400
    assert client.post(f"/api/devices/{device_id}/shares", json={"user_id": inactive.id}).status_code == 404
    assert client.post(f"/api/devices/{device_id}/shares", json={"user_id": admin.id, "permission": "write"}).status_code == 400
    assert client.post(f"/api/devices/{device_id}/shares", json={"user_id": 999999}).status_code == 404

    admin_client = client.application.test_client()
    login(admin_client, admin)
    # The owner already has full access and cannot be granted a redundant share.
    assert admin_client.post(f"/api/devices/{device_id}/shares", json={"user_id": owner.id}).status_code == 400


def test_folder_sharing_grants_scoped_device_access(client, make_user):
    owner = make_user(role="operator")
    viewer = make_user(role="operator")
    stranger = make_user(role="operator")
    login(client, owner)
    folder_id = client.post("/api/folders", json={"name": "Lab"}).get_json()["id"]
    device_id = create_device(client, name="lab-01", folder_id=folder_id).get_json()["id"]

    assert client.post(f"/api/folders/{folder_id}/shares", json={"user_id": viewer.id, "permission": "read"}).status_code == 200
    assert client.get(f"/api/folders/{folder_id}/shares").get_json()["shares"] == [
        {"user_id": viewer.id, "permission": "read"}
    ]

    viewer_client = client.application.test_client()
    login(viewer_client, viewer)
    assert viewer_client.get(f"/api/devices/{device_id}").status_code == 200
    assert device_id in [d["id"] for d in viewer_client.get("/api/devices").get_json()["devices"]]
    assert folder_id in [f["id"] for f in viewer_client.get("/api/folders").get_json()["folders"]]
    assert viewer_client.patch(f"/api/devices/{device_id}", json={"name": "nope"}).status_code == 403
    assert viewer_client.post(f"/api/folders/{folder_id}/shares", json={"user_id": stranger.id}).status_code == 403
    assert viewer_client.get(f"/api/folders/{folder_id}/shares").status_code == 403

    stranger_client = client.application.test_client()
    login(stranger_client, stranger)
    assert stranger_client.get(f"/api/devices/{device_id}").status_code == 403

    assert client.delete(f"/api/folders/{folder_id}/shares/{viewer.id}").status_code == 200
    assert viewer_client.get(f"/api/devices/{device_id}").status_code == 403


def test_folder_share_validation(client, make_user):
    owner = make_user(role="operator")
    other = make_user(role="operator")
    login(client, owner)
    folder_id = client.post("/api/folders", json={"name": "Restricted"}).get_json()["id"]

    assert client.post(f"/api/folders/{folder_id}/shares", json={"user_id": owner.id}).status_code == 400
    assert client.post(f"/api/folders/{folder_id}/shares", json={"user_id": other.id, "permission": "admin"}).status_code == 400
    assert client.post("/api/folders/999999/shares", json={"user_id": other.id}).status_code == 404

    other_client = client.application.test_client()
    login(other_client, other)
    assert other_client.post(f"/api/folders/{folder_id}/shares", json={"user_id": owner.id}).status_code == 403


def test_host_validation_applies_to_every_device_write(client, make_user):
    login(client, make_user(role="operator"))

    assert create_device(client, name="meta", host="169.254.169.254").status_code == 400
    assert create_device(client, name="meta2", host="metadata.google.internal").status_code == 400

    created = create_device(client, name="valid", host="10.10.10.21")
    assert created.status_code == 201
    device_id = created.get_json()["id"]

    rejected = client.patch(f"/api/devices/{device_id}", json={"host": "fe80::1"})
    assert rejected.status_code == 400
    assert client.get(f"/api/devices/{device_id}").get_json()["host"] == "10.10.10.21"

    renamed = client.patch(f"/api/devices/{device_id}", json={"name": "renamed"})
    assert renamed.status_code == 200
    assert renamed.get_json()["host"] == "10.10.10.21"

    cleared = client.patch(f"/api/devices/{device_id}", json={"host": ""})
    assert cleared.status_code == 200
    assert cleared.get_json()["host"] is None


def test_auditor_remains_read_only_for_favorites(client, make_user):
    owner = make_user(role="operator")
    auditor = make_user(role="auditor")
    login(client, owner)
    device_id = create_device(client, name="audited-01").get_json()["id"]

    auditor_client = client.application.test_client()
    login(auditor_client, auditor)
    assert auditor_client.get(f"/api/devices/{device_id}").status_code == 200
    assert auditor_client.post(f"/api/devices/{device_id}/favorite").status_code == 403
    assert auditor_client.patch(f"/api/devices/{device_id}", json={"name": "nope"}).status_code == 403
    assert auditor_client.delete(f"/api/devices/{device_id}").status_code == 403


def test_inventory_migration_created_schema(app):
    from sqlalchemy import inspect

    from app.main import db

    with app.app_context():
        inspector = inspect(db.engine)
        tables = set(inspector.get_table_names())
        device_columns = {column["name"] for column in inspector.get_columns("device")}
    assert {"device_tag", "device_favorite", "folder_share"} <= tables
    assert {"notes", "last_seen"} <= device_columns


def test_workspace_uses_inventory_api_instead_of_sample_fleet(client, make_user):
    login(client, make_user(role="operator"))

    page = client.get("/")
    assert page.status_code == 200
    assert b'id="dataBanner"' in page.data
    assert b'name="csrf-token"' in page.data
    assert b'<strong>128</strong>' not in page.data
    assert b'<strong>116</strong>' not in page.data
    assert b'99.98%' not in page.data
    assert b'90.6%' not in page.data

    script = client.get("/static/js/workspace.js")
    assert script.status_code == 200
    assert b"/api/devices" in script.data
    # P1 UI: the demo fallback is gone entirely; an empty inventory stays empty.
    assert b"DEMO_DEVICES" not in script.data
    assert b"const devices=[{name:'prod-app-01'" not in script.data


def test_empty_inventory_returns_empty_list(client, make_user):
    user = make_user(role="operator")
    login(client, user)
    response = client.get("/api/devices")
    assert response.status_code == 200
    assert response.get_json() == {"devices": []}
