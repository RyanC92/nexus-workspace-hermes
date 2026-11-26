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


def test_non_admin_cannot_access_admin_routes(client, make_user):
    operator = make_user(role="operator")
    assert login(client, operator).status_code == 302

    assert client.get("/admin/users").status_code == 403
    assert client.get("/admin/audit").status_code == 403
    assert client.post("/admin/users", json={"email": "x@example.test", "role": "operator"}).status_code == 403


def test_operator_cannot_create_privileged_account(client, make_user):
    operator = make_user(role="operator")
    login(client, operator)
    response = client.post("/admin/users", json={"email": "new@example.test", "role": "admin"})
    assert response.status_code == 403


def test_admin_can_list_users_but_cannot_mint_owner(client, make_user):
    admin = make_user(role="admin")
    login(client, admin)

    response = client.get("/admin/users")
    assert response.status_code == 200
    assert any(u["email"] == admin.email for u in response.get_json()["users"])

    response = client.post("/admin/users", json={"email": "owner@example.test", "role": "owner"})
    assert response.status_code == 403


def test_admin_cannot_manage_owner_account(client, make_user):
    owner = make_user(role="owner")
    admin = make_user(role="admin")
    assert login(client, admin).status_code == 302

    assert client.post(f"/admin/users/{owner.id}/reset-mfa").status_code == 403
    assert client.post(f"/admin/users/{owner.id}/reset-password").status_code == 403
    assert client.post(f"/admin/users/{owner.id}/disable").status_code == 403
    assert client.post(f"/admin/users/{owner.id}/role", json={"role": "operator"}).status_code == 403


def test_disabled_user_cannot_login(client, make_user):
    disabled = make_user(active=False)
    response = client.post("/login", data={"email": disabled.email, "password": disabled.password})
    assert response.status_code == 200
    assert b"Invalid credentials" in response.data
    with client.session_transaction() as sess:
        assert "pending_uid" not in sess

    response = client.get("/mfa")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_revoked_session_cannot_use_workspace(app, client, make_user):
    user = make_user()
    assert login(client, user).status_code == 302
    assert client.get("/").status_code == 200

    from app.main import User, db

    with app.app_context():
        target = db.session.get(User, user.id)
        target.session_version += 1
        db.session.commit()

    response = client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_logout_all_revokes_current_session(client, make_user):
    user = make_user()
    assert login(client, user).status_code == 302

    response = client.post("/account/logout-all")
    assert response.status_code == 302
    response = client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_admin_revocation_invalidates_other_session(app, client, make_user):
    user = make_user()
    admin = make_user(role="admin")
    user_client = app.test_client()
    assert login(user_client, user).status_code == 302
    assert user_client.get("/").status_code == 200

    assert login(client, admin).status_code == 302
    assert client.post(f"/admin/users/{user.id}/revoke-sessions").status_code == 200

    response = user_client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_disabling_user_invalidates_live_session(app, client, make_user):
    user = make_user()
    admin = make_user(role="admin")
    user_client = app.test_client()
    assert login(user_client, user).status_code == 302

    assert login(client, admin).status_code == 302
    assert client.post(f"/admin/users/{user.id}/disable").status_code == 200

    response = user_client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_recovery_code_is_single_use(app, client, make_user):
    user = make_user()
    from app.main import User, db, issue_recovery_codes

    with app.app_context():
        codes = issue_recovery_codes(db.session.get(User, user.id))
    assert len(codes) == 8

    response = client.post("/login", data={"email": user.email, "password": user.password})
    assert response.status_code == 302
    response = client.post("/mfa", data={"recovery_code": codes[0]})
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/")
    assert client.get("/").status_code == 200

    second = app.test_client()
    response = second.post("/login", data={"email": user.email, "password": user.password})
    assert response.status_code == 302
    response = second.post("/mfa", data={"recovery_code": codes[0]})
    assert response.status_code == 200
    assert client.get("/").status_code == 200
    assert second.get("/").status_code == 302
    with second.session_transaction() as sess:
        assert "uid" not in sess


def test_totp_seed_encrypted_at_rest(app, make_user):
    user = make_user()
    from app.main import User, db, decrypt_secret, totp_fernet

    with app.app_context():
        stored = db.session.get(User, user.id).totp_secret
        assert stored.startswith("v1:")
        assert user.secret not in stored
        assert decrypt_secret(totp_fernet, stored) == user.secret


def test_device_ownership_enforced(client, make_user):
    owner = make_user(role="operator")
    other = make_user(role="operator")
    admin = make_user(role="admin")

    assert login(client, owner).status_code == 302
    created = client.post("/api/devices", json={"name": "lab-01", "protocol": "ssh", "host": "10.0.0.5"})
    assert created.status_code == 201
    device_id = created.get_json()["id"]
    assert created.get_json()["owner_id"] == owner.id

    other_client = client.application.test_client()
    assert login(other_client, other).status_code == 302
    assert other_client.get(f"/api/devices/{device_id}").status_code == 403
    assert other_client.patch(f"/api/devices/{device_id}", json={"name": "hijacked"}).status_code == 403
    assert other_client.delete(f"/api/devices/{device_id}").status_code == 403
    assert device_id not in [d["id"] for d in other_client.get("/api/devices").get_json()["devices"]]

    admin_client = client.application.test_client()
    assert login(admin_client, admin).status_code == 302
    assert admin_client.get(f"/api/devices/{device_id}").status_code == 200


def test_auditor_is_read_only(client, make_user):
    auditor = make_user(role="auditor")
    assert login(client, auditor).status_code == 302

    assert client.get("/api/devices").status_code == 200
    response = client.post("/api/devices", json={"name": "forbidden"})
    assert response.status_code == 403


def test_device_share_grants_read_only_unless_control(client, make_user):
    owner = make_user(role="operator")
    viewer = make_user(role="operator")
    assert login(client, owner).status_code == 302
    device_id = client.post("/api/devices", json={"name": "shared-01"}).get_json()["id"]

    response = client.post(f"/api/devices/{device_id}/shares", json={"user_id": viewer.id, "permission": "read"})
    assert response.status_code == 200

    viewer_client = client.application.test_client()
    assert login(viewer_client, viewer).status_code == 302
    assert viewer_client.get(f"/api/devices/{device_id}").status_code == 200
    assert viewer_client.patch(f"/api/devices/{device_id}", json={"name": "nope"}).status_code == 403


def test_authorization_migration_created_tables(app):
    from sqlalchemy import inspect

    from app.main import db

    with app.app_context():
        tables = set(inspect(db.engine).get_table_names())
    assert {"recovery_code", "device", "device_folder", "device_share"} <= tables
