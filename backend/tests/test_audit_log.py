from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models
from app.db import Base, get_db
from app.main import app
from app.security import create_access_token, hash_password

engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

PASSWORD = "password123"


def override_get_db():
    db = TestingSession()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def client(monkeypatch):
    Base.metadata.create_all(engine)
    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr("app.routers.me.send_password_changed_email", lambda email: None)
    monkeypatch.setattr("app.routers.admin.send_staff_invite_email", lambda email, token: None)
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)


def make_user(role, email, name="User"):
    with TestingSession() as db:
        user = models.User(
            name=name,
            email=email,
            password_hash=hash_password(PASSWORD),
            role=role,
            email_verified=True,
        )
        db.add(user)
        db.commit()
        return user


def auth(user):
    return {"Authorization": f"Bearer {create_access_token(user)}"}


def add_entry(user, action, at, target=None, detail=None):
    with TestingSession() as db:
        db.add(
            models.AuditEntry(
                user_id=user.id if user else None,
                action=action,
                target=target,
                detail=detail,
                at=at,
            )
        )
        db.commit()


@pytest.fixture
def admin():
    return make_user("admin", "admin@vigil.dev", name="Ada")


def log(client, admin, **params):
    r = client.get("/api/admin/audit-log", params=params, headers=auth(admin))
    assert r.status_code == 200, r.text
    return r.json()


# ---------- Who can read it ----------


def test_only_admins_can_read_the_log(client):
    analyst = make_user("analyst", "a@acme.com")
    assert client.get("/api/admin/audit-log", headers=auth(analyst)).status_code == 403
    assert client.get("/api/admin/audit-log").status_code == 401


# ---------- View (UC-AD-14) ----------


def test_newest_first_with_user_role_target_and_detail(client, admin):
    olive = make_user("owner", "olive@acme.com", name="Olive")
    add_entry(
        olive, "Detection rule created", datetime(2026, 12, 1, 9, tzinfo=UTC), "Rule 3", "SSH"
    )
    add_entry(None, "Model retrained", datetime(2026, 12, 2, 9, tzinfo=UTC))
    body = log(client, admin)
    assert body["total"] == 2
    newest, oldest = body["items"]
    assert newest["action"] == "Model retrained"
    assert newest["user"] is None and newest["role"] is None
    assert oldest["user"] == {"id": olive.id, "name": "Olive", "email": "olive@acme.com"}
    assert oldest["role"] == "owner"
    assert oldest["target"] == "Rule 3"
    assert oldest["detail"] == "SSH"
    assert oldest["at"].startswith("2026-12-01T09:00:00")


def test_opening_the_log_is_logged_once_not_per_page(client, admin):
    log(client, admin)
    log(client, admin, page=2)
    body = log(client, admin, action="Audit log viewed")
    # Only the first call counts so far: page 2 adds nothing, and this call is logged after it
    # reads the log.
    assert body["total"] == 1
    assert body["items"][0]["user"]["email"] == "admin@vigil.dev"
    assert log(client, admin, action="Audit log viewed")["total"] == 2


def test_paging(client, admin):
    olive = make_user("owner", "olive@acme.com")
    for day in range(1, 6):
        add_entry(olive, "Logged in", datetime(2026, 12, day, tzinfo=UTC))
    body = log(client, admin, action="Logged in", page=2, page_size=2)
    assert body["total"] == 5
    assert len(body["items"]) == 2
    bad = client.get("/api/admin/audit-log", params={"page_size": 201}, headers=auth(admin))
    assert bad.status_code == 422


# ---------- Filter (UC-AD-15) ----------


def test_filter_by_user_and_action_contains(client, admin):
    olive = make_user("owner", "olive@acme.com", name="Olive")
    bob = make_user("analyst", "bob@beta.com", name="Bob")
    add_entry(olive, "Detection rule created", datetime(2026, 12, 1, tzinfo=UTC))
    add_entry(bob, "Detection rule deleted", datetime(2026, 12, 2, tzinfo=UTC))
    add_entry(bob, "Logged in", datetime(2026, 12, 3, tzinfo=UTC))
    assert log(client, admin, user="oli")["total"] == 1
    assert log(client, admin, user="BETA.com")["total"] == 2
    assert log(client, admin, action="detection rule")["total"] == 2
    assert log(client, admin, user="bob", action="rule")["total"] == 1


def test_date_range_includes_both_days(client, admin):
    olive = make_user("owner", "olive@acme.com")
    add_entry(olive, "A", datetime(2026, 11, 30, 23, 59, tzinfo=UTC))
    add_entry(olive, "B", datetime(2026, 12, 1, 0, 0, tzinfo=UTC))
    add_entry(olive, "C", datetime(2026, 12, 2, 23, 59, tzinfo=UTC))
    add_entry(olive, "D", datetime(2026, 12, 3, 0, 0, tzinfo=UTC))
    body = log(client, admin, **{"from": "2026-12-01", "to": "2026-12-02"})
    assert [e["action"] for e in body["items"]] == ["C", "B"]


def test_from_after_to_is_422(client, admin):
    r = client.get(
        "/api/admin/audit-log",
        params={"from": "2026-12-05", "to": "2026-12-01"},
        headers=auth(admin),
    )
    assert r.status_code == 422


# ---------- What gets logged ----------


def actions(client, admin, email):
    return [e["action"] for e in log(client, admin, user=email)["items"]]


def test_logins_and_logouts_are_logged(client, admin):
    olive = make_user("owner", "olive@acme.com")
    good = {"email": "olive@acme.com", "password": PASSWORD}
    bad = {"email": "olive@acme.com", "password": "wrong password"}
    assert client.post("/api/auth/login", json=bad).status_code == 401
    token = client.post("/api/auth/login", json=good).json()["access_token"]
    client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert actions(client, admin, "olive@acme.com") == ["Logged out", "Logged in", "Login failed"]
    assert olive.id  # the entries name the user by id in target
    entry = log(client, admin, user="olive@acme.com", action="Login failed")["items"][0]
    assert entry["target"] == f"User {olive.id}"


def test_five_failed_logins_log_the_lock(client, admin):
    make_user("owner", "olive@acme.com")
    bad = {"email": "olive@acme.com", "password": "wrong password"}
    for _ in range(5):
        client.post("/api/auth/login", json=bad)
    got = actions(client, admin, "olive@acme.com")
    assert got[0] == "Account locked"
    assert got.count("Login failed") == 4


def test_profile_and_password_changes_are_logged(client, admin):
    olive = make_user("owner", "olive@acme.com", name="Olive")
    headers = auth(olive)
    client.patch("/api/me", json={"name": "Olive Tan"}, headers=headers)
    body = {"current_password": PASSWORD, "new_password": "a new password"}
    assert client.post("/api/me/password", json=body, headers=headers).status_code == 200
    items = log(client, admin, user="olive@acme.com")["items"]
    assert [e["action"] for e in items] == ["Password changed", "Profile updated"]
    assert items[1]["detail"] == "Name: Olive -> Olive Tan"


def test_admin_actions_are_logged_with_the_reason(client, admin):
    staff = {
        "name": "Max",
        "email": "max@vigil.dev",
        "role": "ml_engineer",
        "admin_password": PASSWORD,
    }
    max_id = client.post("/api/admin/staff", json=staff, headers=auth(admin)).json()["id"]
    role = {"role": "admin", "admin_password": PASSWORD}
    client.patch(f"/api/admin/users/{max_id}/role", json=role, headers=auth(admin))
    reason = {"reason": "Left the company", "admin_password": PASSWORD}
    client.post(f"/api/admin/users/{max_id}/suspend", json=reason, headers=auth(admin))
    back = {"reason": "Came back", "admin_password": PASSWORD}
    client.post(f"/api/admin/users/{max_id}/unsuspend", json=back, headers=auth(admin))

    items = log(client, admin, user="admin@vigil.dev")["items"]
    got = [
        (e["action"], e["target"], e["detail"]) for e in items if e["action"] != "Audit log viewed"
    ]
    assert got == [
        ("Account unsuspended", f"User {max_id}", "Came back"),
        ("Account suspended", f"User {max_id}", "Left the company"),
        ("Staff role changed", f"User {max_id}", "ml_engineer -> admin"),
        ("Staff account created", f"User {max_id}", "max@vigil.dev as ml_engineer"),
    ]