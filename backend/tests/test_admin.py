import uuid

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
    invites = {}
    monkeypatch.setattr(
        "app.routers.admin.send_staff_invite_email",
        lambda email, token: invites.update({email: token}),
    )
    with TestClient(app) as c:
        c.invites = invites
        yield c
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)


def make_user(role, email, name="User", workspace=None, verified=True, suspended=False):
    with TestingSession() as db:
        ws_id = None
        if workspace:
            ws = models.Workspace(name=workspace, plan="trial")
            db.add(ws)
            db.flush()
            ws_id = ws.id
        user = models.User(
            workspace_id=ws_id,
            name=name,
            email=email,
            password_hash=hash_password(PASSWORD),
            role=role,
            email_verified=verified,
            is_suspended=suspended,
        )
        db.add(user)
        db.commit()
        return user


def auth(user):
    return {"Authorization": f"Bearer {create_access_token(user)}"}


@pytest.fixture
def admin():
    return make_user("admin", "admin@vigil.dev", name="Ada")


# ---------- Who can use it ----------


@pytest.mark.parametrize("role", ["owner", "soc_manager", "analyst", "ml_engineer"])
def test_only_admins_can_use_the_portal(client, role):
    user = make_user(role, f"{role}@a.com", workspace="Co" if role != "ml_engineer" else None)
    assert client.get("/api/admin/users", headers=auth(user)).status_code == 403


def test_portal_needs_login(client):
    assert client.get("/api/admin/users").status_code == 401


# ---------- Search and view (UC-AD-08, 09) ----------


def test_list_shows_customers_and_staff_with_status(client, admin):
    make_user("owner", "owner@acme.com", name="Olive", workspace="Acme")
    make_user("analyst", "new@acme.com", name="Nina", verified=False)
    make_user("ml_engineer", "ml@vigil.dev", name="Max", suspended=True)
    body = client.get("/api/admin/users", headers=auth(admin)).json()
    assert body["total"] == 4
    by_email = {u["email"]: u for u in body["items"]}
    assert by_email["owner@acme.com"]["company"] == "Acme"
    assert by_email["owner@acme.com"]["plan"] == "trial"
    assert by_email["owner@acme.com"]["status"] == "active"
    assert by_email["new@acme.com"]["status"] == "unverified"
    assert by_email["ml@vigil.dev"]["status"] == "suspended"
    assert by_email["ml@vigil.dev"]["company"] is None


def test_search_by_name_email_or_id(client, admin):
    olive = make_user("owner", "owner@acme.com", name="Olive", workspace="Acme")
    make_user("owner", "bob@beta.com", name="Bob", workspace="Beta")
    get = lambda q: client.get("/api/admin/users", params={"q": q}, headers=auth(admin)).json()  # noqa: E731
    assert [u["email"] for u in get("oli")["items"]] == ["owner@acme.com"]
    assert [u["email"] for u in get("BETA.COM")["items"]] == ["bob@beta.com"]
    assert [u["email"] for u in get(str(olive.id))["items"]] == ["owner@acme.com"]


def test_filter_by_role_and_status(client, admin):
    make_user("owner", "owner@acme.com", workspace="Acme")
    make_user("analyst", "a@acme.com")
    make_user("ml_engineer", "ml@vigil.dev", suspended=True)
    get = lambda **p: client.get("/api/admin/users", params=p, headers=auth(admin)).json()  # noqa: E731
    assert get(role="customer")["total"] == 2
    assert get(role="ml_engineer")["total"] == 1
    assert get(role="admin")["total"] == 1
    assert get(status="suspended")["total"] == 1
    assert get(role="customer", status="active")["total"] == 2


def test_paging(client, admin):
    for i in range(5):
        make_user("analyst", f"a{i}@acme.com")
    body = client.get(
        "/api/admin/users", params={"page": 2, "page_size": 2}, headers=auth(admin)
    ).json()
    assert body["total"] == 6
    assert len(body["items"]) == 2


def test_view_one_user(client, admin):
    olive = make_user("owner", "owner@acme.com", name="Olive", workspace="Acme")
    body = client.get(f"/api/admin/users/{olive.id}", headers=auth(admin)).json()
    assert body["name"] == "Olive"
    assert body["email_verified"] is True
    assert body["created_at"] is not None
    assert client.get("/api/admin/users/999", headers=auth(admin)).status_code == 404


# ---------- Create staff (UC-AD-07) ----------


def test_create_staff_sends_a_link_that_sets_the_password(client, admin):
    r = client.post(
        "/api/admin/staff",
        json={
            "name": "Max",
            "email": "Max@Vigil.dev",
            "role": "ml_engineer",
            "admin_password": PASSWORD,
        },
        headers=auth(admin),
    )
    assert r.status_code == 201, r.text
    assert r.json()["role"] == "ml_engineer"
    assert r.json()["status"] == "unverified"
    token = client.invites["max@vigil.dev"]

    # Not usable until the password is set through the link.
    login = {"email": "max@vigil.dev", "password": "a new password"}
    assert client.post("/api/auth/login", json=login).status_code == 401
    r = client.post(
        "/api/auth/reset-password", json={"token": token, "new_password": "a new password"}
    )
    assert r.status_code == 200
    r = client.post("/api/auth/login", json=login)
    assert r.status_code == 200
    assert r.json()["role"] == "ml_engineer"


def test_create_staff_checks_the_admin_password(client, admin):
    body = {"name": "Max", "email": "max@vigil.dev", "role": "admin", "admin_password": "wrong"}
    r = client.post("/api/admin/staff", json=body, headers=auth(admin))
    assert r.status_code == 400
    assert r.json()["detail"] == "Incorrect password"
    assert client.invites == {}


def test_create_staff_rejects_a_used_email_and_customer_roles(client, admin):
    make_user("owner", "owner@acme.com", workspace="Acme")
    used = {"name": "X", "email": "owner@acme.com", "role": "admin", "admin_password": PASSWORD}
    assert client.post("/api/admin/staff", json=used, headers=auth(admin)).status_code == 409
    customer = {"name": "X", "email": "x@vigil.dev", "role": "analyst", "admin_password": PASSWORD}
    assert client.post("/api/admin/staff", json=customer, headers=auth(admin)).status_code == 422


# ---------- Change staff role (UC-AD-10) ----------


def test_change_staff_role_ends_their_sessions(client, admin):
    max_ = make_user("ml_engineer", "ml@vigil.dev")
    old_token = auth(max_)
    r = client.patch(
        f"/api/admin/users/{max_.id}/role",
        json={"role": "admin", "admin_password": PASSWORD},
        headers=auth(admin),
    )
    assert r.status_code == 200
    assert r.json()["role"] == "admin"
    assert client.get("/api/me", headers=old_token).status_code == 401


def test_role_change_rules(client, admin):
    owner = make_user("owner", "owner@acme.com", workspace="Acme")
    body = {"role": "ml_engineer", "admin_password": PASSWORD}
    url = "/api/admin/users/{}/role"
    r = client.patch(url.format(owner.id), json=body, headers=auth(admin))
    assert r.status_code == 400 and r.json()["detail"] == "Only staff roles can be changed here"
    r = client.patch(url.format(admin.id), json=body, headers=auth(admin))
    assert r.status_code == 400 and r.json()["detail"] == "You cannot change your own role"
    other = make_user("admin", "other@vigil.dev")
    wrong = {"role": "ml_engineer", "admin_password": "wrong"}
    assert client.patch(url.format(other.id), json=wrong, headers=auth(admin)).status_code == 400


def test_another_admin_can_be_moved_but_not_a_suspended_one(client, admin):
    # The "last active Admin" check can only matter for yourself, which is already blocked,
    # because whoever asks is an active Admin too. So here: moving another Admin works.
    other = make_user("admin", "other@vigil.dev")
    gone = make_user("ml_engineer", "gone@vigil.dev", suspended=True)
    body = {"role": "ml_engineer", "admin_password": PASSWORD}
    assert (
        client.patch(
            f"/api/admin/users/{other.id}/role", json=body, headers=auth(admin)
        ).status_code
        == 200
    )
    body = {"role": "admin", "admin_password": PASSWORD}
    r = client.patch(f"/api/admin/users/{gone.id}/role", json=body, headers=auth(admin))
    assert r.status_code == 400
    assert r.json()["detail"] == "Unsuspend the account before changing its role"


# ---------- Suspend and unsuspend (UC-AD-11, 12) ----------


def add_open_alert(user, status="In Progress"):
    with TestingSession() as db:
        sensor = models.Sensor(workspace_id=user.workspace_id, name="S", key_hash=uuid.uuid4().hex)
        db.add(sensor)
        db.flush()
        flow = models.FlowRecord(
            flow_id=uuid.uuid4(), sensor_id=sensor.id, workspace_id=user.workspace_id, data={}
        )
        db.add(flow)
        db.flush()
        alert = models.Alert(
            workspace_id=user.workspace_id,
            flow_pk=flow.id,
            severity="High",
            confidence=0.9,
            detection_type="Known attack",
            status=status,
            assigned_to_id=user.id,
            sensor_names=["S"],
        )
        db.add(alert)
        db.commit()
        return alert.id


def test_suspend_blocks_login_ends_sessions_and_hands_on_alerts(client, admin):
    olive = make_user("owner", "owner@acme.com", workspace="Acme")
    alert_id = add_open_alert(olive)
    old_token = auth(olive)
    body = {"reason": "Shared their password", "admin_password": PASSWORD}
    r = client.post(f"/api/admin/users/{olive.id}/suspend", json=body, headers=auth(admin))
    assert r.status_code == 200
    assert r.json()["status"] == "suspended"
    assert client.get("/api/me", headers=old_token).status_code == 401
    login = client.post("/api/auth/login", json={"email": "owner@acme.com", "password": PASSWORD})
    assert login.status_code == 403
    with TestingSession() as db:
        alert = db.get(models.Alert, alert_id)
        # An In Progress alert escalates, so a reviewer picks it up.
        assert alert.assigned_to_id is None and alert.status == "Escalated"
        events = db.query(models.AlertEvent).filter_by(alert_id=alert_id).all()
        assert [e.action for e in events] == [f"Escalated: {olive.name} was suspended"]
        assert events[0].user_id is None  # the System did it


def test_suspending_a_reviewer_puts_their_taken_escalation_back_to_waiting(client, admin):
    reviewer = make_user("soc_manager", "soc@acme.com", workspace="Acme")
    alert_id = add_open_alert(reviewer, status="Escalated")
    body = {"reason": "Left the company", "admin_password": PASSWORD}
    r = client.post(f"/api/admin/users/{reviewer.id}/suspend", json=body, headers=auth(admin))
    assert r.status_code == 200
    with TestingSession() as db:
        alert = db.get(models.Alert, alert_id)
        assert alert.assigned_to_id is None and alert.status == "Escalated"
        events = db.query(models.AlertEvent).filter_by(alert_id=alert_id).all()
        assert [e.action for e in events] == [f"Back to the escalated queue: {reviewer.name} was suspended"]


def test_suspend_rules(client, admin):
    body = {"reason": "test", "admin_password": PASSWORD}
    r = client.post(f"/api/admin/users/{admin.id}/suspend", json=body, headers=auth(admin))
    assert r.status_code == 400 and r.json()["detail"] == "You cannot suspend your own account"
    olive = make_user("owner", "owner@acme.com", workspace="Acme")
    no_reason = {"reason": "   ", "admin_password": PASSWORD}
    assert (
        client.post(
            f"/api/admin/users/{olive.id}/suspend", json=no_reason, headers=auth(admin)
        ).status_code
        == 422
    )
    wrong = {"reason": "test", "admin_password": "wrong"}
    assert (
        client.post(
            f"/api/admin/users/{olive.id}/suspend", json=wrong, headers=auth(admin)
        ).status_code
        == 400
    )


def test_unsuspend_lets_them_log_in_again(client, admin):
    olive = make_user("owner", "owner@acme.com", workspace="Acme", suspended=True)
    body = {"reason": "Cleared after review", "admin_password": PASSWORD}
    r = client.post(f"/api/admin/users/{olive.id}/unsuspend", json=body, headers=auth(admin))
    assert r.status_code == 200
    assert r.json()["status"] == "active"
    login = client.post("/api/auth/login", json={"email": "owner@acme.com", "password": PASSWORD})
    assert login.status_code == 200
    again = client.post(f"/api/admin/users/{olive.id}/unsuspend", json=body, headers=auth(admin))
    assert again.status_code == 400