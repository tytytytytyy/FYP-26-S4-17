from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, update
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
    invites = {}  # email -> the raw token the "email" would carry
    monkeypatch.setattr(
        "app.routers.team.send_member_invite_email",
        lambda email, workspace_name, token: invites.update({email: token}),
    )
    with TestClient(app) as c:
        c.invites = invites
        yield c
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)


def make_workspace(name="Acme", plan="trial", days_left=14):
    with TestingSession() as db:
        ws = models.Workspace(
            name=name, plan=plan, trial_ends_at=datetime.now(UTC) + timedelta(days=days_left)
        )
        db.add(ws)
        db.commit()
        return ws.id


def make_user(role, email, workspace_id=None):
    with TestingSession() as db:
        user = models.User(
            workspace_id=workspace_id,
            name=role.title(),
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


@pytest.fixture
def owner():
    return make_user("owner", "olive@acme.com", make_workspace())


def invite(client, owner, email="alex@acme.com", role="analyst", name="Alex"):
    body = {"name": name, "email": email, "role": role}
    return client.post("/api/team/invites", json=body, headers=auth(owner))


def accept(client, email, password="a new password"):
    token = client.invites[email]
    return client.post("/api/auth/reset-password", json={"token": token, "new_password": password})


def members(client, user):
    r = client.get("/api/team/members", headers=auth(user))
    assert r.status_code == 200, r.text
    return {m["email"]: m for m in r.json()["items"]}


def audit_actions():
    with TestingSession() as db:
        return [a.action for a in db.scalars(select(models.AuditEntry).order_by(models.AuditEntry.id))]


# ---------- Who can use it ----------


def test_only_the_owner_and_soc_manager_can_invite(client, owner):
    manager = make_user("soc_manager", "sam@acme.com", owner.workspace_id)
    assert invite(client, manager, email="bo@acme.com").status_code == 201
    for role in ("senior_analyst", "analyst", "it_admin"):
        user = make_user(role, f"{role}@acme.com", owner.workspace_id)
        assert invite(client, user, email=f"x-{role}@acme.com").status_code == 403
    staff = make_user("admin", "ada@vigil.dev")
    assert invite(client, staff).status_code == 403


def test_only_the_owner_can_invite_a_soc_manager(client, owner):
    manager = make_user("soc_manager", "sam@acme.com", owner.workspace_id)
    assert invite(client, manager, role="soc_manager").status_code == 403
    # The Owner's SOC Manager invite cannot be resent or cancelled by a SOC Manager either.
    member_id = invite(client, owner, role="soc_manager").json()["id"]
    path = f"/api/team/invites/{member_id}"
    assert client.post(f"{path}/resend", headers=auth(manager)).status_code == 403
    assert client.delete(path, headers=auth(manager)).status_code == 403
    # Other invites they can manage, even ones the Owner sent.
    other_id = invite(client, owner, email="bo@acme.com").json()["id"]
    other = f"/api/team/invites/{other_id}"
    assert client.post(f"{other}/resend", headers=auth(manager)).status_code == 200
    assert client.delete(other, headers=auth(manager)).status_code == 204


def test_owner_and_soc_manager_can_see_the_team(client, owner):
    manager = make_user("soc_manager", "sam@acme.com", owner.workspace_id)
    analyst = make_user("analyst", "ana@acme.com", owner.workspace_id)
    assert set(members(client, manager)) == {"olive@acme.com", "sam@acme.com", "ana@acme.com"}
    assert client.get("/api/team/members", headers=auth(analyst)).status_code == 403


def test_team_list_only_shows_your_own_workspace(client, owner):
    other = make_user("owner", "bob@other.com", make_workspace("Other Co"))
    make_user("analyst", "spy@other.com", other.workspace_id)
    assert set(members(client, owner)) == {"olive@acme.com"}


# ---------- Inviting and accepting ----------


def test_invited_member_sets_a_password_and_logs_in_with_their_role(client, owner):
    r = invite(client, owner, email="Alex@Acme.com", role="senior_analyst")
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "invited"
    assert r.json()["invite_expires_at"] is not None

    # Not usable until the password is set through the link.
    login = {"email": "alex@acme.com", "password": "a new password"}
    assert client.post("/api/auth/login", json=login).status_code == 401
    assert accept(client, "alex@acme.com").status_code == 200

    r = client.post("/api/auth/login", json=login)
    assert r.status_code == 200
    assert r.json()["role"] == "senior_analyst"
    me = client.get("/api/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"})
    assert me.json()["workspace"]["id"] == owner.workspace_id
    assert members(client, owner)["alex@acme.com"]["status"] == "active"


def test_every_member_role_can_be_invited_but_not_owner_or_staff(client, owner):
    for role in ("soc_manager", "senior_analyst", "analyst", "it_admin"):
        assert invite(client, owner, email=f"{role}@acme.com", role=role).status_code == 201
    for role in ("owner", "admin", "ml_engineer"):
        assert invite(client, owner, email=f"bad-{role}@acme.com", role=role).status_code == 422


def test_an_email_can_only_belong_to_one_account(client, owner):
    make_user("owner", "bob@other.com", make_workspace("Other Co"))
    assert invite(client, owner, email="bob@other.com").status_code == 409
    assert invite(client, owner, email="olive@acme.com").status_code == 409
    assert invite(client, owner).status_code == 201
    assert invite(client, owner).status_code == 409


def test_blank_name_and_bad_email_are_refused(client, owner):
    assert invite(client, owner, name="   ").status_code == 422
    assert invite(client, owner, email="not-an-email").status_code == 422


def test_invites_are_written_to_the_audit_log(client, owner):
    member_id = invite(client, owner).json()["id"]
    client.post(f"/api/team/invites/{member_id}/resend", headers=auth(owner))
    client.delete(f"/api/team/invites/{member_id}", headers=auth(owner))
    assert audit_actions() == ["Member invited", "Invite resent", "Invite cancelled"]


# ---------- Trial rules ----------


def test_trial_allows_five_people_including_waiting_invites(client, owner):
    for n in range(4):
        assert invite(client, owner, email=f"m{n}@acme.com").status_code == 201
    r = invite(client, owner, email="sixth@acme.com")
    assert r.status_code == 409
    assert "trial allows 5" in r.json()["detail"]

    # Cancelling a waiting invite frees its place.
    waiting = members(client, owner)["m0@acme.com"]["id"]
    assert client.delete(f"/api/team/invites/{waiting}", headers=auth(owner)).status_code == 204
    assert invite(client, owner, email="sixth@acme.com").status_code == 201


def test_subscribed_workspace_has_no_member_limit(client):
    owner = make_user("owner", "olive@acme.com", make_workspace(plan="subscribed"))
    for n in range(6):
        assert invite(client, owner, email=f"m{n}@acme.com").status_code == 201


def test_expired_trial_cannot_invite(client):
    owner = make_user("owner", "olive@acme.com", make_workspace(days_left=-1))
    r = invite(client, owner)
    assert r.status_code == 403
    assert "trial has ended" in r.json()["detail"]


# ---------- Resend and expiry ----------


def expire_links(email):
    with TestingSession() as db:
        user = db.scalar(select(models.User).where(models.User.email == email))
        db.execute(
            update(models.AuthToken)
            .where(models.AuthToken.user_id == user.id)
            .values(expires_at=datetime.now(UTC) - timedelta(minutes=1))
        )
        db.commit()


def test_expired_invite_shows_and_can_be_resent(client, owner):
    member_id = invite(client, owner).json()["id"]
    expire_links("alex@acme.com")
    assert members(client, owner)["alex@acme.com"]["status"] == "invite_expired"
    assert accept(client, "alex@acme.com").status_code == 400

    r = client.post(f"/api/team/invites/{member_id}/resend", headers=auth(owner))
    assert r.status_code == 200
    assert r.json()["status"] == "invited"
    assert accept(client, "alex@acme.com").status_code == 200


def test_resending_ends_the_old_link(client, owner):
    member_id = invite(client, owner).json()["id"]
    old_token = client.invites["alex@acme.com"]
    client.post(f"/api/team/invites/{member_id}/resend", headers=auth(owner))
    assert client.invites["alex@acme.com"] != old_token
    r = client.post(
        "/api/auth/reset-password", json={"token": old_token, "new_password": "a new password"}
    )
    assert r.status_code == 400
    assert accept(client, "alex@acme.com").status_code == 200


def test_accepted_members_cannot_be_resent_or_cancelled(client, owner):
    member_id = invite(client, owner).json()["id"]
    accept(client, "alex@acme.com")
    path = f"/api/team/invites/{member_id}"
    assert client.post(f"{path}/resend", headers=auth(owner)).status_code == 409
    assert client.delete(path, headers=auth(owner)).status_code == 409


# ---------- Cancel ----------


def test_cancelling_frees_the_email_and_keeps_the_audit_trail(client, owner):
    member_id = invite(client, owner).json()["id"]
    # Someone guessing the waiting account's password leaves a line pointing at it.
    client.post("/api/auth/login", json={"email": "alex@acme.com", "password": "guess12345"})
    assert client.delete(f"/api/team/invites/{member_id}", headers=auth(owner)).status_code == 204

    assert "alex@acme.com" not in members(client, owner)
    assert accept(client, "alex@acme.com").status_code == 400  # the old link is gone too
    with TestingSession() as db:
        failed = db.scalar(select(models.AuditEntry).where(models.AuditEntry.action == "Login failed"))
        assert failed.user_id is None and failed.target == f"User {member_id}"
    assert invite(client, owner).status_code == 201


def test_cannot_touch_another_workspaces_invites(client, owner):
    other = make_user("owner", "bob@other.com", make_workspace("Other Co"))
    member_id = invite(client, other, email="carl@other.com").json()["id"]
    path = f"/api/team/invites/{member_id}"
    assert client.delete(path, headers=auth(owner)).status_code == 404
    assert client.post(f"{path}/resend", headers=auth(owner)).status_code == 404