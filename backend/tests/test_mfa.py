import time

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import mfa, models
from app.config import settings
from app.db import Base, get_db
from app.main import app
from app.security import hash_password, user_from_token

engine = create_engine(
    "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
)
TestingSession = sessionmaker(bind=engine)

PASSWORD = "password123"
PASSWORD_HASH = hash_password(PASSWORD)
OWNER, ANALYST, ADMIN = "owner@acme.com", "analyst@acme.com", "admin@vigil.dev"


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    """A clock the tests can move, so they never wait 30 seconds for the next code."""
    now = {"t": time.time()}
    monkeypatch.setattr(mfa.time, "time", lambda: now["t"])
    return now


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(settings, "mfa_required_roles", "owner,soc_manager,admin,ml_engineer")
    Base.metadata.create_all(engine)
    with TestingSession() as db:
        ws = models.Workspace(name="Acme", plan="subscribed")
        db.add(ws)
        db.flush()
        for email, role in [(OWNER, "owner"), (ANALYST, "analyst"), (ADMIN, "admin")]:
            db.add(
                models.User(
                    workspace_id=None if role == "admin" else ws.id,
                    name=role,
                    email=email,
                    role=role,
                    password_hash=PASSWORD_HASH,
                    email_verified=True,
                )
            )
        db.commit()

    def override():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override
    yield TestClient(app)
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def login(client, email):
    r = client.post("/api/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()


def code(secret, clock):
    return pyotp.TOTP(secret).generate_otp(int(clock["t"]) // 30)


def next_code(secret, clock):
    clock["t"] += 30
    return code(secret, clock)


def verify(client, step, typed):
    return client.post("/api/auth/mfa/verify", json={"mfa_token": step["mfa_token"], "code": typed})


def set_up(client, clock, email=OWNER):
    """Sets up MFA at login. Returns the app's secret, the backup codes and a login token."""
    step = login(client, email)
    secret = client.post("/api/auth/mfa/setup", json={"mfa_token": step["mfa_token"]}).json()["secret"]
    body = {"mfa_token": step["mfa_token"], "code": code(secret, clock)}
    r = client.post("/api/auth/mfa/enable", json=body)
    assert r.status_code == 200, r.text
    return secret, r.json()["backup_codes"], r.json()["access_token"]


def set_up_analyst(client, clock):
    token = login(client, ANALYST)["access_token"]
    r = client.post("/api/me/mfa/setup", json={"password": PASSWORD}, headers=auth(token))
    secret = r.json()["secret"]
    r = client.post("/api/me/mfa/enable", json={"code": code(secret, clock)}, headers=auth(token))
    assert r.status_code == 200, r.text
    return secret, r.json()["backup_codes"], token


# ---------- Logging in ----------


def test_required_role_must_set_up_before_getting_in(client, clock):
    step = login(client, OWNER)
    assert step["next_step"] == "mfa_setup"
    assert step["access_token"] is None
    secret, backup, token = set_up(client, clock)
    assert len(set(backup)) == 8
    assert client.get("/api/me", headers=auth(token)).status_code == 200


def test_optional_role_logs_in_with_only_a_password(client):
    r = login(client, ANALYST)
    assert r["next_step"] is None
    assert client.get("/api/me", headers=auth(r["access_token"])).status_code == 200


def test_login_needs_the_code_once_mfa_is_on(client, clock):
    secret, _, _ = set_up(client, clock)
    step = login(client, OWNER)
    assert step["next_step"] == "mfa_code"
    assert step["access_token"] is None
    assert verify(client, step, "000000").status_code == 400
    r = verify(client, step, next_code(secret, clock))
    assert r.status_code == 200
    assert client.get("/api/me", headers=auth(r.json()["access_token"])).status_code == 200


def test_the_half_way_token_is_not_a_login(client):
    token = login(client, OWNER)["mfa_token"]
    assert client.get("/api/me", headers=auth(token)).status_code == 401
    assert client.post("/api/me/refresh", headers=auth(token)).status_code == 401
    with TestingSession() as db:
        assert user_from_token(db, token) is None  # the live alert feed uses this


def test_a_login_token_can_not_be_used_as_the_half_way_token(client):
    token = login(client, ANALYST)["access_token"]
    r = client.post("/api/auth/mfa/setup", json={"mfa_token": token})
    assert r.status_code == 401


def test_a_code_works_only_once(client, clock):
    secret, _, _ = set_up(client, clock)
    typed = next_code(secret, clock)
    assert verify(client, login(client, OWNER), typed).status_code == 200
    assert verify(client, login(client, OWNER), typed).status_code == 400


def test_the_setup_code_can_not_be_reused_to_log_in(client, clock):
    secret, _, _ = set_up(client, clock)
    assert verify(client, login(client, OWNER), code(secret, clock)).status_code == 400


def test_old_codes_are_refused_but_a_slightly_slow_phone_is_fine(client, clock):
    secret, _, _ = set_up(client, clock)
    clock["t"] += 300
    step = int(clock["t"]) // 30
    totp = pyotp.TOTP(secret)
    assert verify(client, login(client, OWNER), totp.generate_otp(step - 2)).status_code == 400
    assert verify(client, login(client, OWNER), totp.generate_otp(step - 1)).status_code == 200


def test_five_wrong_codes_lock_the_account_even_with_new_logins(client, clock):
    secret, _, _ = set_up(client, clock)
    for _ in range(5):
        # Logging in again each time must not clear the count.
        assert verify(client, login(client, OWNER), "000000").status_code == 400
    r = client.post("/api/auth/login", json={"email": OWNER, "password": PASSWORD})
    assert r.status_code == 423


def test_a_locked_account_can_not_use_an_earlier_login(client, clock):
    secret, _, _ = set_up(client, clock)
    step = login(client, OWNER)
    for _ in range(5):
        verify(client, step, "000000")
    assert verify(client, step, next_code(secret, clock)).status_code == 423


def test_password_alone_can_not_move_mfa_to_another_phone(client, clock):
    set_up(client, clock)
    token = login(client, OWNER)["mfa_token"]
    assert client.post("/api/auth/mfa/setup", json={"mfa_token": token}).status_code == 409
    body = {"mfa_token": token, "code": "123456"}
    assert client.post("/api/auth/mfa/enable", json=body).status_code == 409


# ---------- Backup codes ----------


def test_each_backup_code_works_once(client, clock):
    _, backup, _ = set_up(client, clock)
    assert verify(client, login(client, OWNER), backup[0].lower()).status_code == 200
    assert verify(client, login(client, OWNER), backup[0]).status_code == 400
    r = verify(client, login(client, OWNER), backup[1])
    assert r.status_code == 200
    status = client.get("/api/me/mfa", headers=auth(r.json()["access_token"])).json()
    assert status == {"enabled": True, "required": True, "backup_codes_left": 6}


def test_new_backup_codes_replace_the_old_ones(client, clock):
    secret, old, token = set_up(client, clock)
    body = {"password": PASSWORD, "code": next_code(secret, clock)}
    r = client.post("/api/me/mfa/backup-codes", json=body, headers=auth(token))
    assert r.status_code == 200
    assert verify(client, login(client, OWNER), old[0]).status_code == 400
    assert verify(client, login(client, OWNER), r.json()["backup_codes"][0]).status_code == 200


def test_secrets_and_backup_codes_are_not_saved_in_plain_text(client, clock):
    secret, backup, _ = set_up(client, clock)
    with TestingSession() as db:
        user = db.scalar(select(models.User).where(models.User.email == OWNER))
        assert secret not in user.mfa_secret
        saved = db.scalars(select(models.MfaBackupCode.code_hash)).all()
        assert not {c.replace("-", "") for c in backup} & set(saved)


# ---------- From the Profile page ----------


def test_analyst_can_turn_it_on_and_off(client, clock):
    secret, _, token = set_up_analyst(client, clock)
    assert login(client, ANALYST)["next_step"] == "mfa_code"
    no_code = client.post("/api/me/mfa/disable", json={"password": PASSWORD}, headers=auth(token))
    assert no_code.status_code == 400
    body = {"password": PASSWORD, "code": next_code(secret, clock)}
    assert client.post("/api/me/mfa/disable", json=body, headers=auth(token)).status_code == 200
    assert login(client, ANALYST)["access_token"]


def test_required_role_can_not_turn_it_off(client, clock):
    secret, _, token = set_up(client, clock)
    body = {"password": PASSWORD, "code": next_code(secret, clock)}
    assert client.post("/api/me/mfa/disable", json=body, headers=auth(token)).status_code == 403


def test_moving_to_a_new_phone(client, clock):
    old, _, token = set_up(client, clock)
    url = "/api/me/mfa/setup"
    assert client.post(url, json={"password": PASSWORD}, headers=auth(token)).status_code == 400
    body = {"password": PASSWORD, "code": next_code(old, clock)}
    new = client.post(url, json=body, headers=auth(token)).json()["secret"]
    # Until the new phone is confirmed, the old one still works.
    assert verify(client, login(client, OWNER), next_code(old, clock)).status_code == 200
    r = client.post("/api/me/mfa/enable", json={"code": code(new, clock)}, headers=auth(token))
    assert r.status_code == 200
    assert verify(client, login(client, OWNER), next_code(old, clock)).status_code == 400
    assert verify(client, login(client, OWNER), code(new, clock)).status_code == 200


def test_setup_needs_the_right_password(client):
    token = login(client, ANALYST)["access_token"]
    r = client.post("/api/me/mfa/setup", json={"password": "wrong"}, headers=auth(token))
    assert r.status_code == 400


# ---------- Admin reset ----------


def test_admin_can_reset_mfa(client, clock):
    _, _, owner_token = set_up(client, clock)
    _, _, admin_token = set_up(client, clock, ADMIN)
    with TestingSession() as db:
        ids = {u.email: u.id for u in db.scalars(select(models.User))}
    url = f"/api/admin/users/{ids[OWNER]}/mfa/reset"
    body = {"reason": "Lost phone", "admin_password": PASSWORD}
    assert client.post(url, json=body, headers=auth(owner_token)).status_code == 403
    wrong = client.post(url, json={**body, "admin_password": "wrong"}, headers=auth(admin_token))
    assert wrong.status_code == 400
    r = client.post(url, json=body, headers=auth(admin_token))
    assert r.status_code == 200
    assert r.json()["mfa_enabled"] is False
    assert client.get("/api/me", headers=auth(owner_token)).status_code == 401  # signed out
    assert login(client, OWNER)["next_step"] == "mfa_setup"
    with TestingSession() as db:
        actions = db.scalars(select(models.AuditEntry.action)).all()
    assert "MFA reset" in actions
    own = client.post(f"/api/admin/users/{ids[ADMIN]}/mfa/reset", json=body, headers=auth(admin_token))
    assert own.status_code == 400
