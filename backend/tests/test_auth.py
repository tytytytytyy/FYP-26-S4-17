from datetime import UTC, datetime, timedelta
import bcrypt
import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models  # (also loads the tables so create_all knows them)
from app.db import Base, get_db
from app.main import app
from app.routers import auth as auth_routes
from app.config import settings
from app.security import ALGORITHM, PREHASH_PREFIX

# CI has no PostgreSQL, so tests use a throwaway SQLite database in memory.
engine = create_engine(
    "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
)
TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

SIGNUP = {"company": "Test Co", "name": "Ty", "email": "ty@test.com", "password": "password123"}
LOGIN = {"email": "ty@test.com", "password": "password123"}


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
    sent = {}
    monkeypatch.setattr(
        "app.routers.auth.send_verify_email", lambda email, token: sent.update({email: token})
    )
    with TestClient(app) as c:
        c.sent = sent
        yield c
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)


def signup_and_verify(client):
    assert client.post("/api/auth/trial", json=SIGNUP).status_code == 201
    token = client.sent["ty@test.com"]
    assert client.get("/api/auth/verify", params={"token": token}).status_code == 200


def login_token(client):
    r = client.post("/api/auth/login", json=LOGIN)
    assert r.status_code == 200
    return r.json()["access_token"]


def test_trial_creates_owner_on_trial(client):
    r = client.post("/api/auth/trial", json=SIGNUP)
    assert r.status_code == 201
    body = r.json()
    assert body["role"] == "owner"
    assert body["workspace"]["plan"] == "trial"
    assert body["workspace"]["trial_ends_at"] is not None


def test_same_email_twice_is_409(client):
    client.post("/api/auth/trial", json=SIGNUP)
    r = client.post("/api/auth/trial", json=SIGNUP)
    assert r.status_code == 409


def test_login_before_verify_is_403(client):
    client.post("/api/auth/trial", json=SIGNUP)
    r = client.post("/api/auth/login", json=LOGIN)
    assert r.status_code == 403


def test_verify_link_works_only_once(client):
    client.post("/api/auth/trial", json=SIGNUP)
    token = client.sent["ty@test.com"]
    assert client.get("/api/auth/verify", params={"token": token}).status_code == 200
    assert client.get("/api/auth/verify", params={"token": token}).status_code == 400


def test_login_after_verify_returns_token(client):
    signup_and_verify(client)
    r = client.post("/api/auth/login", json=LOGIN)
    assert r.status_code == 200
    assert r.json()["role"] == "owner"
    assert r.json()["access_token"].startswith("eyJ")


def test_logout_stops_old_token(client):
    signup_and_verify(client)
    headers = {"Authorization": f"Bearer {login_token(client)}"}
    assert client.post("/api/auth/logout", headers=headers).status_code == 204
    assert client.post("/api/auth/logout", headers=headers).status_code == 401


def test_no_token_is_401(client):
    assert client.post("/api/auth/logout").status_code == 401


def test_unknown_email_and_wrong_password_look_the_same(client):
    signup_and_verify(client)
    unknown = client.post("/api/auth/login", json={"email": "nobody@test.com", "password": "x"})
    wrong = client.post("/api/auth/login", json={**LOGIN, "password": "wrongpass"})
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.json() == wrong.json()


def test_five_wrong_passwords_lock_the_account(client):
    signup_and_verify(client)
    for _ in range(5):
        r = client.post("/api/auth/login", json={**LOGIN, "password": "wrongpass"})
        assert r.status_code == 401
    r = client.post("/api/auth/login", json=LOGIN)
    assert r.status_code == 423


@pytest.fixture
def reset_mail(monkeypatch):
    sent = {}
    monkeypatch.setattr(
        "app.routers.auth.send_reset_email", lambda email, token: sent.update({email: token})
    )
    return sent


def test_forgot_password_same_reply_for_unknown_email(client, reset_mail):
    signup_and_verify(client)
    known = client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    unknown = client.post("/api/auth/forgot-password", json={"email": "nobody@test.com"})
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()
    assert "nobody@test.com" not in reset_mail


def test_reset_password_changes_password(client, reset_mail):
    signup_and_verify(client)
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    token = reset_mail["ty@test.com"]
    r = client.post(
        "/api/auth/reset-password", json={"token": token, "new_password": "newpass123"}
    )
    assert r.status_code == 200
    assert client.post("/api/auth/login", json=LOGIN).status_code == 401
    new_login = client.post("/api/auth/login", json={**LOGIN, "password": "newpass123"})
    assert new_login.status_code == 200


def test_reset_link_works_only_once(client, reset_mail):
    signup_and_verify(client)
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    body = {"token": reset_mail["ty@test.com"], "new_password": "newpass123"}
    assert client.post("/api/auth/reset-password", json=body).status_code == 200
    assert client.post("/api/auth/reset-password", json=body).status_code == 400


def test_new_reset_link_ends_the_older_one(client, reset_mail):
    signup_and_verify(client)
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    first = reset_mail["ty@test.com"]
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    second = reset_mail["ty@test.com"]
    assert first != second
    old = {"token": first, "new_password": "newpass123"}
    assert client.post("/api/auth/reset-password", json=old).status_code == 400
    new = {"token": second, "new_password": "newpass123"}
    assert client.post("/api/auth/reset-password", json=new).status_code == 200


def test_changing_password_ends_waiting_reset_links(client, reset_mail, monkeypatch):
    monkeypatch.setattr("app.routers.me.send_password_changed_email", lambda email: None)
    signup_and_verify(client)
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    waiting = reset_mail["ty@test.com"]
    change = {"current_password": "password123", "new_password": "newpass123"}
    assert client.post("/api/me/password", json=change, headers=auth(login_token(client))).status_code == 200
    # The earlier link can't be used to undo the new password.
    body = {"token": waiting, "new_password": "attacker99"}
    assert client.post("/api/auth/reset-password", json=body).status_code == 400
    assert client.post("/api/auth/login", json={**LOGIN, "password": "newpass123"}).status_code == 200


def test_checking_a_reset_link_changes_nothing(client, reset_mail):
    signup_and_verify(client)
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    token = reset_mail["ty@test.com"]
    check = {"token": token}
    assert client.post("/api/auth/reset-password/check", json=check).status_code == 200
    assert client.post("/api/auth/reset-password/check", json=check).status_code == 200
    # Checking did not use the link up.
    body = {"token": token, "new_password": "newpass123"}
    assert client.post("/api/auth/reset-password", json=body).status_code == 200


def test_check_refuses_used_ended_and_unknown_links(client, reset_mail):
    signup_and_verify(client)
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    ended = reset_mail["ty@test.com"]
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    used = reset_mail["ty@test.com"]
    client.post("/api/auth/reset-password", json={"token": used, "new_password": "newpass123"})
    for token in [ended, used, "not-a-real-token"]:
        r = client.post("/api/auth/reset-password/check", json={"token": token})
        assert r.status_code == 400
        assert r.json()["detail"] == "This link is invalid or has expired"


def test_check_refuses_an_expired_link(client, reset_mail):
    signup_and_verify(client)
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    db = TestingSession()
    db.execute(update(models.AuthToken).values(expires_at=datetime.now(UTC) - timedelta(minutes=1)))
    db.commit()
    db.close()
    r = client.post("/api/auth/reset-password/check", json={"token": reset_mail["ty@test.com"]})
    assert r.status_code == 400


def test_reset_logs_out_old_tokens(client, reset_mail):
    signup_and_verify(client)
    headers = {"Authorization": f"Bearer {login_token(client)}"}
    client.post("/api/auth/forgot-password", json={"email": "ty@test.com"})
    body = {"token": reset_mail["ty@test.com"], "new_password": "newpass123"}
    client.post("/api/auth/reset-password", json=body)
    assert client.post("/api/auth/logout", headers=headers).status_code == 401


def test_verify_token_cannot_reset_password(client):
    client.post("/api/auth/trial", json=SIGNUP)
    body = {"token": client.sent["ty@test.com"], "new_password": "newpass123"}
    assert client.post("/api/auth/reset-password", json=body).status_code == 400


def test_password_length_limits(client):
    for bad in ["a" * 7, "a" * 129]:
        r = client.post("/api/auth/trial", json={**SIGNUP, "password": bad})
        assert r.status_code == 422
    r = client.post("/api/auth/trial", json={**SIGNUP, "password": "a" * 128})
    assert r.status_code == 201


def test_every_character_of_a_long_password_counts(client):
    # bcrypt alone only reads 72 bytes, so these two would have matched before the SHA-256 step.
    long_password = "a" * 72 + "right ending"
    client.post("/api/auth/trial", json={**SIGNUP, "password": long_password})
    client.get("/api/auth/verify", params={"token": client.sent["ty@test.com"]})
    wrong = client.post("/api/auth/login", json={**LOGIN, "password": "a" * 72 + "wrong ending"})
    assert wrong.status_code == 401
    right = client.post("/api/auth/login", json={**LOGIN, "password": long_password})
    assert right.status_code == 200


def test_new_hashes_are_never_the_plain_password(client):
    signup_and_verify(client)
    with TestingSession() as db:
        stored = db.scalar(select(models.User.password_hash))
    assert stored.startswith(PREHASH_PREFIX)
    assert "password123" not in stored


def test_an_older_hash_still_logs_in_and_is_upgraded(client):
    signup_and_verify(client)
    old_style = bcrypt.hashpw(b"password123", bcrypt.gensalt()).decode()
    with TestingSession() as db:
        db.execute(update(models.User).values(password_hash=old_style))
        db.commit()
    assert client.post("/api/auth/login", json=LOGIN).status_code == 200
    with TestingSession() as db:
        stored = db.scalar(select(models.User.password_hash))
    assert stored.startswith(PREHASH_PREFIX)
    assert client.post("/api/auth/login", json=LOGIN).status_code == 200


def test_an_older_hash_with_a_wrong_password_is_not_upgraded(client):
    signup_and_verify(client)
    old_style = bcrypt.hashpw(b"password123", bcrypt.gensalt()).decode()
    with TestingSession() as db:
        db.execute(update(models.User).values(password_hash=old_style))
        db.commit()
    r = client.post("/api/auth/login", json={**LOGIN, "password": "wrongpass"})
    assert r.status_code == 401
    with TestingSession() as db:
        assert db.scalar(select(models.User.password_hash)) == old_style


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_get_me_shows_profile_and_trial(client):
    signup_and_verify(client)
    r = client.get("/api/me", headers=auth(login_token(client)))
    assert r.status_code == 200
    body = r.json()
    assert body["email"] == "ty@test.com"
    assert body["role"] == "owner"
    assert body["workspace"]["plan"] == "trial"
    assert body["created_at"] is not None


def test_get_me_needs_login(client):
    assert client.get("/api/me").status_code == 401


def test_update_name(client):
    signup_and_verify(client)
    token = login_token(client)
    r = client.patch("/api/me", json={"name": "  Tai  "}, headers=auth(token))
    assert r.status_code == 200
    assert r.json()["name"] == "Tai"
    assert client.get("/api/me", headers=auth(token)).json()["name"] == "Tai"


def test_update_name_only_spaces_is_422(client):
    signup_and_verify(client)
    token = login_token(client)
    r = client.patch("/api/me", json={"name": "   "}, headers=auth(token))
    assert r.status_code == 422
    assert client.get("/api/me", headers=auth(token)).json()["name"] != ""


def test_update_with_nothing_is_422(client):
    signup_and_verify(client)
    r = client.patch("/api/me", json={}, headers=auth(login_token(client)))
    assert r.status_code == 422


def test_change_password(client, monkeypatch):
    emailed = []
    monkeypatch.setattr("app.routers.me.send_password_changed_email", emailed.append)
    signup_and_verify(client)
    old_token = login_token(client)
    body = {"current_password": "password123", "new_password": "newpass123"}
    r = client.post("/api/me/password", json=body, headers=auth(old_token))
    assert r.status_code == 200
    new_token = r.json()["access_token"]
    # This device keeps working with the new token, other devices are signed out.
    assert client.get("/api/me", headers=auth(new_token)).status_code == 200
    assert client.get("/api/me", headers=auth(old_token)).status_code == 401
    # Only the new password logs in now.
    assert client.post("/api/auth/login", json=LOGIN).status_code == 401
    new_login = {"email": "ty@test.com", "password": "newpass123"}
    assert client.post("/api/auth/login", json=new_login).status_code == 200
    # The user is told their password changed (UC-SU-06 step 10).
    assert emailed == ["ty@test.com"]


def test_change_password_wrong_current_is_400(client):
    signup_and_verify(client)
    body = {"current_password": "wrongpass1", "new_password": "newpass123"}
    r = client.post("/api/me/password", json=body, headers=auth(login_token(client)))
    assert r.status_code == 400
    assert r.json()["detail"] == "Incorrect current password"


def test_change_password_same_as_old_is_400(client):
    signup_and_verify(client)
    body = {"current_password": "password123", "new_password": "password123"}
    r = client.post("/api/me/password", json=body, headers=auth(login_token(client)))
    assert r.status_code == 400


# ---------- Session renewal (NFR-S3: log out after 30 minutes without activity) ----------


def test_refresh_gives_a_working_token(client):
    signup_and_verify(client)
    r = client.post("/api/me/refresh", headers=auth(login_token(client)))
    assert r.status_code == 200
    assert r.json()["role"] == "owner"
    assert client.get("/api/me", headers=auth(r.json()["access_token"])).status_code == 200


def test_refresh_needs_login(client):
    assert client.post("/api/me/refresh").status_code == 401


def test_refresh_after_logout_is_401(client):
    signup_and_verify(client)
    token = login_token(client)
    assert client.post("/api/auth/logout", headers=auth(token)).status_code == 204
    assert client.post("/api/me/refresh", headers=auth(token)).status_code == 401


def test_expired_token_cannot_be_refreshed(client):
    signup_and_verify(client)
    payload = jwt.decode(login_token(client), settings.jwt_secret, algorithms=[ALGORITHM])
    payload["exp"] = payload["iat"] - 1
    expired = jwt.encode(payload, settings.jwt_secret, algorithm=ALGORITHM)
    assert client.post("/api/me/refresh", headers=auth(expired)).status_code == 401


# ---------- Login secrets and timing ----------


def test_jwt_secret_is_never_the_public_default():
    # "change-me" is in .env.example on GitHub, so tokens signed with it could be forged.
    assert settings.jwt_secret not in ("", "change-me")


def test_unknown_email_still_checks_a_password(client, monkeypatch):
    # Without this, a wrong email answers much faster than a wrong password,
    # which tells an attacker which emails have accounts.
    checked = []
    real_verify = auth_routes.verify_password
    monkeypatch.setattr(
        auth_routes, "verify_password", lambda pw, hashed: checked.append(hashed) or real_verify(pw, hashed)
    )
    body = {"email": "nobody@example.com", "password": "password123"}
    assert client.post("/api/auth/login", json=body).status_code == 401
    assert checked == [auth_routes.DUMMY_HASH]