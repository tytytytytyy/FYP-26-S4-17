import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models  # noqa: F401  (loads the tables so create_all knows them)
from app.db import Base, get_db
from app.main import app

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