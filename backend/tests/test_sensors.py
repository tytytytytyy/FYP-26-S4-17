import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models
from app.db import Base, get_db
from app.main import app
from app.security import create_access_token, hash_password

engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def override_get_db():
    db = TestingSession()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def client():
    Base.metadata.create_all(engine)
    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
    Base.metadata.drop_all(engine)


def make_user(role="owner", plan="trial", email="owner@test.com"):
    """Adds a verified user in a new workspace and returns (login headers, workspace id)."""
    with TestingSession() as db:
        workspace = models.Workspace(
            name="Test Co", plan=plan, trial_ends_at=datetime.now(UTC) + timedelta(days=14)
        )
        db.add(workspace)
        db.flush()
        user = models.User(
            workspace_id=workspace.id,
            name="Test",
            email=email,
            password_hash=hash_password("password123"),
            role=role,
            email_verified=True,
        )
        db.add(user)
        db.commit()
        return {"Authorization": f"Bearer {create_access_token(user)}"}, user.workspace_id


def flow(flow_id=None):
    return {
        "flow_id": str(flow_id or uuid.uuid4()),
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.9",
        "src_port": 51514,
        "dst_port": 22,
        "protocol": 6,
        "start_time": "2026-12-01T10:00:00Z",
        "duration_ms": 1200.5,
        "total_bytes": 18234,
        "features": {"Flow Bytes/s": 5321.2},
    }


def connect(client, headers, name="Office gateway"):
    r = client.post("/api/sensors", json={"name": name}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


# ---------- Connect sensor (POST /api/sensors) ----------


def test_connect_returns_key_once(client):
    headers, _ = make_user()
    body = connect(client, headers)
    assert body["sensor_key"].startswith("vgl_")
    listed = client.get("/api/sensors", headers=headers).json()["items"]
    assert "sensor_key" not in listed[0]


def test_key_is_stored_hashed(client):
    headers, _ = make_user()
    key = connect(client, headers)["sensor_key"]
    with TestingSession() as db:
        assert db.scalar(select(models.Sensor)).key_hash != key


def test_trial_allows_only_one_sensor(client):
    headers, _ = make_user(plan="trial")
    connect(client, headers)
    r = client.post("/api/sensors", json={"name": "Second"}, headers=headers)
    assert r.status_code == 403
    assert r.json()["detail"] == "Trials are limited to 1 sensor"


def test_subscribed_workspace_can_add_more(client):
    headers, _ = make_user(plan="subscribed")
    connect(client, headers, "One")
    connect(client, headers, "Two")
    assert len(client.get("/api/sensors", headers=headers).json()["items"]) == 2


def test_deleting_the_trial_sensor_frees_the_slot(client):
    headers, _ = make_user(plan="trial")
    sensor = connect(client, headers)
    assert client.delete(f"/api/sensors/{sensor['id']}", headers=headers).status_code == 204
    connect(client, headers, "Replacement")


def test_analyst_cannot_manage_sensors(client):
    headers, _ = make_user(role="analyst")
    assert client.post("/api/sensors", json={"name": "x"}, headers=headers).status_code == 403
    assert client.get("/api/sensors", headers=headers).status_code == 403


def test_it_admin_can_connect(client):
    headers, _ = make_user(role="it_admin")
    connect(client, headers)


def test_not_logged_in_is_401(client):
    assert client.get("/api/sensors").status_code == 401


def test_blank_or_duplicate_name_rejected(client):
    headers, _ = make_user(plan="subscribed")
    assert client.post("/api/sensors", json={"name": "   "}, headers=headers).status_code == 422
    connect(client, headers, "Office")
    assert client.post("/api/sensors", json={"name": "office"}, headers=headers).status_code == 409


def test_expired_trial_cannot_connect(client):
    headers, workspace_id = make_user()
    with TestingSession() as db:
        db.get(models.Workspace, workspace_id).trial_ends_at = datetime.now(UTC) - timedelta(days=1)
        db.commit()
    assert client.post("/api/sensors", json={"name": "x"}, headers=headers).status_code == 403


# ---------- Sensor key on /api/flows and heartbeat ----------


def test_flows_without_or_with_wrong_key_are_401(client):
    assert client.post("/api/flows", json={"flows": [flow()]}).status_code == 401
    r = client.post("/api/flows", json={"flows": [flow()]}, headers={"X-Sensor-Key": "vgl_nope"})
    assert r.status_code == 401


def test_flows_with_key_are_stored_and_resends_skipped(client):
    headers, _ = make_user()
    key = {"X-Sensor-Key": connect(client, headers)["sensor_key"]}
    same = uuid.uuid4()
    r = client.post("/api/flows", json={"flows": [flow(same), flow()]}, headers=key)
    assert r.status_code == 202
    assert r.json() == {"received": 2, "duplicates": 0}
    r = client.post("/api/flows", json={"flows": [flow(same), flow(same)]}, headers=key)
    assert r.json() == {"received": 0, "duplicates": 2}
    assert client.get("/api/sensors", headers=headers).json()["items"][0]["flows_last_hour"] == 2


def test_bad_flow_is_422(client):
    headers, _ = make_user()
    key = {"X-Sensor-Key": connect(client, headers)["sensor_key"]}
    r = client.post("/api/flows", json={"flows": [{"src_ip": "not-an-ip"}]}, headers=key)
    assert r.status_code == 422


def test_over_500_flows_is_413(client):
    headers, _ = make_user()
    key = {"X-Sensor-Key": connect(client, headers)["sensor_key"]}
    r = client.post("/api/flows", json={"flows": [flow() for _ in range(501)]}, headers=key)
    assert r.status_code == 413


def test_heartbeat_marks_sensor_online(client):
    headers, _ = make_user()
    key = {"X-Sensor-Key": connect(client, headers)["sensor_key"]}
    assert client.get("/api/sensors", headers=headers).json()["items"][0]["status"] == "Offline"
    beat = {"version": "0.1.0", "buffered_flows": 0, "interface": "enp0s3"}
    assert client.post("/api/sensors/heartbeat", json=beat, headers=key).status_code == 200
    sensor = client.get("/api/sensors", headers=headers).json()["items"][0]
    assert sensor["status"] == "Online"
    assert sensor["interface"] == "enp0s3"
    assert sensor["last_seen"] is not None


def test_no_heartbeat_for_3_minutes_is_offline(client):
    headers, _ = make_user()
    key = {"X-Sensor-Key": connect(client, headers)["sensor_key"]}
    client.post("/api/sensors/heartbeat", json={"version": "0.1.0"}, headers=key)
    with TestingSession() as db:
        db.scalar(select(models.Sensor)).last_seen = datetime.now(UTC) - timedelta(
            minutes=3, seconds=1
        )
        db.commit()
    assert client.get("/api/sensors", headers=headers).json()["items"][0]["status"] == "Offline"


def test_heartbeat_without_key_is_401(client):
    assert client.post("/api/sensors/heartbeat", json={"version": "0.1.0"}).status_code == 401


# ---------- View, rename and delete (UC-SU-27 to 29) ----------


def test_offline_sensors_listed_first(client):
    headers, _ = make_user(plan="subscribed")
    key_a = {"X-Sensor-Key": connect(client, headers, "A online")["sensor_key"]}
    connect(client, headers, "B offline")  # never sends a heartbeat
    client.post("/api/sensors/heartbeat", json={"version": "0.1.0"}, headers=key_a)
    names = [s["name"] for s in client.get("/api/sensors", headers=headers).json()["items"]]
    assert names == ["B offline", "A online"]


def test_rename_keeps_key_working(client):
    headers, _ = make_user()
    sensor = connect(client, headers)
    r = client.patch(f"/api/sensors/{sensor['id']}", json={"name": "Server room"}, headers=headers)
    assert r.status_code == 200
    assert r.json()["name"] == "Server room"
    key = {"X-Sensor-Key": sensor["sensor_key"]}
    assert (
        client.post("/api/sensors/heartbeat", json={"version": "0.1.0"}, headers=key).status_code
        == 200
    )


def test_delete_revokes_key_and_keeps_flows(client):
    headers, _ = make_user()
    sensor = connect(client, headers)
    key = {"X-Sensor-Key": sensor["sensor_key"]}
    client.post("/api/flows", json={"flows": [flow()]}, headers=key)
    assert client.delete(f"/api/sensors/{sensor['id']}", headers=headers).status_code == 204
    assert client.post("/api/flows", json={"flows": [flow()]}, headers=key).status_code == 401
    assert client.get("/api/sensors", headers=headers).json()["total"] == 0
    with TestingSession() as db:
        assert len(db.scalars(select(models.FlowRecord)).all()) == 1


def test_cannot_touch_another_workspaces_sensor(client):
    owner_a, _ = make_user(email="a@test.com")
    owner_b, _ = make_user(email="b@test.com")
    sensor = connect(client, owner_a)
    assert client.get(f"/api/sensors/{sensor['id']}", headers=owner_b).status_code == 404
    assert (
        client.patch(
            f"/api/sensors/{sensor['id']}", json={"name": "x"}, headers=owner_b
        ).status_code
        == 404
    )
    assert client.delete(f"/api/sensors/{sensor['id']}", headers=owner_b).status_code == 404
