# ruff: noqa: F811  (the client fixture is shared from test_sensors, as test_alerts does)
from sqlalchemy import select

from app import models
from tests.test_alerts import add_user, fake_scoring, send  # noqa: F401
from tests.test_sensors import TestingSession, client, connect, make_user  # noqa: F401

URL = "/api/settings/thresholds"


def setup():
    owner, workspace_id = make_user(role="owner", plan="subscribed", email="owner@a.com")
    analyst = add_user(workspace_id, "analyst", "analyst@a.com")
    manager = add_user(workspace_id, "soc_manager", "manager@a.com")
    return owner, analyst, manager, workspace_id


def set_range(low, high, default):
    with TestingSession() as db:
        db.add(models.ThresholdRange(min_confidence=low, max_confidence=high, default_confidence=default))
        db.commit()


def test_shows_threshold_and_default_range(client):
    _, analyst, _, _ = setup()
    r = client.get(URL, headers=analyst)
    assert r.status_code == 200
    assert r.json() == {"min_confidence": 0.5, "allowed_min": 0.3, "allowed_max": 0.95, "default": 0.5}


def test_uses_the_range_the_ml_engineer_saved(client):
    _, analyst, _, _ = setup()
    set_range(0.4, 0.9, 0.6)
    body = client.get(URL, headers=analyst).json()
    assert (body["allowed_min"], body["allowed_max"], body["default"]) == (0.4, 0.9, 0.6)


def test_owner_and_manager_change_it_and_it_is_audited(client):
    owner, _, manager, workspace_id = setup()
    r = client.put(URL, json={"min_confidence": 0.7}, headers=owner)
    assert r.status_code == 200, r.text
    assert r.json()["min_confidence"] == 0.7
    r = client.put(URL, json={"min_confidence": 0.65}, headers=manager)
    assert r.status_code == 200
    with TestingSession() as db:
        assert db.get(models.Workspace, workspace_id).min_confidence == 0.65
        rows = list(db.scalars(select(models.AuditEntry)))
    assert [(row.target, row.detail) for row in rows] == [
        ("Alert threshold", "0.50 -> 0.70"),
        ("Alert threshold", "0.70 -> 0.65"),
    ]


def test_analyst_cannot_change_it(client):
    _, analyst, _, _ = setup()
    assert client.put(URL, json={"min_confidence": 0.7}, headers=analyst).status_code == 403
    assert client.post(f"{URL}/reset", headers=analyst).status_code == 403


def test_outside_the_range_shows_the_range(client):
    owner, _, _, _ = setup()
    r = client.put(URL, json={"min_confidence": 0.99}, headers=owner)
    assert r.status_code == 422
    assert r.json()["detail"] == "The threshold must be between 0.30 and 0.95 (the allowed range)."
    assert client.put(URL, json={"min_confidence": 0.1}, headers=owner).status_code == 422


def test_reset_to_default(client):
    owner, _, _, workspace_id = setup()
    set_range(0.4, 0.9, 0.6)
    client.put(URL, json={"min_confidence": 0.8}, headers=owner)
    r = client.post(f"{URL}/reset", headers=owner)
    assert r.status_code == 200
    assert r.json()["min_confidence"] == 0.6
    with TestingSession() as db:
        actions = [row.action for row in db.scalars(select(models.AuditEntry))]
    assert actions[-1] == "Alert threshold reset to default"


def test_new_threshold_is_used_for_new_flows(client, fake_scoring):
    owner, _, _, _ = setup()
    key = connect(client, owner)["sensor_key"]
    client.put(URL, json={"min_confidence": 0.85}, headers=owner)
    send(client, key, 1)
    assert fake_scoring.thresholds[-1] == 0.85
