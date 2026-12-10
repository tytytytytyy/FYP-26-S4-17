# ruff: noqa: F811  (the client fixture is shared from test_sensors, as test_thresholds does)
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app import models
from tests.test_alerts import add_user
from tests.test_sensors import TestingSession, client, make_user  # noqa: F401

URL = "/api/settings/model-improvement"


def workspace(workspace_id):
    with TestingSession() as db:
        return db.get(models.Workspace, workspace_id)


def test_off_by_default(client):
    owner, _ = make_user(role="owner")
    assert client.get(URL, headers=owner).json() == {"share": False, "consented_at": None}


def test_turning_on_needs_agreement(client):
    owner, workspace_id = make_user(role="owner")
    r = client.put(URL, json={"share": True}, headers=owner)
    assert r.status_code == 422
    assert workspace(workspace_id).model_improvement_opt_in is False


def test_turn_on_saves_consent_date_and_audits(client):
    owner, workspace_id = make_user(role="owner")
    r = client.put(URL, json={"share": True, "agreed": True}, headers=owner)
    assert r.status_code == 200, r.text
    assert r.json()["share"] is True
    assert r.json()["consented_at"] is not None
    assert workspace(workspace_id).model_improvement_opt_in is True
    with TestingSession() as db:
        rows = list(db.scalars(select(models.ModelImprovementConsent)))
        actions = [a.action for a in db.scalars(select(models.AuditEntry))]
    assert [row.opted_in for row in rows] == [True]
    assert actions == ["Model improvement sharing turned on"]


def test_turn_off(client):
    owner, workspace_id = make_user(role="owner")
    client.put(URL, json={"share": True, "agreed": True}, headers=owner)
    r = client.put(URL, json={"share": False}, headers=owner)
    assert r.json() == {"share": False, "consented_at": None}
    assert workspace(workspace_id).model_improvement_opt_in is False
    with TestingSession() as db:
        actions = [a.action for a in db.scalars(select(models.AuditEntry))]
    assert actions[-1] == "Model improvement sharing turned off"


def test_saving_the_same_choice_changes_nothing(client):
    owner, _ = make_user(role="owner")
    client.put(URL, json={"share": False}, headers=owner)
    with TestingSession() as db:
        assert db.scalar(select(models.AuditEntry)) is None


def test_only_the_owner(client):
    _, workspace_id = make_user(role="owner")
    manager = add_user(workspace_id, "soc_manager", "manager@a.com")
    assert client.get(URL, headers=manager).status_code == 403
    assert client.put(URL, json={"share": True, "agreed": True}, headers=manager).status_code == 403


def test_trial_ended_cannot_change(client):
    owner, workspace_id = make_user(role="owner")
    with TestingSession() as db:
        db.get(models.Workspace, workspace_id).trial_ends_at = datetime.now(UTC) - timedelta(days=1)
        db.commit()
    assert client.put(URL, json={"share": True, "agreed": True}, headers=owner).status_code == 403


def test_signup_tick_box(client):
    body = {"company": "Acme", "name": "Ana", "email": "ana@acme.com", "password": "password123"}
    assert client.post("/api/auth/trial", json=body).status_code == 201
    assert client.post(
        "/api/auth/trial", json={**body, "email": "bo@acme.com", "share_for_model_improvement": True}
    ).status_code == 201
    with TestingSession() as db:
        shares = {u.email: u.workspace.model_improvement_opt_in for u in db.scalars(select(models.User))}
        consents = db.scalars(select(models.ModelImprovementConsent)).all()
    assert shares == {"ana@acme.com": False, "bo@acme.com": True}
    assert len(consents) == 1
