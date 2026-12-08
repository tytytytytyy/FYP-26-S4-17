import json
import uuid
from datetime import UTC, date, datetime

import pytest
from app import models
from app.config import settings
from app.main import app
from app.retraining import DatabaseLabelSource, RetrainRunner, get_retrain_job, get_runner

from tests import test_sensors
from tests.test_retrain import FakeJob
from tests.test_sensors import TestingSession, make_user

# The same in-memory database that the sensor tests use.
client = test_sensors.client

FEATURES = {"Flow Bytes/s": 10.0, "Flow Duration": 5.0}


def add_workspace(db, opted_in):
    workspace = models.Workspace(name="Co", model_improvement_opt_in=opted_in)
    db.add(workspace)
    db.flush()
    sensor = models.Sensor(workspace_id=workspace.id, name="s1", key_hash=uuid.uuid4().hex)
    db.add(sensor)
    db.flush()
    return workspace, sensor


def add_alert(
    db, workspace, sensor, disposition, closed_at, category="DoS Hulk", features=FEATURES
):
    """Saves a flow and the alert raised for it. `disposition=None` means still open."""
    flow = models.FlowRecord(
        flow_id=uuid.uuid4(),
        sensor_id=sensor.id,
        workspace_id=workspace.id,
        data={"features": features} if features is not None else {},
    )
    db.add(flow)
    db.flush()
    alert = models.Alert(
        workspace_id=workspace.id,
        flow_pk=flow.id,
        severity="High",
        confidence=0.9,
        detection_type="Known attack" if category else "Anomaly",
        attack_category=category,
        sensor_names=[sensor.name],
        disposition=disposition,
        closed_at=closed_at,
    )
    db.add(alert)
    db.flush()
    return alert


def closed(day):
    return datetime(2026, 12, day, 10, 0, tzinfo=UTC)


@pytest.mark.usefixtures("client")
def test_closed_alerts_of_opted_in_workspaces_become_labelled_flows():
    with TestingSession() as db:
        workspace, sensor = add_workspace(db, opted_in=True)
        add_alert(db, workspace, sensor, "True Positive", closed(5), category="DoS Hulk")
        add_alert(db, workspace, sensor, "False Positive", closed(5), category="Bot")
        db.commit()

        flows = DatabaseLabelSource(db).accepted_flows(None, None)

    assert len(flows) == 2
    assert {(f.disposition, f.attack_category) for f in flows} == {
        ("True Positive", "DoS Hulk"),
        ("False Positive", "Bot"),
    }
    assert all(f.features == FEATURES for f in flows)


@pytest.mark.usefixtures("client")
def test_an_anomaly_has_no_attack_category():
    with TestingSession() as db:
        workspace, sensor = add_workspace(db, opted_in=True)
        add_alert(db, workspace, sensor, "True Positive", closed(5), category=None)
        db.commit()

        flows = DatabaseLabelSource(db).accepted_flows(None, None)

    assert [f.attack_category for f in flows] == [None]


@pytest.mark.usefixtures("client")
def test_workspaces_that_did_not_opt_in_are_left_out():
    with TestingSession() as db:
        workspace, sensor = add_workspace(db, opted_in=False)
        add_alert(db, workspace, sensor, "True Positive", closed(5))
        db.commit()

        flows = DatabaseLabelSource(db).accepted_flows(None, None)

    assert flows == []


@pytest.mark.usefixtures("client")
def test_alerts_that_are_still_open_are_left_out():
    with TestingSession() as db:
        workspace, sensor = add_workspace(db, opted_in=True)
        add_alert(db, workspace, sensor, None, None)
        db.commit()

        flows = DatabaseLabelSource(db).accepted_flows(None, None)

    assert flows == []


@pytest.mark.usefixtures("client")
def test_the_date_range_is_checked_against_the_day_the_alert_was_closed():
    with TestingSession() as db:
        workspace, sensor = add_workspace(db, opted_in=True)
        for day in (3, 5, 7):
            add_alert(db, workspace, sensor, "False Positive", closed(day))
        db.commit()
        source = DatabaseLabelSource(db)

        # Both ends count, so an alert closed on the last day is still included.
        assert len(source.accepted_flows(date(2026, 12, 5), date(2026, 12, 7))) == 2
        assert len(source.accepted_flows(date(2026, 12, 4), None)) == 2
        assert len(source.accepted_flows(None, date(2026, 12, 3))) == 1
        assert source.accepted_flows(date(2026, 12, 8), None) == []


@pytest.mark.usefixtures("client")
def test_flows_without_features_cannot_be_learned_from_and_are_skipped():
    with TestingSession() as db:
        workspace, sensor = add_workspace(db, opted_in=True)
        add_alert(db, workspace, sensor, "True Positive", closed(5), features=None)
        add_alert(db, workspace, sensor, "True Positive", closed(5))
        db.commit()

        flows = DatabaseLabelSource(db).accepted_flows(None, None)

    assert len(flows) == 1


def test_the_retrain_endpoint_reads_its_labels_from_the_database(client, monkeypatch, tmp_path):
    (tmp_path / "baseline_metrics.json").write_text(json.dumps({"metrics": {}}))
    monkeypatch.setattr(settings, "ml_models_dir", str(tmp_path))
    engineer, _ = make_user(role="ml_engineer", email="ml@test.com")
    with TestingSession() as db:
        workspace, sensor = add_workspace(db, opted_in=True)
        add_alert(db, workspace, sensor, "True Positive", closed(5), category="Bot")
        db.commit()
    job = FakeJob()
    app.dependency_overrides[get_runner] = lambda: RetrainRunner()
    app.dependency_overrides[get_retrain_job] = lambda: job

    response = client.post("/api/model/retrain", headers=engineer)

    assert response.status_code == 202
    labelled = job.calls[0][2]
    assert [(f.disposition, f.attack_category) for f in labelled] == [("True Positive", "Bot")]


def test_the_retrain_endpoint_says_so_when_no_workspace_shared_labels(
    client, monkeypatch, tmp_path
):
    (tmp_path / "baseline_metrics.json").write_text(json.dumps({"metrics": {}}))
    monkeypatch.setattr(settings, "ml_models_dir", str(tmp_path))
    engineer, _ = make_user(role="ml_engineer", email="ml@test.com")
    app.dependency_overrides[get_runner] = lambda: RetrainRunner()
    app.dependency_overrides[get_retrain_job] = lambda: FakeJob()

    response = client.post("/api/model/retrain", headers=engineer)

    assert response.status_code == 409
    assert response.json() == {"detail": "No new labels available for the selected scope"}


@pytest.mark.usefixtures("client")
def test_alerts_raised_by_custom_rules_are_not_training_labels():
    with TestingSession() as db:
        workspace, sensor = add_workspace(db, opted_in=True)
        add_alert(db, workspace, sensor, "True Positive", closed(5), category="DoS Hulk")
        rule_alert = add_alert(db, workspace, sensor, "True Positive", closed(5), category="My typo")
        rule_alert.detection_type = "Custom rule"
        db.commit()

        flows = DatabaseLabelSource(db).accepted_flows(None, None)

    assert [f.attack_category for f in flows] == ["DoS Hulk"]
