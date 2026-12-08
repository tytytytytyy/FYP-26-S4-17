# ruff: noqa: F811  (the client fixture is shared from test_sensors, as test_alerts does)
import json
from datetime import UTC, datetime, timedelta

import pytest
from app import models
from app.config import settings

from tests.test_alerts import add_user, alerts, fake_scoring, send, setup_workspace  # noqa: F401
from tests.test_sensors import TestingSession, client, make_user  # noqa: F401

# FakeScorer in test_alerts: x=1 SSH-Patator, x=2 Anomaly, x=3 PortScan, x=0 no alert.

REPORT = {
    "trained_at": "2026-12-01T04:03:25+00:00",
    "metrics": {
        "precision": 0.94,
        "recall": 0.91,
        "f1": 0.92,
        "false_positive_rate": 0.04,
        "per_category": {"SSH-Patator": {"support": 50, "caught": 45, "recall": 0.9}},
    },
}

URL = "/api/model/performance/workspace"


@pytest.fixture(autouse=True)
def model_folder(monkeypatch, tmp_path):
    (tmp_path / "baseline_metrics.json").write_text(json.dumps(REPORT))
    monkeypatch.setattr(settings, "ml_models_dir", str(tmp_path))
    return tmp_path


def close_all(client, headers, dispositions):
    """Closes the oldest open alerts with the given dispositions, in order."""
    items = sorted(alerts(client, headers, status="New")["items"], key=lambda a: a["id"])
    for alert, disposition in zip(items, dispositions):  # any extra alerts stay open
        assert client.post(f"/api/alerts/{alert['id']}/assign", json={}, headers=headers).status_code == 200
        r = client.post(
            f"/api/alerts/{alert['id']}/close",
            json={"disposition": disposition, "reason": "Checked"},
            headers=headers,
        )
        assert r.status_code == 200, r.text


def performance(client, headers, **params):
    r = client.get(URL, params=params, headers=headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_scores_come_from_closed_alerts_and_quiet_flows(client):
    owner, analyst, key, _ = setup_workspace(client)
    # 10 SSH-Patator alerts, 2 anomalies and 8 flows that raise nothing.
    send(client, key, *([1] * 10), 2, 2, *([0] * 8))
    close_all(client, analyst, ["True Positive"] * 8 + ["False Positive", "Benign Positive"]
              + ["True Positive", "False Positive"])
    body = performance(client, analyst)
    assert body["closed_alerts"] == 12
    assert body["enough_data"] is True
    assert body["labels_by_disposition"] == {
        "True Positive": 9, "Benign Positive": 1, "False Positive": 2,
    }
    assert body["flows_without_alert"] == 8
    assert body["precision"] == 0.75  # 9 of 12
    assert body["false_positive_rate"] == round(3 / 11, 4)  # 3 non-threat alerts, 8 quiet flows
    assert body["recall"] == 0.91  # held-back, current version
    assert body["model_version"] == "v1"


def test_categories_with_held_back_recall_and_anomalies_without(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 1, 2, 3, 0)
    close_all(client, analyst, ["True Positive", "False Positive", "True Positive", "True Positive"])
    rows = {c["category"]: c for c in performance(client, analyst)["by_category"]}
    assert list(rows) == ["SSH-Patator", "PortScan", "Unknown (anomaly)"]  # most labels first
    assert rows["SSH-Patator"]["labels"] == 2
    assert rows["SSH-Patator"]["precision"] == 0.5
    assert rows["SSH-Patator"]["recall"] == 0.9
    assert rows["SSH-Patator"]["false_positive_rate"] == 0.5  # 1 FP out of 1 FP + 1 quiet flow
    assert rows["PortScan"]["recall"] is None  # not in the held-back report
    assert rows["Unknown (anomaly)"]["recall"] is None


def test_too_few_closed_alerts_is_not_enough_data(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 1, 1)
    close_all(client, analyst, ["True Positive"] * 2)  # one stays open and does not count
    body = performance(client, analyst)
    assert body["closed_alerts"] == 2
    assert body["enough_data"] is False
    assert body["min_closed_alerts"] == 10


def test_open_alerts_and_other_workspaces_do_not_count(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 1)
    close_all(client, analyst, ["True Positive", "False Positive"])
    send(client, key, 1)  # stays open
    other, _ = make_user(role="owner", email="other@b.com")
    body = performance(client, other)
    assert body["closed_alerts"] == 0
    assert body["precision"] is None
    assert performance(client, analyst)["closed_alerts"] == 2


def test_rule_alerts_are_left_out(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 1)
    close_all(client, analyst, ["True Positive", "False Positive"])
    with TestingSession() as db:
        alert = db.query(models.Alert).order_by(models.Alert.id).first()
        alert.detection_type = "Custom rule"
        db.commit()
    body = performance(client, analyst)
    assert body["closed_alerts"] == 1
    assert body["labels_by_disposition"]["False Positive"] == 1


def test_weekly_trend_uses_seven_day_steps_from_the_start_date(client):
    owner, analyst, key, _ = setup_workspace(client)
    send(client, key, 1, 1, 1)
    close_all(client, analyst, ["True Positive", "False Positive", "True Positive"])
    today = datetime.now(UTC).date()
    with TestingSession() as db:
        first = db.query(models.Alert).order_by(models.Alert.id).first()
        first.created_at = datetime.now(UTC) - timedelta(days=20)
        db.commit()
    body = performance(client, analyst, date_from=str(today - timedelta(days=27)), date_to=str(today))
    weeks = body["by_week"]
    assert len(weeks) == 4
    assert weeks[0]["week_start"] == str(today - timedelta(days=27))
    assert [w["closed_alerts"] for w in weeks] == [0, 1, 0, 2]
    assert weeks[1]["precision"] == 1.0
    assert weeks[3]["precision"] == 0.5
    assert weeks[0]["precision"] is None
    assert all(w["recall"] == 0.91 for w in weeks)


def test_default_range_is_the_last_30_days(client):
    owner, analyst, key, _ = setup_workspace(client)
    body = performance(client, analyst)
    today = datetime.now(UTC).date()
    assert body["date_to"] == str(today)
    assert body["date_from"] == str(today - timedelta(days=29))
    assert len(body["by_week"]) == 5


def test_recall_follows_the_version_that_was_live(client, model_folder):
    versions = model_folder / "versions"
    for version_id, recall in ((1, 0.8), (2, 0.95)):
        (versions / str(version_id)).mkdir(parents=True)
        report = {**REPORT, "metrics": {**REPORT["metrics"], "recall": recall}}
        (versions / str(version_id) / "report.json").write_text(json.dumps(report))
    now = datetime.now(UTC)
    registry = {"versions": [
        {"id": 1, "status": "Superseded", "source": "baseline",
         "created_at": (now - timedelta(days=40)).isoformat()},
        {"id": 2, "status": "Active", "source": "manual",
         "created_at": (now - timedelta(days=3)).isoformat()},
        {"id": 3, "status": "Held", "source": "manual", "created_at": now.isoformat()},
    ]}
    (versions / "registry.json").write_text(json.dumps(registry))
    owner, analyst, key, _ = setup_workspace(client)
    today = now.date()
    body = performance(client, analyst, date_from=str(today - timedelta(days=13)), date_to=str(today))
    assert body["model_version"] == "v2"
    assert body["recall"] == 0.95
    assert [w["recall"] for w in body["by_week"]] == [0.8, 0.95]


def test_works_before_any_model_is_trained(client, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "ml_models_dir", str(tmp_path / "empty"))
    owner, analyst, key, _ = setup_workspace(client)
    body = performance(client, analyst)
    assert body["model_version"] is None
    assert body["recall"] is None


def test_bad_date_ranges_are_rejected(client):
    owner, analyst, key, _ = setup_workspace(client)
    r = client.get(URL, params={"date_from": "2026-12-05", "date_to": "2026-12-01"}, headers=analyst)
    assert r.status_code == 422
    r = client.get(URL, params={"date_from": "2025-01-01", "date_to": "2026-12-01"}, headers=analyst)
    assert r.status_code == 422


def test_staff_and_logged_out_users_cannot_view_it(client):
    ml, _ = make_user(role="ml_engineer", email="ml@test.com")
    assert client.get(URL, headers=ml).status_code == 403
    assert client.get(URL).status_code == 401
