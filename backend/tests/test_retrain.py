import json
from types import SimpleNamespace

import pytest
from app import models
from app.config import settings
from app.main import app
from app.retraining import (
    AnalystFlow,
    RetrainRunner,
    get_label_source,
    get_retrain_job,
    get_runner,
    outcome_from_result,
)
from app.schemas import MetricChange, RetrainOutcome

from tests import test_sensors
from tests.test_sensors import TestingSession, make_user

# The same test client and in-memory database that the sensor tests use.
client = test_sensors.client

FLOW = AnalystFlow(
    features={"Flow Bytes/s": 10.0}, disposition="False Positive", attack_category=None
)

OUTCOME = RetrainOutcome(
    version="v2",
    status="Held",
    improved=[MetricChange(metric="recall", before=0.9, after=0.95)],
    worsened=[MetricChange(metric="precision", before=0.97, after=0.96)],
    precision=0.96,
    recall=0.95,
    f1=0.955,
    false_positive_rate=0.01,
    analyst_labels={"BENIGN": 1},
)


class FakeLabels:
    def __init__(self, flows):
        self.flows = flows
        self.asked = None

    def accepted_flows(self, date_from, date_to):
        self.asked = (date_from, date_to)
        return self.flows


class FakeJob:
    """Stands in for the real training. Remembers what it was given."""

    def __init__(self, outcome=OUTCOME, error=None):
        self.outcome, self.error, self.calls = outcome, error, []

    def __call__(self, models_dir, data_dir, flows):
        self.calls.append((models_dir, data_dir, list(flows)))
        if self.error:
            raise self.error
        return self.outcome


@pytest.fixture
def engineer(client):
    headers, _ = make_user(role="ml_engineer", email="ml@test.com")
    return headers


@pytest.fixture
def model_folder(monkeypatch, tmp_path):
    (tmp_path / "baseline_metrics.json").write_text(json.dumps({"metrics": {}}))
    monkeypatch.setattr(settings, "ml_models_dir", str(tmp_path))
    monkeypatch.setattr(settings, "ml_data_dir", "csv-folder")
    return tmp_path


@pytest.fixture
def setup(model_folder):
    """A fresh runner, two labelled flows and a fake job for each test."""
    runner, labels, job = RetrainRunner(), FakeLabels([FLOW, FLOW]), FakeJob()
    app.dependency_overrides[get_runner] = lambda: runner
    app.dependency_overrides[get_label_source] = lambda: labels
    app.dependency_overrides[get_retrain_job] = lambda: job
    return runner, labels, job


def test_retraining_starts_and_the_result_can_be_read_afterwards(client, engineer, setup):
    started = client.post("/api/model/retrain", headers=engineer)

    assert started.status_code == 202
    assert started.json()["status"] == "running"
    run_id = started.json()["run_id"]

    done = client.get(f"/api/model/retrain/{run_id}", headers=engineer).json()
    assert done["status"] == "finished"
    assert done["finished_at"] is not None
    assert done["error"] is None
    assert done["outcome"]["version"] == "v2"
    assert done["outcome"]["status"] == "Held"
    assert done["outcome"]["worsened"] == [{"metric": "precision", "before": 0.97, "after": 0.96}]


def test_the_job_gets_the_folders_and_the_labelled_flows(client, engineer, setup, model_folder):
    _, _, job = setup

    client.post("/api/model/retrain", headers=engineer)

    assert job.calls == [(str(model_folder), "csv-folder", [FLOW, FLOW])]


def test_the_date_range_goes_to_the_label_source(client, engineer, setup):
    _, labels, _ = setup

    client.post(
        "/api/model/retrain",
        json={"date_from": "2026-12-01", "date_to": "2026-12-05"},
        headers=engineer,
    )

    assert [str(day) for day in labels.asked] == ["2026-12-01", "2026-12-05"]


def test_a_range_that_ends_before_it_starts_is_422(client, engineer, setup):
    response = client.post(
        "/api/model/retrain",
        json={"date_from": "2026-12-05", "date_to": "2026-12-01"},
        headers=engineer,
    )

    assert response.status_code == 422


def test_only_an_ml_engineer_can_retrain(client, setup):
    owner, _ = make_user(role="owner", email="owner@test.com")

    assert client.post("/api/model/retrain").status_code == 401
    assert client.post("/api/model/retrain", headers=owner).status_code == 403


def test_only_an_ml_engineer_can_read_a_run(client, setup):
    owner, _ = make_user(role="owner", email="owner@test.com")

    assert client.get("/api/model/retrain/abc").status_code == 401
    assert client.get("/api/model/retrain/abc", headers=owner).status_code == 403


def test_a_run_in_progress_refuses_a_second_one(client, engineer, setup):
    runner, _, job = setup
    runner.begin()

    response = client.post("/api/model/retrain", headers=engineer)

    assert response.status_code == 409
    assert response.json() == {"detail": "A model retraining run is already in progress"}
    assert job.calls == []


def test_no_labels_gives_a_clear_message_and_starts_nothing(client, engineer, setup):
    runner, labels, job = setup
    labels.flows = []

    response = client.post("/api/model/retrain", headers=engineer)

    assert response.status_code == 409
    assert response.json() == {"detail": "No new labels available for the selected scope"}
    assert not runner.is_running()
    assert job.calls == []


def test_without_a_trained_model_there_is_nothing_to_retrain(client, engineer, setup, model_folder):
    (model_folder / "baseline_metrics.json").unlink()

    response = client.post("/api/model/retrain", headers=engineer)

    assert response.status_code == 404
    assert response.json() == {"detail": "No model has been trained yet."}


def test_a_failed_run_says_so_without_the_error_details(client, engineer, setup):
    runner, _, job = setup
    job.error = RuntimeError("boom at /srv/secret/path")

    run_id = client.post("/api/model/retrain", headers=engineer).json()["run_id"]

    run = client.get(f"/api/model/retrain/{run_id}", headers=engineer).json()
    assert run["status"] == "failed"
    assert run["outcome"] is None
    assert "secret" not in run["error"]
    assert "Training failed" in run["error"]


def test_a_new_run_can_start_after_a_failed_one(client, engineer, setup):
    _, _, job = setup
    job.error = RuntimeError("boom")
    client.post("/api/model/retrain", headers=engineer)
    job.error = None

    second = client.post("/api/model/retrain", headers=engineer)

    assert second.status_code == 202


def test_an_unknown_run_is_404(client, engineer, setup):
    response = client.get("/api/model/retrain/does-not-exist", headers=engineer)

    assert response.status_code == 404
    assert response.json() == {"detail": "No such retraining run"}


def test_the_runner_keeps_only_the_latest_runs():
    runner = RetrainRunner()
    first = runner.begin()
    runner.execute(first.run_id, lambda: OUTCOME)
    for _ in range(25):
        run = runner.begin()
        runner.execute(run.run_id, lambda: OUTCOME)

    assert runner.status(run.run_id).status == "finished"
    with pytest.raises(KeyError):
        runner.status(first.run_id)


def test_the_outcome_status_is_the_gate_result_not_the_version_status():
    # ids_ml says the version became "Active", and the gate said "Auto-approved".
    # The API shows the gate result, which is what the PRD (UC-ML-14) calls the three outcomes.
    gate = {
        "outcome": "Auto-approved",
        "improved": [{"metric": "recall", "before": 0.9, "after": 0.95}],
        "worsened": [],
    }
    result = SimpleNamespace(
        version_id=2,
        status=SimpleNamespace(value="Active"),
        gate=SimpleNamespace(to_dict=lambda: gate),
        metrics=SimpleNamespace(precision=0.97, recall=0.95, f1=0.96, false_positive_rate=0.01),
        analyst_labels={"BENIGN": 1},
    )

    outcome = outcome_from_result(result)

    assert outcome.version == "v2"
    assert outcome.status == "Auto-approved"
    assert outcome.improved == [MetricChange(metric="recall", before=0.9, after=0.95)]
    assert outcome.worsened == []
    assert outcome.recall == 0.95
    assert outcome.analyst_labels == {"BENIGN": 1}


# ---------- Preview, latest run and "before" scores (Retrain page, M-01) ----------


def test_preview_counts_the_labels_a_run_would_use(client, engineer, setup):
    _, labels, _ = setup
    labels.flows = [FLOW, FLOW, AnalystFlow({"Flow Bytes/s": 1.0}, "True Positive", "DDoS")]

    response = client.get(
        "/api/model/retrain/preview",
        params={"date_from": "2026-12-01", "date_to": "2026-12-05"},
        headers=engineer,
    )

    assert response.status_code == 200
    assert response.json() == {
        "labels": 3,
        "labels_by_disposition": {"True Positive": 1, "Benign Positive": 0, "False Positive": 2},
        "running": False,
    }
    assert [str(day) for day in labels.asked] == ["2026-12-01", "2026-12-05"]


def test_preview_says_when_a_run_is_in_progress(client, engineer, setup):
    runner, _, _ = setup
    runner.begin()

    assert client.get("/api/model/retrain/preview", headers=engineer).json()["running"] is True


def test_preview_rejects_a_backwards_range(client, engineer, setup):
    response = client.get(
        "/api/model/retrain/preview",
        params={"date_from": "2026-12-05", "date_to": "2026-12-01"},
        headers=engineer,
    )

    assert response.status_code == 422


def test_latest_is_null_before_any_run_and_then_the_newest(client, engineer, setup):
    assert client.get("/api/model/retrain/latest", headers=engineer).json() is None

    first = client.post("/api/model/retrain", headers=engineer).json()["run_id"]
    second = client.post("/api/model/retrain", headers=engineer).json()["run_id"]

    latest = client.get("/api/model/retrain/latest", headers=engineer).json()
    assert latest["run_id"] == second != first
    assert latest["status"] == "finished"


def test_a_run_keeps_the_active_scores_from_when_it_started(client, engineer, setup, model_folder):
    report = {"version": 3, "metrics": {"precision": 0.97, "recall": 0.9, "f1": 0.93,
                                        "false_positive_rate": 0.01}}
    (model_folder / "baseline_metrics.json").write_text(json.dumps(report))

    run = client.post("/api/model/retrain", headers=engineer).json()

    assert run["before"] == {
        "version": "v3", "precision": 0.97, "recall": 0.9, "f1": 0.93, "false_positive_rate": 0.01,
    }


def test_only_an_ml_engineer_can_preview_or_see_the_latest_run(client, setup):
    owner, _ = make_user(role="owner", email="owner@test.com")

    for path in ("/api/model/retrain/preview", "/api/model/retrain/latest"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers=owner).status_code == 403


def audit_lines():
    with TestingSession() as db:
        return [(row.action, row.target, row.detail) for row in db.query(models.AuditEntry)]


def test_start_and_gate_outcome_go_in_the_audit_log(client, engineer, setup):
    run_id = client.post("/api/model/retrain", headers=engineer).json()["run_id"]

    assert audit_lines() == [
        ("Model retraining started", "Model", f"Run {run_id[:8]}: 2 labels"),
        ("Model retraining finished", "Model", f"Run {run_id[:8]}: v2 Held"),
    ]


def test_a_failed_run_is_audited_as_failed(client, engineer, setup):
    _, _, job = setup
    job.error = RuntimeError("boom")

    run_id = client.post("/api/model/retrain", headers=engineer).json()["run_id"]

    assert audit_lines()[-1] == ("Model retraining finished", "Model", f"Run {run_id[:8]}: failed")
