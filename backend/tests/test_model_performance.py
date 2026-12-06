import json
from pathlib import Path

import pytest
from app.config import settings

from tests import test_auth
from tests.test_auth import login_token, signup_and_verify

# The same test client and in-memory database that the auth tests use.
client = test_auth.client

REPORT = {
    "trained_at": "2026-12-01T04:03:25+00:00",
    "metrics": {
        "precision": 0.94,
        "recall": 0.91,
        "f1": 0.92,
        "false_positive_rate": 0.04,
        "per_category": {
            "DDoS": {"support": 200, "caught": 199, "recall": 0.995},
            "Bot": {"support": 100, "caught": 80, "recall": 0.8},
        },
    },
}


def use_model_folder(monkeypatch, folder: Path, report: dict | None = None) -> None:
    """Point the backend at a folder, with a metrics file in it if a report is given."""
    if report is not None:
        (folder / "baseline_metrics.json").write_text(json.dumps(report))
    monkeypatch.setattr(settings, "ml_models_dir", str(folder))


@pytest.fixture
def auth(client):
    """Headers of a user who has signed up, verified the email and logged in."""
    signup_and_verify(client)
    return {"Authorization": f"Bearer {login_token(client)}"}


def test_scores_come_from_the_metrics_file(client, auth, monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, REPORT)
    response = client.get("/api/model/performance", headers=auth)
    assert response.status_code == 200
    body = response.json()
    assert (body["precision"], body["recall"], body["f1"]) == (0.94, 0.91, 0.92)
    assert body["false_positive_rate"] == 0.04
    assert body["trained_at"].startswith("2026-12-01T04:03:25")
    assert body["models"] == ["Random Forest", "Isolation Forest"]
    assert body["base_dataset"] == "CIC-IDS2017"


def test_first_training_run_counts_as_version_1(client, auth, monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, REPORT)
    assert client.get("/api/model/performance", headers=auth).json()["version"] == "v1"


def test_version_is_read_when_the_report_has_one(client, auth, monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, {**REPORT, "version": 3})
    assert client.get("/api/model/performance", headers=auth).json()["version"] == "v3"


def test_label_counts_are_zero_until_labels_are_stored(client, auth, monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, REPORT)
    body = client.get("/api/model/performance", headers=auth).json()
    assert body["labels_used"] == 0
    assert body["labels_by_disposition"] == {
        "True Positive": 0,
        "Benign Positive": 0,
        "False Positive": 0,
    }


def test_recall_per_attack_category_comes_from_the_file(client, auth, monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, REPORT)
    body = client.get("/api/model/performance", headers=auth).json()
    assert body["by_category"] == [
        {"category": "Bot", "flows": 100, "recall": 0.8},
        {"category": "DDoS", "flows": 200, "recall": 0.995},
    ]


def test_a_report_without_category_scores_gives_an_empty_list(client, auth, monkeypatch, tmp_path):
    metrics = {k: v for k, v in REPORT["metrics"].items() if k != "per_category"}
    use_model_folder(monkeypatch, tmp_path, {**REPORT, "metrics": metrics})
    body = client.get("/api/model/performance", headers=auth).json()
    assert body["by_category"] == []


def test_no_trained_model_gives_404(client, auth, monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path)
    response = client.get("/api/model/performance", headers=auth)
    assert response.status_code == 404
    assert response.json() == {"detail": "No model has been trained yet."}


def test_the_committed_baseline_file_matches_the_format(client, auth, monkeypatch):
    models_folder = Path(__file__).resolve().parents[2] / "ml" / "models"
    if not (models_folder / "baseline_metrics.json").is_file():
        pytest.skip("no baseline_metrics.json in this checkout")
    use_model_folder(monkeypatch, models_folder)
    response = client.get("/api/model/performance", headers=auth)
    assert response.status_code == 200
    assert "DDoS" in [row["category"] for row in response.json()["by_category"]]


def test_no_token_gives_401(client, monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, REPORT)
    assert client.get("/api/model/performance").status_code == 401


def test_a_wrong_token_gives_401(client, monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, REPORT)
    headers = {"Authorization": "Bearer not-a-real-token"}
    assert client.get("/api/model/performance", headers=headers).status_code == 401
