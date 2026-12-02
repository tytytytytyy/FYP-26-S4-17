import json
from pathlib import Path

import pytest
from app.config import settings
from app.main import app
from fastapi.testclient import TestClient

client = TestClient(app)

REPORT = {
    "trained_at": "2026-12-01T04:03:25+00:00",
    "metrics": {"precision": 0.94, "recall": 0.91, "f1": 0.92, "false_positive_rate": 0.04},
}


def use_model_folder(monkeypatch, folder: Path, report: dict | None = None) -> None:
    """Point the backend at a folder, with a metrics file in it if a report is given."""
    if report is not None:
        (folder / "baseline_metrics.json").write_text(json.dumps(report))
    monkeypatch.setattr(settings, "ml_models_dir", str(folder))


def test_scores_come_from_the_metrics_file(monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, REPORT)
    response = client.get("/api/model/performance")
    assert response.status_code == 200
    body = response.json()
    assert (body["precision"], body["recall"], body["f1"]) == (0.94, 0.91, 0.92)
    assert body["false_positive_rate"] == 0.04
    assert body["trained_at"].startswith("2026-12-01T04:03:25")
    assert body["models"] == ["Random Forest", "Isolation Forest"]
    assert body["base_dataset"] == "CIC-IDS2017"


def test_first_training_run_counts_as_version_1(monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, REPORT)
    assert client.get("/api/model/performance").json()["version"] == "v1"


def test_version_is_read_when_the_report_has_one(monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, {**REPORT, "version": 3})
    assert client.get("/api/model/performance").json()["version"] == "v3"


def test_label_counts_are_zero_until_labels_are_stored(monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path, REPORT)
    body = client.get("/api/model/performance").json()
    assert body["labels_used"] == 0
    assert body["labels_by_disposition"] == {
        "True Positive": 0,
        "Benign Positive": 0,
        "False Positive": 0,
    }


def test_no_trained_model_gives_404(monkeypatch, tmp_path):
    use_model_folder(monkeypatch, tmp_path)
    response = client.get("/api/model/performance")
    assert response.status_code == 404
    assert response.json() == {"detail": "No model has been trained yet."}


def test_the_committed_baseline_file_matches_the_format(monkeypatch):
    models_folder = Path(__file__).resolve().parents[2] / "ml" / "models"
    if not (models_folder / "baseline_metrics.json").is_file():
        pytest.skip("no baseline_metrics.json in this checkout")
    use_model_folder(monkeypatch, models_folder)
    assert client.get("/api/model/performance").status_code == 200
