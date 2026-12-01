import json

import joblib
import pytest

from ids_ml.train import run_baseline
from ids_ml.trainer import ModelTrainer

COUNTS = {"BENIGN": 300, "DoS Hulk": 120, "Bot": 40, "Web Attack � XSS": 30}


def tiny_trainer():
    return ModelTrainer(n_estimators=15, seed=3, benign_cap=200, attack_cap=100, anomaly_sample=150)


@pytest.fixture
def data_dir(tmp_path, write_cic_csv):
    folder = tmp_path / "csv"
    folder.mkdir()
    write_cic_csv(folder / "one.csv", COUNTS)
    return folder


def test_run_writes_models_holdout_and_a_metrics_report(data_dir, tmp_path):
    out = tmp_path / "out"

    report = run_baseline(data_dir, out, trainer=tiny_trainer(), log=lambda message: None)

    assert (out / "classifier.joblib").exists()
    assert (out / "anomaly_detector.joblib").exists()
    assert (out / "holdout.joblib").exists()
    saved = json.loads((out / "baseline_metrics.json").read_text())
    assert saved == json.loads(json.dumps(report))

    assert report["dataset"]["rows_read"] == 490
    assert report["dataset"]["label_counts"]["Web Attack - XSS"] == 30
    assert report["split"]["test_size"] == 0.2
    assert report["split"]["test_rows"] == 98
    assert report["split"]["train_rows"] == 392
    assert report["training"]["classifier_rows"]["BENIGN"] == 200  # 240 in the 80%, capped to 200
    assert report["metrics"]["recall"] > 0.9
    assert report["metrics"]["per_category"]["DoS Hulk"]["support"] == 24


def test_the_holdout_file_matches_the_report(data_dir, tmp_path):
    out = tmp_path / "out"

    report = run_baseline(data_dir, out, trainer=tiny_trainer(), log=lambda message: None)

    holdout = joblib.load(out / "holdout.joblib")
    assert len(holdout["features"]) == len(holdout["labels"]) == report["split"]["test_rows"]


def test_a_second_run_on_the_same_data_keeps_the_same_holdout(data_dir, tmp_path):
    out = tmp_path / "out"
    first = run_baseline(data_dir, out, trainer=tiny_trainer(), log=lambda message: None)

    second = run_baseline(data_dir, out, trainer=tiny_trainer(), log=lambda message: None)

    assert second["split"]["fingerprint"] == first["split"]["fingerprint"]


def test_a_run_on_changed_data_refuses_to_replace_the_holdout(data_dir, tmp_path, write_cic_csv):
    out = tmp_path / "out"
    first = run_baseline(data_dir, out, trainer=tiny_trainer(), log=lambda message: None)
    write_cic_csv(data_dir / "two.csv", {"BENIGN": 50}, seed=9)

    with pytest.raises(FileExistsError, match="new_holdout"):
        run_baseline(data_dir, out, trainer=tiny_trainer(), log=lambda message: None)

    second = run_baseline(
        data_dir, out, trainer=tiny_trainer(), new_holdout=True, log=lambda message: None
    )
    assert second["split"]["fingerprint"] != first["split"]["fingerprint"]
