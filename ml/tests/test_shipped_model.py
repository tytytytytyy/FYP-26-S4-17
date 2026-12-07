"""Checks that the model files committed in ml/models match their metrics report.

If someone swaps the models without updating baseline_metrics.json (or the other way round),
the dashboard would show numbers that do not belong to the model that is scoring flows.
"""

import json
from pathlib import Path

import joblib
import pytest

from ids_ml.alert_scorer import AlertScorer
from ids_ml.metrics import MetricsEvaluator

MODELS = Path(__file__).resolve().parents[1] / "models"
THRESHOLD = 0.5


@pytest.fixture(scope="module")
def report():
    return json.loads((MODELS / "baseline_metrics.json").read_text())


def test_report_records_the_live_replay_results_and_caveats(report):
    replay = report["live_replay"]

    unseen = replay["unseen_windows"]
    assert set(unseen) == {"PortScan", "Bot", "BENIGN"}
    assert unseen["PortScan"]["distinct_flagged"] <= unseen["PortScan"]["distinct_flows"]
    assert unseen["Bot"]["flagged"] <= unseen["Bot"]["flows"]
    assert 0 <= unseen["BENIGN"]["false_positive_rate"] <= 1
    # The report must say plainly that this is not independent proof.
    assert any("not independent proof" in caveat for caveat in replay["caveats"])


def test_report_notes_the_sensor_flows_added_to_training(report):
    assert report["training"]["live_train_rows"]["PortScan"] > 0
    assert "extra_training_flows" in report["dataset"]


@pytest.mark.skipif(not (MODELS / "holdout.joblib").exists(), reason="holdout.joblib not in this checkout")
def test_report_numbers_are_what_the_committed_models_score_on_the_holdout(report):
    holdout = joblib.load(MODELS / "holdout.joblib")
    assert report["split"]["fingerprint"] == holdout["fingerprint"]

    scorer = AlertScorer.load_from_folder(MODELS)
    result = MetricsEvaluator(scorer).evaluate(holdout["features"], holdout["labels"], THRESHOLD)

    saved = report["metrics"]
    assert result.to_dict()["precision"] == pytest.approx(saved["precision"])
    assert result.to_dict()["recall"] == pytest.approx(saved["recall"])
    assert result.to_dict()["false_positive_rate"] == pytest.approx(saved["false_positive_rate"])
