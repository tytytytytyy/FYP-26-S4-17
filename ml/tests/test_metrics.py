import json

import pandas as pd
import pytest

from ids_ml import Detection
from ids_ml.metrics import MetricsEvaluator


class ScriptedScorer:
    """A fake scorer that returns pre-set results, picked by each row's position."""

    def __init__(self, detections):
        self._detections = detections
        self.thresholds = []

    def score_features(self, features, threshold):
        self.thresholds.append(threshold)
        return [self._detections[position] for position in features.index]


def known(category, confidence=0.9):
    return Detection("Known attack", category, confidence, "High")


def anomaly(confidence=0.7):
    return Detection("Anomaly", None, confidence, "Medium")


LABELS = ["BENIGN"] * 4 + ["DoS Hulk"] * 3 + ["PortScan"] * 2
DETECTIONS = [
    anomaly(),  # a benign flow flagged as an anomaly
    None,
    None,
    None,
    known("DoS Hulk"),  # Hulk: caught, right category
    known("DoS Hulk"),
    None,  # Hulk: missed
    known("DoS Hulk"),  # PortScan: caught, but as the wrong category
    anomaly(),  # PortScan: caught as an anomaly (no category)
]


@pytest.fixture
def evaluated():
    features = pd.DataFrame({"x": range(len(LABELS))})
    scorer = ScriptedScorer(DETECTIONS)
    result = MetricsEvaluator(scorer).evaluate(features, pd.Series(LABELS), threshold=0.6)
    return result, scorer


def test_overall_numbers_count_any_alert_on_an_attack_as_caught(evaluated):
    result, _ = evaluated

    assert result.true_positives == 4
    assert result.false_negatives == 1
    assert result.false_positives == 1
    assert result.true_negatives == 3
    assert result.precision == pytest.approx(4 / 5)
    assert result.recall == pytest.approx(4 / 5)
    assert result.f1 == pytest.approx(4 / 5)
    assert result.false_positive_rate == pytest.approx(1 / 4)


def test_per_category_rows_show_support_recall_and_category_recall(evaluated):
    result, _ = evaluated

    hulk = result.per_category["DoS Hulk"]
    assert hulk.support == 3
    assert hulk.caught == 2
    assert hulk.recall == pytest.approx(2 / 3)
    assert hulk.correct_category == 2
    assert hulk.category_recall == pytest.approx(2 / 3)

    scan = result.per_category["PortScan"]
    assert scan.support == 2
    assert scan.caught == 2
    assert scan.recall == pytest.approx(1.0)
    assert scan.correct_category == 0
    assert scan.category_recall == 0.0

    assert "BENIGN" not in result.per_category


def test_alerts_on_benign_flows_are_split_by_type(evaluated):
    result, _ = evaluated

    assert result.benign_alerts == {"Known attack": 0, "Anomaly": 1}


def test_the_threshold_is_passed_to_the_scorer_and_recorded(evaluated):
    result, scorer = evaluated

    assert scorer.thresholds == [0.6]
    assert result.threshold == 0.6
    assert result.rows == 9


def test_batches_give_the_same_answer_as_one_pass():
    features = pd.DataFrame({"x": range(len(LABELS))})
    whole = MetricsEvaluator(ScriptedScorer(DETECTIONS)).evaluate(
        features, pd.Series(LABELS), threshold=0.5
    )

    scorer = ScriptedScorer(DETECTIONS)
    batched = MetricsEvaluator(scorer).evaluate(
        features, pd.Series(LABELS), threshold=0.5, batch_size=2
    )

    assert batched.to_dict() == whole.to_dict()
    assert len(scorer.thresholds) == 5


def test_undefined_ratios_are_none_not_a_crash():
    features = pd.DataFrame({"x": range(3)})
    scorer = ScriptedScorer([None, None, None])

    result = MetricsEvaluator(scorer).evaluate(features, pd.Series(["BENIGN"] * 3), threshold=0.5)

    assert result.precision is None
    assert result.recall is None
    assert result.f1 is None
    assert result.false_positive_rate == 0.0


def test_to_dict_is_plain_json():
    features = pd.DataFrame({"x": range(len(LABELS))})
    result = MetricsEvaluator(ScriptedScorer(DETECTIONS)).evaluate(
        features, pd.Series(LABELS), threshold=0.5
    )

    data = json.loads(json.dumps(result.to_dict()))

    assert data["precision"] == pytest.approx(0.8)
    assert data["per_category"]["PortScan"]["category_recall"] == 0.0
    assert data["per_category"]["DoS Hulk"]["support"] == 3


def test_features_and_labels_must_line_up():
    features = pd.DataFrame({"x": range(3)})

    with pytest.raises(ValueError, match="same length"):
        MetricsEvaluator(ScriptedScorer([None] * 3)).evaluate(
            features, pd.Series(["BENIGN"] * 2), threshold=0.5
        )


def test_batch_size_must_be_positive():
    features = pd.DataFrame({"x": range(2)})

    with pytest.raises(ValueError, match="batch_size"):
        MetricsEvaluator(ScriptedScorer([None] * 2)).evaluate(
            features, pd.Series(["BENIGN"] * 2), threshold=0.5, batch_size=0
        )
