import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from ids_ml import (
    COLUMN_SPECS,
    FEATURE_COLUMNS,
    AlertScorer,
    Detection,
    FeatureMappingError,
    SeverityRules,
)
from ids_ml.alert_scorer import CLASSIFIER_FILE, DETECTOR_FILE

COLUMNS = list(FEATURE_COLUMNS)


class StubClassifier:
    """Reads P(attack) from the first feature so a test sets the probabilities directly."""

    classes_ = np.array(["BENIGN", "SSH-Patator"])

    def predict_proba(self, X):
        attack = X[COLUMNS[0]].to_numpy()
        return np.column_stack([1 - attack, attack])


class StubDetector:
    """Reads the decision function from the second feature (below 0 means outlier)."""

    def decision_function(self, X):
        return X[COLUMNS[1]].to_numpy()


def features(p_attack, decision):
    attack, score = np.broadcast_arrays(
        np.atleast_1d(p_attack).astype(float), np.atleast_1d(decision).astype(float)
    )
    frame = pd.DataFrame(0.0, index=range(len(attack)), columns=COLUMNS)
    frame[COLUMNS[0]] = attack
    frame[COLUMNS[1]] = score
    return frame


@pytest.fixture
def scorer():
    # With an extreme of 0.4, a decision of -0.4 or lower gives the top confidence of 1.0.
    return AlertScorer(StubClassifier(), StubDetector(), anomaly_extreme=0.4)


def test_known_attack_when_the_classifier_is_sure(scorer):
    (detection,) = scorer.score_features(features(0.92, 0.3))
    assert detection.detection_type == "Known attack"
    assert detection.attack_category == "SSH-Patator"
    assert detection.confidence == pytest.approx(0.92)
    assert detection.severity == SeverityRules().rate("SSH-Patator", 0.92)


def test_normal_flow_gives_no_alert(scorer):
    assert scorer.score_features(features(0.1, 0.3)) == [None]


def test_anomaly_when_classifier_sees_benign_but_detector_flags_it(scorer):
    (detection,) = scorer.score_features(features(0.1, -0.2))
    assert detection.detection_type == "Anomaly"
    assert detection.attack_category is None
    assert detection.confidence == pytest.approx(0.75)
    assert detection.severity == SeverityRules().rate(None, 0.75)


def test_attack_below_threshold_falls_through_to_the_detector(scorer):
    (flagged,) = scorer.score_features(features(0.6, -0.2), threshold=0.7)
    assert flagged.detection_type == "Anomaly"
    assert scorer.score_features(features(0.6, 0.3), threshold=0.7) == [None]


def test_threshold_changes_the_outcome(scorer):
    (low,) = scorer.score_features(features(0.6, 0.3), threshold=0.5)
    assert low.detection_type == "Known attack"
    assert scorer.score_features(features(0.6, 0.3), threshold=0.7) == [None]


def test_anomaly_confidence_must_reach_the_threshold(scorer):
    (flagged,) = scorer.score_features(features(0.1, -0.05), threshold=0.5)
    assert flagged.confidence == pytest.approx(0.5625)
    assert scorer.score_features(features(0.1, -0.05), threshold=0.6) == [None]


def test_detector_must_call_the_flow_an_outlier(scorer):
    assert scorer.score_features(features(0.1, 0.0), threshold=0.5) == [None]


def test_anomaly_confidence_is_capped_at_one(scorer):
    (flagged,) = scorer.score_features(features(0.1, -0.9))
    assert flagged.confidence == 1.0


def test_anomaly_confidence_runs_from_half_to_one(scorer):
    scores = [-0.0001, -0.1, -0.2, -0.4, -0.8]
    found = scorer.score_features(features(0.1, scores))
    assert [d.confidence for d in found] == pytest.approx([0.5, 0.625, 0.75, 1.0, 1.0], abs=1e-3)


def test_a_high_threshold_still_finds_strong_anomalies(scorer):
    # Before the rescale, anomaly confidence stopped near 0.6, so a threshold of 0.8 hid them all.
    (flagged,) = scorer.score_features(features(0.1, -0.3), threshold=0.8)
    assert flagged.detection_type == "Anomaly"
    assert scorer.score_features(features(0.1, -0.1), threshold=0.8) == [None]


def test_the_extreme_comes_from_the_detector_unless_given(scorer):
    class SavedExtreme(StubDetector):
        anomaly_extreme_ = 0.2

    flow = features(0.1, -0.1)
    (from_detector,) = AlertScorer(StubClassifier(), SavedExtreme()).score_features(flow)
    assert from_detector.confidence == pytest.approx(0.75)
    (given,) = AlertScorer(StubClassifier(), SavedExtreme(), anomaly_extreme=0.1).score_features(
        flow
    )
    assert given.confidence == pytest.approx(1.0)


def test_extreme_must_be_above_zero():
    with pytest.raises(ValueError):
        AlertScorer(StubClassifier(), StubDetector(), anomaly_extreme=0)


@pytest.mark.parametrize("threshold", [0, -0.1, 1.5])
def test_threshold_outside_zero_to_one_is_rejected(scorer, threshold):
    with pytest.raises(ValueError):
        scorer.score_features(features(0.9, 0.3), threshold=threshold)


def test_batch_keeps_the_input_order(scorer):
    results = scorer.score_features(features([0.95, 0.1, 0.1], [0.3, 0.3, -0.2]))
    assert [r.detection_type if r else None for r in results] == [
        "Known attack",
        None,
        "Anomaly",
    ]


def test_empty_batch_gives_empty_list(scorer):
    assert scorer.score_features(features([], [])) == []


def test_missing_feature_column_raises(scorer):
    frame = features(0.9, 0.3).drop(columns=[COLUMNS[5]])
    with pytest.raises(FeatureMappingError) as error:
        scorer.score_features(frame)
    assert error.value.missing == [COLUMNS[5]]


def test_extra_columns_and_column_order_are_ignored(scorer):
    frame = features(0.92, 0.3)
    frame["Label"] = "BENIGN"
    frame = frame[list(reversed(frame.columns))]
    (detection,) = scorer.score_features(frame)
    assert detection.attack_category == "SSH-Patator"


def test_classifier_without_the_benign_class_is_rejected():
    class NoBenign(StubClassifier):
        classes_ = np.array(["SSH-Patator", "PortScan"])

    with pytest.raises(ValueError):
        AlertScorer(NoBenign(), StubDetector())


# Real scikit-learn models on made-up flows. Attacks differ from normal traffic in the first five
# features. The "odd" flow is normal there but far out in every other feature, which the
# classifier never relies on, so only the anomaly detector can catch it.
@pytest.fixture(scope="module")
def trained():
    rng = np.random.default_rng(0)
    rows = 300

    def block(shift):
        data = rng.normal(0, 1, (rows, len(COLUMNS)))
        data[:, :5] += shift
        return pd.DataFrame(data, columns=COLUMNS)

    benign = block(0)
    frame = pd.concat([benign, block(8), block(-8)], ignore_index=True)
    labels = ["BENIGN"] * rows + ["SSH-Patator"] * rows + ["PortScan"] * rows
    forest = RandomForestClassifier(n_estimators=25, random_state=0).fit(frame, labels)
    isolation = IsolationForest(n_estimators=100, random_state=0).fit(benign)
    return forest, isolation


def flow_at(shift=0.0, tail=0.0):
    frame = pd.DataFrame(0.0, index=[0], columns=COLUMNS)
    frame.loc[0, COLUMNS[:5]] = shift
    frame.loc[0, COLUMNS[5:]] = tail
    return frame


def test_real_models_find_each_known_attack(trained):
    scorer = AlertScorer(*trained)
    (ssh,) = scorer.score_features(flow_at(shift=8))
    (scan,) = scorer.score_features(flow_at(shift=-8))
    assert (ssh.detection_type, ssh.attack_category) == ("Known attack", "SSH-Patator")
    assert (scan.detection_type, scan.attack_category) == ("Known attack", "PortScan")
    assert ssh.confidence > 0.9


def test_real_models_leave_normal_traffic_alone(trained):
    assert AlertScorer(*trained).score_features(flow_at()) == [None]


def test_real_models_flag_an_unseen_kind_of_flow_as_anomaly(trained):
    (detection,) = AlertScorer(*trained).score_features(flow_at(tail=30))
    assert detection.detection_type == "Anomaly"
    assert detection.attack_category is None


def raw_flow(value):
    """A cicflowmeter row that maps to `value` in every feature."""
    return {spec.source: value / spec.scale for spec in COLUMN_SPECS}


def test_score_row_matches_score_frame_on_raw_flows(trained):
    scorer = AlertScorer(*trained)
    raw = raw_flow(8.0)
    assert scorer.score_row(raw) == scorer.score_frame(pd.DataFrame([raw]))[0]
    assert isinstance(scorer.score_row(raw), Detection)
    assert scorer.score_row(raw).attack_category == "SSH-Patator"


def test_raw_flow_missing_a_column_raises(trained):
    raw = raw_flow(1.0)
    del raw[COLUMN_SPECS[3].source]
    with pytest.raises(FeatureMappingError):
        AlertScorer(*trained).score_row(raw)


def test_models_saved_with_joblib_load_back(trained, tmp_path):
    import joblib

    forest_path, isolation_path = tmp_path / "rf.joblib", tmp_path / "if.joblib"
    joblib.dump(trained[0], forest_path)
    joblib.dump(trained[1], isolation_path)
    loaded = AlertScorer.load(forest_path, isolation_path)
    (detection,) = loaded.score_features(flow_at(shift=8))
    assert detection.attack_category == "SSH-Patator"


# Flows as the sensor sends them (docs/formats.md section 1): details about the flow, plus the
# model's columns inside `features`.
def sensor_flows(p_attack, decision):
    frame = features(p_attack, decision)
    return [
        {"flow_id": f"flow-{number}", "src_ip": "10.0.0.5", "features": row.to_dict()}
        for number, (_, row) in enumerate(frame.iterrows())
    ]


def test_score_flow_takes_one_flow_as_the_sensor_sends_it(scorer):
    (flow,) = sensor_flows(0.92, 0.3)
    detection = scorer.score_flow(flow)
    assert detection.detection_type == "Known attack"
    assert detection.attack_category == "SSH-Patator"
    assert detection.confidence == pytest.approx(0.92)


def test_score_flow_gives_none_for_normal_traffic(scorer):
    (flow,) = sensor_flows(0.1, 0.3)
    assert scorer.score_flow(flow) is None


def test_score_flow_passes_the_threshold_on(scorer):
    (flow,) = sensor_flows(0.6, 0.3)
    assert scorer.score_flow(flow, threshold=0.5).detection_type == "Known attack"
    assert scorer.score_flow(flow, threshold=0.7) is None


def test_score_flows_keeps_the_input_order(scorer):
    flows = sensor_flows([0.95, 0.1, 0.1], [0.3, 0.3, -0.2])
    results = scorer.score_flows(flows)
    assert [r.detection_type if r else None for r in results] == [
        "Known attack",
        None,
        "Anomaly",
    ]


def test_score_flows_matches_scoring_the_features_directly(scorer):
    frame = features([0.95, 0.1, 0.1, 0.6], [0.3, 0.3, -0.2, -0.05])
    assert scorer.score_flows(sensor_flows([0.95, 0.1, 0.1, 0.6], [0.3, 0.3, -0.2, -0.05])) == (
        scorer.score_features(frame)
    )


def test_score_flows_with_no_flows_gives_an_empty_list(scorer):
    assert scorer.score_flows([]) == []


def test_score_flows_rejects_a_bad_threshold_even_with_no_flows(scorer):
    with pytest.raises(ValueError):
        scorer.score_flows([], threshold=2)


def test_score_flows_ignores_extra_features(scorer):
    (flow,) = sensor_flows(0.92, 0.3)
    flow["features"]["Not a model column"] = 123.0
    assert scorer.score_flow(flow).attack_category == "SSH-Patator"


def test_a_flow_missing_a_feature_raises_and_names_it(scorer):
    good, bad = sensor_flows([0.9, 0.9], [0.3, 0.3])
    del bad["features"][COLUMNS[5]]
    with pytest.raises(FeatureMappingError) as error:
        scorer.score_flows([good, bad])
    assert error.value.missing == [COLUMNS[5]]


def test_a_flow_without_features_raises(scorer):
    with pytest.raises(FeatureMappingError) as error:
        scorer.score_flow({"flow_id": "abc"})
    assert error.value.missing == COLUMNS


def test_load_from_folder_reads_the_files_that_training_writes(trained, tmp_path):
    forest, isolation = trained
    joblib.dump(forest, tmp_path / CLASSIFIER_FILE)
    joblib.dump(isolation, tmp_path / DETECTOR_FILE)
    scorer = AlertScorer.load_from_folder(tmp_path)
    flow = {"flow_id": "abc", "features": flow_at(shift=8).iloc[0].to_dict()}
    assert scorer.score_flow(flow).attack_category == "SSH-Patator"
