import joblib
import numpy as np
import pandas as pd
import pytest

from ids_ml import FEATURE_COLUMNS, AlertScorer
from ids_ml.trainer import ModelTrainer, cap_classes


def make_data(make_frame, counts):
    frame = make_frame(counts)
    labels = frame.pop(" Label").rename("Label")
    features = frame[[f" {name}" for name in FEATURE_COLUMNS]]
    features.columns = FEATURE_COLUMNS
    return features.astype(np.float32), labels


def small_trainer(**overrides):
    options = {"n_estimators": 15, "seed": 5}
    options.update(overrides)
    return ModelTrainer(**options)


def test_cap_classes_trims_only_the_classes_above_their_cap(make_frame):
    features, labels = make_data(make_frame, {"BENIGN": 50, "DoS Hulk": 30, "Bot": 5})

    sampled_features, sampled_labels = cap_classes(
        features, labels, class_caps={"BENIGN": 20}, default_cap=10, seed=1
    )

    assert sampled_labels.value_counts().to_dict() == {"BENIGN": 20, "DoS Hulk": 10, "Bot": 5}
    assert len(sampled_features) == len(sampled_labels)


def test_cap_classes_returns_original_rows_and_is_repeatable(make_frame):
    features, labels = make_data(make_frame, {"BENIGN": 50, "Bot": 5})

    first, first_labels = cap_classes(features, labels, {"BENIGN": 20}, default_cap=None, seed=1)
    again, _ = cap_classes(features, labels, {"BENIGN": 20}, default_cap=None, seed=1)
    other, _ = cap_classes(features, labels, {"BENIGN": 20}, default_cap=None, seed=2)

    assert first.index.tolist() == again.index.tolist()
    assert first.index.tolist() != other.index.tolist()
    pd.testing.assert_frame_equal(first, features.loc[first.index])
    assert first_labels.equals(labels.loc[first.index])


def test_cap_classes_without_a_default_leaves_other_classes_alone(make_frame):
    features, labels = make_data(make_frame, {"BENIGN": 50, "DoS Hulk": 30})

    _, sampled_labels = cap_classes(features, labels, {"BENIGN": 10}, default_cap=None, seed=1)

    assert sampled_labels.value_counts().to_dict() == {"DoS Hulk": 30, "BENIGN": 10}


def test_benign_sample_holds_only_benign_rows_up_to_its_cap(make_frame):
    features, labels = make_data(make_frame, {"BENIGN": 60, "DoS Hulk": 30})
    trainer = small_trainer(anomaly_sample=25)

    sample = trainer.benign_sample(features, labels)

    assert len(sample) == 25
    assert set(labels.loc[sample.index]) == {"BENIGN"}


def test_train_needs_benign_rows(make_frame):
    features, labels = make_data(make_frame, {"DoS Hulk": 30, "Bot": 20})

    with pytest.raises(ValueError, match="BENIGN"):
        small_trainer().train(features, labels)


def test_train_needs_at_least_one_attack_class(make_frame):
    features, labels = make_data(make_frame, {"BENIGN": 30})

    with pytest.raises(ValueError, match="attack"):
        small_trainer().train(features, labels)


def test_train_applies_the_caps_and_reports_what_it_used(make_frame):
    features, labels = make_data(make_frame, {"BENIGN": 80, "DoS Hulk": 50, "Bot": 6})
    trainer = small_trainer(benign_cap=30, attack_cap=20, anomaly_sample=25)

    models = trainer.train(features, labels)

    assert models.classifier_rows == {"BENIGN": 30, "DoS Hulk": 20, "Bot": 6}
    assert models.detector_rows == 25
    assert list(models.classifier.classes_) == ["BENIGN", "Bot", "DoS Hulk"]


def test_trained_models_flow_through_the_alert_scorer(make_frame):
    features, labels = make_data(make_frame, {"BENIGN": 120, "DoS Hulk": 60, "Bot": 40})
    models = small_trainer().train(features, labels)
    scorer = AlertScorer(models.classifier, models.detector)

    hulk = features[labels == "DoS Hulk"].head(10)
    detections = scorer.score_features(hulk, threshold=0.5)

    assert all(d is not None and d.attack_category == "DoS Hulk" for d in detections)


def test_save_writes_the_two_files_the_scorer_loads(make_frame, tmp_path):
    features, labels = make_data(make_frame, {"BENIGN": 120, "Bot": 40})
    trainer = small_trainer()
    models = trainer.train(features, labels)

    classifier_path, detector_path = trainer.save(models, tmp_path / "models")
    scorer = AlertScorer.load(classifier_path, detector_path)

    assert classifier_path.name == "classifier.joblib"
    assert detector_path.name == "anomaly_detector.joblib"
    bot = features[labels == "Bot"].head(5)
    assert all(d.attack_category == "Bot" for d in scorer.score_features(bot, threshold=0.5))


def test_same_seed_gives_the_same_model(make_frame):
    features, labels = make_data(make_frame, {"BENIGN": 120, "Bot": 40})

    a = small_trainer().train(features, labels)
    b = small_trainer().train(features, labels)

    sample = features.head(30)
    assert np.allclose(a.classifier.predict_proba(sample), b.classifier.predict_proba(sample))
    assert np.allclose(a.detector.decision_function(sample), b.detector.decision_function(sample))


def test_the_detector_carries_its_extreme_score_through_save_and_load(make_frame, tmp_path):
    features, labels = make_data(make_frame, {"BENIGN": 120, "Bot": 40})
    trainer = small_trainer()
    models = trainer.train(features, labels)

    strength = -models.detector.decision_function(trainer.benign_sample(features, labels))
    expected = np.percentile(strength[strength > 0], 99)
    assert models.detector.anomaly_extreme_ == pytest.approx(expected)

    _, detector_path = trainer.save(models, tmp_path)
    assert joblib.load(detector_path).anomaly_extreme_ == pytest.approx(expected)
