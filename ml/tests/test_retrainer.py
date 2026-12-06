import json

import numpy as np
import pandas as pd
import pytest

from ids_ml import FEATURE_COLUMNS
from ids_ml.analyst_labels import UNKNOWN_ATTACK_LABEL, AnalystLabels
from ids_ml.dataset import fingerprint, load_cic2017, stratified_split
from ids_ml.deploy_gate import GateOutcome, GateResult
from ids_ml.metrics import MetricsResult
from ids_ml.retrainer import HoldoutMismatchError, ModelRetrainer
from ids_ml.train import run_baseline
from ids_ml.trainer import ModelTrainer
from ids_ml.versions import ModelVersionStore, VersionStatus

COUNTS = {"BENIGN": 300, "DoS Hulk": 120, "Bot": 40}


def tiny_trainer(**overrides):
    options = {
        "n_estimators": 15,
        "seed": 3,
        "benign_cap": 200,
        "attack_cap": 100,
        "anomaly_sample": 150,
    }
    options.update(overrides)
    return ModelTrainer(**options)


class FixedGate:
    """A gate that always gives the same answer, and remembers what it was asked."""

    def __init__(self, outcome):
        self.outcome = outcome
        self.seen = None

    def decide(self, active, candidate):
        self.seen = (active, candidate)
        return GateResult(self.outcome, (), ())


@pytest.fixture
def models_dir(tmp_path, write_cic_csv):
    """A models folder with a baseline made from a tiny fake dataset."""
    data = tmp_path / "csv"
    data.mkdir()
    write_cic_csv(data / "one.csv", COUNTS)
    out = tmp_path / "models"
    run_baseline(data, out, trainer=tiny_trainer(), log=lambda message: None)
    return out


@pytest.fixture
def split(tmp_path):
    """The same train/test split the baseline used."""
    flows = load_cic2017(tmp_path / "csv")
    return stratified_split(flows.features, flows.labels, 0.2, 42)


@pytest.fixture
def holdout_id(split):
    return fingerprint(split.test_features, split.test_labels)


def analyst_labels(labels, seed=0):
    rng = np.random.default_rng(seed)
    features = pd.DataFrame(
        rng.normal(size=(len(labels), len(FEATURE_COLUMNS))), columns=FEATURE_COLUMNS
    ).astype(np.float32)
    return AnalystLabels(features, pd.Series(labels, name="Label"))


def retrainer(models_dir, gate=None, **trainer_options):
    return ModelRetrainer(tiny_trainer(**trainer_options), ModelVersionStore(models_dir), gate)


def test_retraining_saves_a_new_version_with_its_gate_result(models_dir, split, holdout_id):
    labels = analyst_labels(["BENIGN"] * 5 + ["Bot"] * 3)

    result = retrainer(models_dir).retrain(split, labels, holdout_id)

    store = ModelVersionStore(models_dir)
    assert result.version_id == 2
    assert [v["id"] for v in store.versions()] == [1, 2]
    report = store.report(2)
    assert report["gate"]["outcome"] == result.gate.outcome.value
    assert report["split"]["fingerprint"] == holdout_id
    # The split settings are carried over from the baseline, so the next run can remake the split.
    assert (report["split"]["seed"], report["split"]["test_size"]) == (42, 0.2)
    assert report["training"]["analyst_labels"] == {"BENIGN": 5, "Bot": 3}
    assert report["metrics"]["rows"] == len(split.test_labels)
    assert isinstance(result.metrics, MetricsResult)


def test_an_approved_model_goes_live(models_dir, split, holdout_id):
    gate = FixedGate(GateOutcome.AUTO_APPROVED)

    result = retrainer(models_dir, gate).retrain(split, analyst_labels(["Bot"] * 3), holdout_id)

    store = ModelVersionStore(models_dir)
    assert result.status is VersionStatus.ACTIVE
    assert store.active()["id"] == 2
    assert store.versions()[0]["status"] == VersionStatus.SUPERSEDED
    assert json.loads((models_dir / "baseline_metrics.json").read_text())["version"] == 2


def test_a_held_model_is_stored_but_does_not_go_live(models_dir, split, holdout_id):
    gate = FixedGate(GateOutcome.HELD)

    result = retrainer(models_dir, gate).retrain(split, analyst_labels(["Bot"] * 3), holdout_id)

    store = ModelVersionStore(models_dir)
    assert result.status is VersionStatus.HELD
    assert store.active()["id"] == 1
    assert store.versions()[1]["status"] == VersionStatus.HELD


def test_a_model_with_no_change_is_stored_but_does_not_go_live(models_dir, split, holdout_id):
    gate = FixedGate(GateOutcome.NO_CHANGE)

    result = retrainer(models_dir, gate).retrain(split, analyst_labels(["Bot"] * 3), holdout_id)

    assert result.status is VersionStatus.NO_CHANGE
    assert ModelVersionStore(models_dir).active()["id"] == 1


def test_the_gate_compares_the_active_scores_with_the_new_ones(models_dir, split, holdout_id):
    gate = FixedGate(GateOutcome.NO_CHANGE)

    retrainer(models_dir, gate).retrain(split, analyst_labels(["Bot"] * 3), holdout_id)

    active_scores, new_scores = gate.seen
    saved = json.loads((models_dir / "baseline_metrics.json").read_text())
    assert active_scores == saved["metrics"]
    assert isinstance(new_scores, MetricsResult)


def test_a_later_run_is_compared_with_the_model_that_is_live_now(models_dir, split, holdout_id):
    retrainer(models_dir, FixedGate(GateOutcome.AUTO_APPROVED)).retrain(
        split, analyst_labels(["Bot"] * 3), holdout_id
    )
    # On this tiny dataset versions 1 and 2 score the same, so version 2's scores are changed
    # by hand to tell the two apart.
    report_file = models_dir / "versions" / "2" / "report.json"
    report = json.loads(report_file.read_text())
    report["metrics"]["precision"] = 0.123
    report_file.write_text(json.dumps(report))
    second_gate = FixedGate(GateOutcome.NO_CHANGE)

    retrainer(models_dir, second_gate).retrain(split, analyst_labels(["Bot"] * 3), holdout_id)

    # Version 2 is live now, so its scores are the ones to beat, not the baseline's.
    assert ModelVersionStore(models_dir).active()["id"] == 2
    assert second_gate.seen[0]["precision"] == 0.123


def test_a_different_held_back_set_is_refused(models_dir, split):
    with pytest.raises(HoldoutMismatchError):
        retrainer(models_dir).retrain(split, analyst_labels(["Bot"] * 3), "not-the-same-set")

    assert [v["id"] for v in ModelVersionStore(models_dir).versions()] == [1]


def test_retraining_without_labels_is_refused(models_dir, split, holdout_id):
    with pytest.raises(ValueError, match="No analyst labels"):
        retrainer(models_dir).retrain(split, analyst_labels([]), holdout_id)


def test_retraining_needs_a_baseline_model(models_dir, tmp_path, split, holdout_id):
    empty_folder = tmp_path / "no_models_here"

    with pytest.raises(FileNotFoundError, match="baseline"):
        retrainer(empty_folder).retrain(split, analyst_labels(["Bot"] * 3), holdout_id)


def test_unknown_attacks_reach_the_random_forest_but_not_the_isolation_forest(
    models_dir, split, holdout_id
):
    baseline = json.loads((models_dir / "baseline_metrics.json").read_text())["training"]
    labels = analyst_labels([UNKNOWN_ATTACK_LABEL] * 6)

    retrainer(models_dir).retrain(split, labels, holdout_id)

    training = ModelVersionStore(models_dir).report(2)["training"]
    assert training["classifier_rows"][UNKNOWN_ATTACK_LABEL] == 6
    # The Isolation Forest learns normal traffic only, so a confirmed attack must stay out.
    assert training["detector_rows"] == baseline["detector_rows"]


def test_false_alarms_are_learned_as_normal_traffic_by_both_models(models_dir, split, holdout_id):
    labels = analyst_labels(["BENIGN"] * 7)
    normal_rows = int((split.train_labels == "BENIGN").sum())

    # Caps are raised so every normal flow is used and the extra 7 can be counted.
    retrainer(models_dir, benign_cap=1000, anomaly_sample=1000).retrain(split, labels, holdout_id)

    training = ModelVersionStore(models_dir).report(2)["training"]
    assert training["classifier_rows"]["BENIGN"] == normal_rows + 7
    assert training["detector_rows"] == normal_rows + 7


def test_the_result_is_ready_for_json(models_dir, split, holdout_id):
    gate = FixedGate(GateOutcome.HELD)

    result = retrainer(models_dir, gate).retrain(split, analyst_labels(["Bot"] * 2), holdout_id)

    assert result.to_dict() == {
        "version": 2,
        "status": "Held",
        "gate": {"outcome": "Held", "improved": [], "worsened": []},
        "analyst_labels": {"Bot": 2},
    }
