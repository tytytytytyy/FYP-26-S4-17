import json

import numpy as np
import pytest

from ids_ml import FEATURE_COLUMNS
from ids_ml.analyst_labels import FALSE_POSITIVE, TRUE_POSITIVE
from ids_ml.retrain_job import analyst_labels_from_flows, retrain_from_folder
from ids_ml.train import run_baseline
from ids_ml.trainer import ModelTrainer
from ids_ml.versions import ModelVersionStore

COUNTS = {"BENIGN": 300, "DoS Hulk": 120, "Bot": 40}


def flow_features(value=0.0):
    return {name: value for name in FEATURE_COLUMNS}


@pytest.fixture
def folders(tmp_path, write_cic_csv):
    """A data folder and a models folder holding a baseline made from it."""
    data = tmp_path / "csv"
    data.mkdir()
    write_cic_csv(data / "one.csv", COUNTS)
    models = tmp_path / "models"
    trainer = ModelTrainer(
        n_estimators=15, seed=3, benign_cap=200, attack_cap=100, anomaly_sample=150
    )
    run_baseline(data, models, trainer=trainer, log=lambda message: None)
    return data, models


def test_flows_become_analyst_labels_in_the_model_column_order():
    analyst = analyst_labels_from_flows(
        [flow_features(1.0), flow_features(2.0)],
        [TRUE_POSITIVE, FALSE_POSITIVE],
        ["Bot", "Bot"],
    )

    assert list(analyst.features.columns) == list(FEATURE_COLUMNS)
    assert analyst.labels.tolist() == ["Bot", "BENIGN"]
    assert analyst.features.dtypes.unique().tolist() == [np.dtype("float32")]


def test_a_feature_the_flow_does_not_have_becomes_zero():
    partial = {FEATURE_COLUMNS[0]: 5.0}

    analyst = analyst_labels_from_flows([partial], [FALSE_POSITIVE], [None])

    assert analyst.features.iloc[0, 0] == 5.0
    assert analyst.features.iloc[0, 1:].eq(0.0).all()


def test_retraining_from_the_folders_saves_a_new_version(folders):
    data, models = folders
    analyst = analyst_labels_from_flows([flow_features(0.5)] * 4, [FALSE_POSITIVE] * 4, [None] * 4)

    result = retrain_from_folder(data, models, analyst)

    store = ModelVersionStore(models)
    assert result.version_id == 2
    assert [version["id"] for version in store.versions()] == [1, 2]
    assert store.report(2)["training"]["analyst_labels"] == {"BENIGN": 4}


def test_the_new_model_is_trained_with_the_same_settings_as_the_baseline(folders):
    data, models = folders
    baseline = json.loads((models / "baseline_metrics.json").read_text())
    analyst = analyst_labels_from_flows([flow_features()] * 2, [TRUE_POSITIVE] * 2, ["Bot"] * 2)

    retrain_from_folder(data, models, analyst)

    saved = ModelVersionStore(models).report(2)
    assert saved["training"]["parameters"] == baseline["training"]["parameters"]
    assert saved["split"]["fingerprint"] == baseline["split"]["fingerprint"]


def test_a_second_retrain_works_after_the_first(folders):
    data, models = folders
    analyst = analyst_labels_from_flows([flow_features()] * 2, [FALSE_POSITIVE] * 2, [None] * 2)

    retrain_from_folder(data, models, analyst)
    result = retrain_from_folder(data, models, analyst)

    assert result.version_id == 3
