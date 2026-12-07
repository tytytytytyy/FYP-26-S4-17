"""Retraining from the folders on disk: the entry point the backend calls (UC-ML-14)."""

from collections.abc import Mapping, Sequence
from pathlib import Path

import numpy as np
import pandas as pd

from ids_ml.analyst_labels import AnalystLabels, labels_from_dispositions
from ids_ml.dataset import fingerprint, load_cic2017, stratified_split
from ids_ml.features import FEATURE_COLUMNS
from ids_ml.retrainer import ModelRetrainer, RetrainResult
from ids_ml.trainer import ModelTrainer
from ids_ml.versions import ModelVersionStore


def analyst_labels_from_flows(
    features: Sequence[Mapping[str, float]],
    dispositions: Sequence[str],
    categories: Sequence[str | None],
) -> AnalystLabels:
    """Closed alerts to training rows. `features` is the `features` dict stored with each flow.

    A feature the flow does not have becomes 0.0, the same as when live flows are mapped.
    """
    table = pd.DataFrame(list(features)).reindex(columns=list(FEATURE_COLUMNS)).fillna(0.0)
    # float32 like the training data, so adding the rows does not double the memory it needs.
    return AnalystLabels(
        table.astype(np.float32), labels_from_dispositions(dispositions, categories)
    )


def retrain_from_folder(
    data_dir: str | Path,
    models_dir: str | Path,
    analyst: AnalystLabels,
    source: str = "manual",
) -> RetrainResult:
    """Retrains with the analysts' labels and lets the deploy gate decide.

    The dataset is loaded again and split the same way as for the baseline, using the seed and
    test size saved in its report. Because the split is repeatable, the held-back set is the
    same flows as before, and the retrainer checks this with the saved fingerprint.
    """
    store = ModelVersionStore(models_dir)
    active_report = store.report(store.ensure_baseline()["id"])

    flows = load_cic2017(data_dir)
    settings = active_report["split"]
    split = stratified_split(flows.features, flows.labels, settings["test_size"], settings["seed"])
    holdout_id = fingerprint(split.test_features, split.test_labels)
    del flows  # the split holds its own copies, so free the big table

    # The same training settings as the active model, so the two are compared fairly.
    trainer = ModelTrainer(**active_report["training"]["parameters"])
    return ModelRetrainer(trainer, store).retrain(split, analyst, holdout_id, source)
