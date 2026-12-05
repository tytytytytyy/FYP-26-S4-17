"""Trains a candidate model on the analysts' labels and lets the deploy gate decide."""

from dataclasses import dataclass
from datetime import datetime, timezone

import pandas as pd

from ids_ml.alert_scorer import DEFAULT_THRESHOLD, AlertScorer
from ids_ml.analyst_labels import AnalystLabels
from ids_ml.dataset import DatasetSplit
from ids_ml.deploy_gate import DeployGate, GateOutcome, GateResult
from ids_ml.metrics import MetricsEvaluator, MetricsResult
from ids_ml.trainer import ModelTrainer
from ids_ml.versions import ModelVersionStore, VersionStatus

# What each gate answer means for the new version (UC-ML-14, step S-2).
STATUS_FOR_OUTCOME = {
    GateOutcome.AUTO_APPROVED: VersionStatus.ACTIVE,
    GateOutcome.HELD: VersionStatus.HELD,
    GateOutcome.NO_CHANGE: VersionStatus.NO_CHANGE,
}


class HoldoutMismatchError(Exception):
    """The held-back set is not the one the active model was measured on."""


@dataclass(frozen=True)
class RetrainResult:
    """What a retraining run produced."""

    version_id: int
    status: VersionStatus
    gate: GateResult
    metrics: MetricsResult
    analyst_labels: dict[str, int]

    def to_dict(self) -> dict[str, object]:
        """Plain values, for the API response and the audit log."""
        return {
            "version": self.version_id,
            "status": self.status.value,
            "gate": self.gate.to_dict(),
            "analyst_labels": dict(self.analyst_labels),
        }


class ModelRetrainer:
    """Retrains both models with the analysts' labels added, then runs the deploy gate.

    The labels are added to the training part of the dataset only. The held-back set is never
    trained on, and it holds no analyst flows, so the gate compares the old and the new model on
    flows neither has seen (UC-ML-14).
    """

    def __init__(
        self,
        trainer: ModelTrainer,
        store: ModelVersionStore,
        gate: DeployGate | None = None,
        threshold: float = DEFAULT_THRESHOLD,
    ):
        self._trainer = trainer
        self._store = store
        self._gate = gate or DeployGate()
        self._threshold = threshold

    def retrain(
        self,
        split: DatasetSplit,
        analyst: AnalystLabels,
        holdout_id: str,
        source: str = "manual",
    ) -> RetrainResult:
        """Trains a candidate, judges it on the held-back set and stores it as a new version.

        `holdout_id` is the fingerprint of the held-back set in `split`. It must match the one
        the active model was measured on, otherwise the two scores cannot be compared.
        """
        if len(analyst) == 0:
            raise ValueError("No analyst labels to train on")
        active = self._store.ensure_baseline()
        active_report = self._store.report(active["id"])
        if active_report["split"]["fingerprint"] != holdout_id:
            raise HoldoutMismatchError(
                "The held-back set is different from the one the active model was measured on, "
                "so the scores cannot be compared."
            )

        # Analyst flows join the training rows, after the dataset's own.
        columns = list(split.train_features.columns)
        features = pd.concat([split.train_features, analyst.features[columns]], ignore_index=True)
        labels = pd.concat([split.train_labels, analyst.labels], ignore_index=True)
        models = self._trainer.train(features, labels)

        scorer = AlertScorer(models.classifier, models.detector)
        metrics = MetricsEvaluator(scorer).evaluate(
            split.test_features, split.test_labels, self._threshold
        )
        # The active model's scores come from its saved report, made on the same held-back set.
        gate = self._gate.decide(active_report["metrics"], metrics)
        status = STATUS_FOR_OUTCOME[gate.outcome]

        report = {
            # timezone.utc instead of datetime.UTC, which needs Python 3.11
            "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),  # noqa: UP017
            "source": source,
            # Keeps the seed and test size of the baseline split, so the next retrain can remake it.
            "split": {**active_report["split"], "fingerprint": holdout_id},
            "training": {
                "parameters": self._trainer.parameters(),
                "classifier_rows": models.classifier_rows,
                "detector_rows": models.detector_rows,
                "analyst_labels": analyst.counts(),
            },
            "metrics": metrics.to_dict(),
            "gate": gate.to_dict(),
        }
        version_id = self._store.add(models, report, status, source)
        return RetrainResult(version_id, status, gate, metrics, analyst.counts())
