"""Runs the test flows through the scorer and works out how well it did."""

from collections import Counter
from dataclasses import dataclass, field
from typing import Protocol

import pandas as pd

from ids_ml.alert_scorer import ANOMALY, BENIGN_LABEL, KNOWN_ATTACK, Detection

DEFAULT_BATCH_SIZE = 50_000


class Scorer(Protocol):
    def score_features(
        self, features: pd.DataFrame, threshold: float
    ) -> list[Detection | None]: ...


def _ratio(part: int, whole: int) -> float | None:
    """Part divided by whole. Gives None when the whole is 0, instead of a made-up number."""
    return part / whole if whole else None


@dataclass(frozen=True)
class CategoryResult:
    """How one attack type did. `support` is how many test flows it has."""

    support: int
    caught: int  # flows that got any alert
    correct_category: int  # flows alerted with the right attack name

    @property
    def recall(self) -> float | None:
        """Share of this attack type that got any alert."""
        return _ratio(self.caught, self.support)

    @property
    def category_recall(self) -> float | None:
        """Share of this attack type that got an alert with the right attack name."""
        return _ratio(self.correct_category, self.support)

    def to_dict(self) -> dict[str, object]:
        return {
            "support": self.support,
            "caught": self.caught,
            "recall": self.recall,
            "correct_category": self.correct_category,
            "category_recall": self.category_recall,
        }


@dataclass(frozen=True)
class MetricsResult:
    """The results. An attack flow counts as caught if it gets any alert (known attack or
    anomaly). A normal flow that gets any alert is a false positive."""

    # TP: attack flow with an alert. FP: normal flow with an alert.
    # TN: normal flow with no alert. FN: attack flow with no alert.
    threshold: float
    rows: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    benign_alerts: dict[str, int]  # false alerts on normal flows, by alert type
    per_category: dict[str, CategoryResult] = field(default_factory=dict)

    @property
    def precision(self) -> float | None:
        """Of all the alerts, the share that were real attacks."""
        return _ratio(self.true_positives, self.true_positives + self.false_positives)

    @property
    def recall(self) -> float | None:
        """Of all the real attacks, the share that got an alert."""
        return _ratio(self.true_positives, self.true_positives + self.false_negatives)

    @property
    def f1(self) -> float | None:
        """One number that balances precision and recall (1.0 is perfect)."""
        precision, recall = self.precision, self.recall
        if precision is None or recall is None:
            return None
        if precision + recall == 0:
            return 0.0
        return 2 * precision * recall / (precision + recall)

    @property
    def false_positive_rate(self) -> float | None:
        """Of all the normal flows, the share that got a false alert."""
        return _ratio(self.false_positives, self.false_positives + self.true_negatives)

    def to_dict(self) -> dict[str, object]:
        return {
            "threshold": self.threshold,
            "rows": self.rows,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "true_negatives": self.true_negatives,
            "false_negatives": self.false_negatives,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "false_positive_rate": self.false_positive_rate,
            "benign_alerts": dict(self.benign_alerts),
            "per_category": {
                name: result.to_dict() for name, result in sorted(self.per_category.items())
            },
        }


class MetricsEvaluator:
    """Scores flows in batches and adds up the results."""

    def __init__(self, scorer: Scorer, benign_label: str = BENIGN_LABEL):
        self._scorer = scorer
        self._benign = benign_label

    def evaluate(
        self,
        features: pd.DataFrame,
        labels: pd.Series,
        threshold: float,
        batch_size: int = DEFAULT_BATCH_SIZE,
    ) -> MetricsResult:
        if len(features) != len(labels):
            raise ValueError("features and labels must have the same length")
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")

        values = labels.to_numpy()
        # Tallies per attack type: how many test flows, how many got any alert, and how many got
        # the right attack name. Normal flows are counted separately below.
        support: Counter[str] = Counter()
        caught: Counter[str] = Counter()
        correct: Counter[str] = Counter()
        benign_alerts = {KNOWN_ATTACK: 0, ANOMALY: 0}
        true_negatives = 0

        # Score in batches so memory use stays small.
        for start in range(0, len(values), batch_size):
            batch = features.iloc[start : start + batch_size]
            detections = self._scorer.score_features(batch, threshold)
            for label, detection in zip(values[start : start + batch_size], detections):
                # Normal flow: no alert is right, any alert is a false positive.
                if label == self._benign:
                    if detection is None:
                        true_negatives += 1
                    else:
                        benign_alerts[detection.detection_type] += 1
                    continue
                # Attack flow: count it, then check it got an alert and the right attack name.
                support[label] += 1
                if detection is not None:
                    caught[label] += 1
                    if (
                        detection.detection_type == KNOWN_ATTACK
                        and detection.attack_category == label
                    ):
                        correct[label] += 1

        # One entry per attack type. Normal traffic is left out because it is not an attack.
        per_category = {
            str(name): CategoryResult(support[name], caught[name], correct[name])
            for name in support
        }
        return MetricsResult(
            threshold=threshold,
            rows=len(values),
            true_positives=sum(caught.values()),
            false_positives=sum(benign_alerts.values()),
            true_negatives=true_negatives,
            false_negatives=sum(support.values()) - sum(caught.values()),
            benign_alerts=benign_alerts,
            per_category=per_category,
        )
