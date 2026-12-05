"""Turns analyst decisions on closed alerts into labels the models can learn from."""

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass

import pandas as pd

from ids_ml.alert_scorer import BENIGN_LABEL

# The three dispositions an analyst can give when closing an alert (UC-SU-17).
TRUE_POSITIVE = "True Positive"
BENIGN_POSITIVE = "Benign Positive"
FALSE_POSITIVE = "False Positive"

# A confirmed attack that the Isolation Forest flagged has no attack name, because only the
# Random Forest knows names. The analyst still said it is a real threat, so it is kept as one
# class of its own instead of being thrown away. The held-back set has no such flows, so this
# class is never part of the deploy gate.
UNKNOWN_ATTACK_LABEL = "Unknown attack"


def label_for_disposition(disposition: str, attack_category: str | None) -> str:
    """The training label for one closed alert."""
    if disposition == TRUE_POSITIVE:
        category = (attack_category or "").strip()
        # Alerts from the Isolation Forest show "Unknown" and have no category (UC-SU-12 7a).
        if not category or category.lower() == "unknown":
            return UNKNOWN_ATTACK_LABEL
        return category
    # A false positive was flagged by mistake. A benign positive was real but harmless activity.
    # Either way the models should learn that this traffic is normal.
    if disposition in (FALSE_POSITIVE, BENIGN_POSITIVE):
        return BENIGN_LABEL
    raise ValueError(
        f"Disposition must be True Positive, Benign Positive or False Positive, not {disposition!r}"
    )


def labels_from_dispositions(
    dispositions: Sequence[str], categories: Sequence[str | None]
) -> pd.Series:
    """Labels for many closed alerts. `categories` is the attack category shown on each alert."""
    if len(dispositions) != len(categories):
        raise ValueError("dispositions and categories must have the same length")
    labels = [label_for_disposition(d, c) for d, c in zip(dispositions, categories)]
    return pd.Series(labels, name="Label", dtype="object")


@dataclass(frozen=True)
class AnalystLabels:
    """Flows the analysts have judged, as model features with one training label each."""

    features: pd.DataFrame
    labels: pd.Series

    def __post_init__(self) -> None:
        if len(self.features) != len(self.labels):
            raise ValueError("features and labels must have the same length")

    def __len__(self) -> int:
        return len(self.labels)

    def counts(self) -> dict[str, int]:
        """How many flows there are of each label, for the retraining report."""
        return dict(Counter(str(label) for label in self.labels))
