"""Decides whether a newly trained model may replace the active one (UC-ML-14, step S-2)."""

import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum

from ids_ml.metrics import MetricsResult

# Only absorbs floating point noise. Two runs with the same counts give the same ratios, so
# anything larger is a real change, even a small one.
TOLERANCE = 1e-9

# The scores the PRD says must be compared, and whether a higher value is the better one.
# Recall per attack category is checked on top of these.
SCORES = (
    ("precision", True),
    ("recall", True),
    ("false_positive_rate", False),
)


class GateOutcome(str, Enum):
    """What happens to the new model. The words are the ones the PRD uses."""

    AUTO_APPROVED = "Auto-approved"
    HELD = "Held"
    NO_CHANGE = "No change"


@dataclass(frozen=True)
class MetricChange:
    """One score that moved, with its old and new value."""

    name: str
    before: float | None
    after: float | None

    def to_dict(self) -> dict[str, object]:
        return {"metric": self.name, "before": self.before, "after": self.after}


@dataclass(frozen=True)
class GateResult:
    """The gate's decision and the scores behind it."""

    outcome: GateOutcome
    improved: tuple[MetricChange, ...]
    worsened: tuple[MetricChange, ...]

    @property
    def deploy(self) -> bool:
        """True only when the new model should go live straight away."""
        return self.outcome is GateOutcome.AUTO_APPROVED

    def to_dict(self) -> dict[str, object]:
        """Plain values, for a JSON response or the audit log."""
        return {
            "outcome": self.outcome.value,
            "improved": [change.to_dict() for change in self.improved],
            "worsened": [change.to_dict() for change in self.worsened],
        }


def _as_metrics(metrics: MetricsResult | Mapping[str, object]) -> Mapping[str, object]:
    """Accepts a MetricsResult or the dictionary saved in the metrics file."""
    return metrics.to_dict() if isinstance(metrics, MetricsResult) else metrics


def _judge(before: float | None, after: float | None, higher_is_better: bool) -> int:
    """1 if the score improved, -1 if it got worse, 0 if it is the same."""
    # None means the score could not be worked out (for example no alerts, so no precision).
    # A real number is better than none, and two missing values are no change.
    if before is None and after is None:
        return 0
    if after is None:
        return -1
    if before is None:
        return 1
    if math.isclose(before, after, rel_tol=0, abs_tol=TOLERANCE):
        return 0
    return 1 if (after > before) == higher_is_better else -1


class DeployGate:
    """Compares a candidate model with the active one on the same held-back flows.

    The PRD rule: precision, recall and recall of every attack category must not fall, and the
    false positive rate must not rise. Category recall is the share of that attack type that
    raised any alert, the same figure GET /api/model/performance shows. If nothing is worse and something is better, the
    candidate is approved. If anything is worse, it is held for a person to review. If
    nothing changed, it is not deployed.

    The caller must score both models on the same held-back set. The gate only compares numbers.
    """

    def decide(
        self,
        active: MetricsResult | Mapping[str, object],
        candidate: MetricsResult | Mapping[str, object],
    ) -> GateResult:
        before, after = _as_metrics(active), _as_metrics(candidate)
        improved: list[MetricChange] = []
        worsened: list[MetricChange] = []

        for name, old, new, higher_is_better in self._pairs(before, after):
            verdict = _judge(old, new, higher_is_better)
            if verdict > 0:
                improved.append(MetricChange(name, old, new))
            elif verdict < 0:
                worsened.append(MetricChange(name, old, new))

        # One worse score is enough to hold the model, however many others improved.
        if worsened:
            outcome = GateOutcome.HELD
        elif improved:
            outcome = GateOutcome.AUTO_APPROVED
        else:
            outcome = GateOutcome.NO_CHANGE
        return GateResult(outcome, tuple(improved), tuple(worsened))

    @staticmethod
    def _pairs(before: Mapping[str, object], after: Mapping[str, object]):
        """Yields (name, old value, new value, higher is better) for every score to compare."""
        for name, higher_is_better in SCORES:
            yield name, before.get(name), after.get(name), higher_is_better

        old_categories = before.get("per_category") or {}
        new_categories = after.get("per_category") or {}
        # Only categories the active model was measured on are compared. One that is missing
        # from the candidate counts as worse, because nothing shows it is not. One that only
        # the candidate has has nothing to be compared with, so it is ignored.
        for category, old in old_categories.items():
            new = new_categories.get(category, {})
            yield f"recall: {category}", old.get("recall"), new.get("recall"), True
