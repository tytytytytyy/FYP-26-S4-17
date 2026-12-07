"""The global alert threshold range (UC-ML-12) that workspace thresholds must stay in (UC-SU-44)."""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ThresholdRange

# Used until the ML Engineer saves a range. 0.50 is the cut-off the models were tuned with
# (DEFAULT_THRESHOLD in ml/ids_ml/alert_scorer.py), and new workspaces start on it.
DEFAULT_MIN = 0.30
DEFAULT_MAX = 0.95
DEFAULT_THRESHOLD = 0.50


@dataclass
class Range:
    min_confidence: float
    max_confidence: float
    default_confidence: float


def get_range(db: Session) -> Range:
    row = db.scalars(select(ThresholdRange).limit(1)).first()
    if row is None:
        return Range(DEFAULT_MIN, DEFAULT_MAX, DEFAULT_THRESHOLD)
    return Range(row.min_confidence, row.max_confidence, row.default_confidence)
