"""Model performance on this workspace's own traffic (UC-SU-45, U-12).

GET /api/model/performance/workspace?date_from=&date_to=

The scores come from the workspace's closed alerts and their dispositions:
- Precision: the share of closed alerts the analysts marked True Positive.
- False positive rate: alerts on traffic that was not a threat (False Positive or Benign
  Positive) out of all the non-threat traffic seen, which is those alerts plus the flows that
  raised no alert. Benign Positives count as "not a threat" because retraining teaches the
  model the same thing (ml/ids_ml/analyst_labels.py).
- Recall needs the attacks the model missed, and missed attacks never become alerts, so closed
  alerts cannot give it. It comes from the model's held-back test set instead (the same figure
  GET /api/model/performance shows), for the model version that was live at the time.

Only alerts raised by the models count. Alerts from an owner's own detection rules are left out,
because they say nothing about the model.
"""

import json
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import models
from app.config import settings
from app.db import get_db
from app.model_info import METRICS_FILE
from app.routers.alerts import can_view
from app.routers.auth import as_utc
from app.schemas import DetectionType, Disposition

router = APIRouter(prefix="/api/model", tags=["model"])

# Fewer closed alerts than this in the date range gives "Not enough labelled alerts yet" (2a).
MIN_CLOSED_ALERTS = 10
DEFAULT_DAYS = 30
MAX_DAYS = 366
WEEK = 7
ANOMALY_CATEGORY = "Unknown (anomaly)"
# Alerts the model raised; Detection Rules alerts ("Custom rule") are left out.
MODEL_DETECTIONS = [d.value for d in DetectionType if d is not DetectionType.custom_rule]
NOT_A_THREAT = [Disposition.false_positive.value, Disposition.benign_positive.value]
# Model versions that were live at some point (ml/ids_ml/versions.py).
WENT_LIVE = {"Active", "Superseded", "Rolled back"}


# ---------- Response shapes ----------


class CategoryPerformance(BaseModel):
    category: str = Field(description='Attack category, or "Unknown (anomaly)"')
    labels: int = Field(description="Closed alerts of this category in the date range")
    precision: float | None
    recall: float | None = Field(None, description="Held-back recall; None for anomalies")
    false_positive_rate: float | None


class WeekPerformance(BaseModel):
    week_start: date
    closed_alerts: int
    precision: float | None = Field(None, description="None when no alert was closed that week")
    recall: float | None
    false_positive_rate: float | None


class WorkspacePerformance(BaseModel):
    date_from: date
    date_to: date
    model_version: str | None = Field(None, description="None if no model is trained yet")
    closed_alerts: int
    labels_by_disposition: dict[str, int]
    flows_without_alert: int
    enough_data: bool = Field(description=f"False below {MIN_CLOSED_ALERTS} closed alerts (2a)")
    min_closed_alerts: int = MIN_CLOSED_ALERTS
    precision: float | None
    recall: float | None
    false_positive_rate: float | None
    by_week: list[WeekPerformance] = Field(description="7-day steps from date_from, oldest first")
    by_category: list[CategoryPerformance] = Field(description="Most labels first")


# ---------- Held-back scores of the model versions ----------


def _read_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def live_versions(model_dir: str | Path) -> list[dict]:
    """Every model version that went live, oldest first: since, version, recall, per_category.

    Retraining keeps a registry in models/versions/ (ml/ids_ml/versions.py). Before the first
    retraining run there is none, so the active model's own metrics file is the only version.
    """
    root = Path(model_dir)
    found = []
    registry = _read_json(root / "versions" / "registry.json")
    for entry in (registry or {}).get("versions", []):
        report = _read_json(root / "versions" / str(entry["id"]) / "report.json")
        if entry.get("status") in WENT_LIVE and report:
            found.append(_version_scores(report, entry["id"], entry.get("created_at")))
    if not found:
        report = _read_json(root / METRICS_FILE)
        if report:
            found.append(_version_scores(report, report.get("version", 1), None))
    return sorted(found, key=lambda v: v["since"])


def _version_scores(report: dict, version: int, created_at: str | None) -> dict:
    metrics = report.get("metrics", {})
    since = created_at or report.get("trained_at")
    return {
        "since": as_utc(datetime.fromisoformat(since)) if since else datetime.min.replace(tzinfo=UTC),
        "version": f"v{version}",
        "recall": metrics.get("recall"),
        "per_category": {
            name: scores.get("recall") for name, scores in metrics.get("per_category", {}).items()
        },
    }


def _live_at(versions: list[dict], moment: datetime) -> dict | None:
    """The version that was live at `moment`.

    The registry starts at the first retraining, so a time before the oldest known version uses
    the oldest one: it is the closest record of the model that was running then.
    """
    if not versions:
        return None
    earlier = [v for v in versions if v["since"] <= moment]
    return earlier[-1] if earlier else versions[0]


# ---------- GET /api/model/performance/workspace ----------


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 4) if whole else None


def _day(value) -> date:
    """SQLite gives func.date() back as text, PostgreSQL as a date."""
    return value if isinstance(value, date) else date.fromisoformat(str(value))


@router.get("/performance/workspace")
def workspace_performance(
    date_from: date | None = None,
    date_to: date | None = None,
    user: models.User = Depends(can_view),
    db: Session = Depends(get_db),
) -> WorkspacePerformance:
    """Precision, recall and false positive rate on this workspace's traffic (UC-SU-45).

    Both dates are included. Without them it shows the last 30 days.
    """
    date_to = date_to or datetime.now(UTC).date()
    date_from = date_from or date_to - timedelta(days=DEFAULT_DAYS - 1)
    if date_from > date_to:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "date_from must not be after date_to")
    days = (date_to - date_from).days + 1
    if days > MAX_DAYS:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, f"Choose a date range of {MAX_DAYS} days or less"
        )
    start = datetime.combine(date_from, time(), UTC)
    end = datetime.combine(date_to + timedelta(days=1), time(), UTC)
    weeks = [date_from + timedelta(days=WEEK * i) for i in range((days + WEEK - 1) // WEEK)]

    def week_of(day: date) -> int:
        return (day - date_from).days // WEEK

    ws = user.workspace_id
    A, F = models.Alert, models.FlowRecord

    # Closed alerts raised by the models, by the day they were raised.
    closed = db.execute(
        select(A.created_at, A.disposition, A.attack_category).where(
            A.workspace_id == ws,
            A.created_at >= start,
            A.created_at < end,
            A.disposition.is_not(None),
            A.detection_type.in_(MODEL_DETECTIONS),
        )
    ).all()

    # Flows that raised no alert at all, counted per day in SQL because there can be millions.
    quiet_per_week = [0] * len(weeks)
    day_col = func.date(F.received_at)
    quiet_rows = db.execute(
        select(day_col, func.count())
        .outerjoin(A, A.flow_pk == F.id)
        .where(F.workspace_id == ws, F.received_at >= start, F.received_at < end, A.id.is_(None))
        .group_by(day_col)
    )
    for day, count in quiet_rows:
        index = week_of(_day(day))
        if 0 <= index < len(weeks):
            quiet_per_week[index] += count
    quiet = sum(quiet_per_week)

    by_disposition = {d.value: 0 for d in Disposition}
    week_closed = [0] * len(weeks)
    week_true = [0] * len(weeks)
    week_not_threat = [0] * len(weeks)
    categories: dict[str, dict[str, int]] = {}
    for created, disposition, category in closed:
        by_disposition[disposition] = by_disposition.get(disposition, 0) + 1
        index = min(max(week_of(as_utc(created).date()), 0), len(weeks) - 1)
        week_closed[index] += 1
        week_true[index] += disposition == Disposition.true_positive.value
        week_not_threat[index] += disposition in NOT_A_THREAT
        # Isolation Forest alerts have no category (formats.md section 3).
        counts = categories.setdefault(
            category or ANOMALY_CATEGORY, {"labels": 0, "true": 0, "not": 0}
        )
        counts["labels"] += 1
        counts["true"] += disposition == Disposition.true_positive.value
        counts["not"] += disposition in NOT_A_THREAT

    total = len(closed)
    not_threat = sum(week_not_threat)
    negatives = not_threat + quiet

    versions = live_versions(settings.ml_models_dir)
    current = versions[-1] if versions else None
    category_recall = current["per_category"] if current else {}

    by_week = []
    for i, week_start in enumerate(weeks):
        week_end = min(datetime.combine(week_start + timedelta(days=WEEK), time(), UTC), end)
        live = _live_at(versions, week_end)
        by_week.append(
            WeekPerformance(
                week_start=week_start,
                closed_alerts=week_closed[i],
                precision=_ratio(week_true[i], week_closed[i]),
                recall=live["recall"] if live else None,
                false_positive_rate=_ratio(week_not_threat[i], week_not_threat[i] + quiet_per_week[i]),
            )
        )

    by_category = [
        CategoryPerformance(
            category=name,
            labels=counts["labels"],
            precision=_ratio(counts["true"], counts["labels"]),
            # The Isolation Forest finds unknown attacks, so there is no held-back recall for them.
            recall=None if name == ANOMALY_CATEGORY else category_recall.get(name),
            false_positive_rate=_ratio(counts["not"], negatives),
        )
        for name, counts in sorted(categories.items(), key=lambda kv: (-kv[1]["labels"], kv[0]))
    ]

    return WorkspacePerformance(
        date_from=date_from,
        date_to=date_to,
        model_version=current["version"] if current else None,
        closed_alerts=total,
        labels_by_disposition=by_disposition,
        flows_without_alert=quiet,
        enough_data=total >= MIN_CLOSED_ALERTS,
        precision=_ratio(by_disposition[Disposition.true_positive.value], total),
        recall=current["recall"] if current else None,
        false_positive_rate=_ratio(not_threat, negatives),
        by_week=by_week,
        by_category=by_category,
    )
