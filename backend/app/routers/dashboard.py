"""Dashboard Overview and CSV export (UC-SU-14, UC-SU-19, package E).

GET /api/dashboard/summary  everything the U-01 Dashboard shows, in one call
GET /api/alerts/export.csv  the alert queue as a CSV file, with the same filters as GET /api/alerts

Both only ever look at the logged-in user's own workspace.
"""

import csv
import io
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from enum import Enum

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app import models
from app.alerting import to_alert_out
from app.db import get_db
from app.mitre import mitre_for
from app.routers.alerts import can_view, order_by, queue_query
from app.routers.auth import as_utc
from app.routers.sensors import OFFLINE_AFTER
from app.schemas import AlertStatus, DetectionType, Severity

router = APIRouter(prefix="/api", tags=["dashboard"])

OPEN_STATUSES = [s.value for s in AlertStatus if s != AlertStatus.closed]
SEVERITIES = ["Critical", "High", "Medium", "Low"]
HOURS = 24  # "Alerts over time: Last 24 hours"
TRAFFIC_WINDOW = timedelta(seconds=60)  # flows per second is averaged over the last minute
TRAFFIC_BARS = 12  # the small live traffic chart: one bar per 5 seconds over the last minute
RECENT_LIMIT = 5
NOT_MAPPED = "Not mapped"


# ---------- Response shapes ----------


class CountItem(BaseModel):
    name: str
    count: int


class HourCount(BaseModel):
    hour: datetime  # start of the hour, UTC
    count: int


class RecentAlert(BaseModel):
    id: int
    created_at: datetime
    severity: str
    detection_type: str
    attack_category: str | None
    src_ip: str | None
    dst_ip: str | None
    status: str


class Traffic(BaseModel):
    flows_per_sec: float
    alerts_last_min: int
    flows_per_5s: list[int]  # oldest first, TRAFFIC_BARS values
    sensors_online: int
    sensors_total: int


class DashboardSummary(BaseModel):
    generated_at: datetime
    open_total: int
    open_by_severity: dict[str, int]  # Critical, High, Medium, Low (always all four)
    open_by_status: dict[str, int]  # New, In Progress, On Hold, Escalated (always all four)
    open_by_tactic: list[CountItem]  # MITRE ATT&CK tactic, biggest first, "Not mapped" last
    open_by_category: list[
        CountItem
    ]  # attack category, biggest first; anomalies count as "Anomaly"
    alerts_last_24h: list[HourCount]  # 24 hours, oldest first, including hours with 0
    recent_critical_high: list[RecentAlert]  # newest open Critical and High alerts
    traffic: Traffic


# ---------- GET /api/dashboard/summary ----------


def _empty_summary(now: datetime) -> DashboardSummary:
    start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=HOURS - 1)
    return DashboardSummary(
        generated_at=now,
        open_total=0,
        open_by_severity={s: 0 for s in SEVERITIES},
        open_by_status={s: 0 for s in OPEN_STATUSES},
        open_by_tactic=[],
        open_by_category=[],
        alerts_last_24h=[HourCount(hour=start + timedelta(hours=i), count=0) for i in range(HOURS)],
        recent_critical_high=[],
        traffic=Traffic(
            flows_per_sec=0,
            alerts_last_min=0,
            flows_per_5s=[0] * TRAFFIC_BARS,
            sensors_online=0,
            sensors_total=0,
        ),
    )


@router.get("/dashboard/summary")
def dashboard_summary(
    user: models.User = Depends(can_view), db: Session = Depends(get_db)
) -> DashboardSummary:
    now = datetime.now(UTC)
    summary = _empty_summary(now)
    ws = user.workspace_id
    if ws is None:
        return summary
    A = models.Alert
    is_open = (A.workspace_id == ws) & (A.status.in_(OPEN_STATUSES))

    # Cards and "Open alerts by status"
    for severity, count in db.execute(
        select(A.severity, func.count()).where(is_open).group_by(A.severity)
    ):
        if severity in summary.open_by_severity:
            summary.open_by_severity[severity] = count
    for status_, count in db.execute(
        select(A.status, func.count()).where(is_open).group_by(A.status)
    ):
        summary.open_by_status[status_] = count
    summary.open_total = sum(summary.open_by_status.values())

    # "MITRE ATT&CK tactics" and counts by attack category
    tactics: dict[str, int] = {}
    categories: dict[str, int] = {}
    for category, count in db.execute(
        select(A.attack_category, func.count()).where(is_open).group_by(A.attack_category)
    ):
        mitre = mitre_for(category) if category else None
        tactic = mitre.tactic if mitre else NOT_MAPPED
        tactics[tactic] = tactics.get(tactic, 0) + count
        name = category or DetectionType.anomaly.value
        categories[name] = categories.get(name, 0) + count
    summary.open_by_tactic = _ranked(tactics, last=NOT_MAPPED)
    summary.open_by_category = _ranked(categories)

    # "Alerts over time: Last 24 hours". Bucketed here, not in SQL, so it works on SQLite and Postgres.
    first_hour = summary.alerts_last_24h[0].hour
    per_hour = [0] * HOURS
    for (created,) in db.execute(
        select(A.created_at).where(A.workspace_id == ws, A.created_at >= first_hour)
    ):
        index = int((as_utc(created) - first_hour).total_seconds() // 3600)
        if 0 <= index < HOURS:
            per_hour[index] += 1
    for bucket, count in zip(summary.alerts_last_24h, per_hour, strict=True):
        bucket.count = count

    # "Recent Critical and High alerts"
    recent = db.scalars(
        select(A)
        .options(joinedload(A.flow))
        .where(is_open, A.severity.in_(["Critical", "High"]))
        .order_by(A.created_at.desc(), A.id.desc())
        .limit(RECENT_LIMIT)
    )
    summary.recent_critical_high = [
        RecentAlert(
            id=a.id,
            created_at=as_utc(a.created_at),
            severity=a.severity,
            detection_type=a.detection_type,
            attack_category=a.attack_category,
            src_ip=(a.flow.data or {}).get("src_ip") if a.flow else None,
            dst_ip=(a.flow.data or {}).get("dst_ip") if a.flow else None,
            status=a.status,
        )
        for a in recent
    ]

    summary.traffic = _traffic(db, ws, now)
    return summary


def _ranked(counts: dict[str, int], last: str | None = None) -> list[CountItem]:
    items = sorted(counts.items(), key=lambda kv: (kv[0] == last, -kv[1], kv[0]))
    return [CountItem(name=name, count=count) for name, count in items]


def _traffic(db: Session, ws: int, now: datetime) -> Traffic:
    """The "Live traffic" panel: flows per second, alerts in the last minute and sensor status."""
    since = now - TRAFFIC_WINDOW
    bar = TRAFFIC_WINDOW / TRAFFIC_BARS
    bars = [0] * TRAFFIC_BARS
    for (received,) in db.execute(
        select(models.FlowRecord.received_at).where(
            models.FlowRecord.workspace_id == ws, models.FlowRecord.received_at >= since
        )
    ):
        index = int((as_utc(received) - since) / bar)
        bars[min(max(index, 0), TRAFFIC_BARS - 1)] += 1
    alerts_last_min = db.scalar(
        select(func.count()).where(
            models.Alert.workspace_id == ws, models.Alert.created_at >= since
        )
    )
    sensors = db.scalars(
        select(models.Sensor).where(
            models.Sensor.workspace_id == ws, models.Sensor.deleted_at.is_(None)
        )
    ).all()
    online = sum(1 for s in sensors if s.last_seen and now - as_utc(s.last_seen) < OFFLINE_AFTER)
    return Traffic(
        flows_per_sec=round(sum(bars) / TRAFFIC_WINDOW.total_seconds(), 1),
        alerts_last_min=alerts_last_min or 0,
        flows_per_5s=bars,
        sensors_online=online,
        sensors_total=len(sensors),
    )


# ---------- GET /api/alerts/export.csv ----------

CSV_COLUMNS = [
    "id",
    "created_at",
    "severity",
    "confidence",
    "detection_type",
    "attack_category",
    "mitre_tactic",
    "mitre_technique",
    "status",
    "assigned_to",
    "disposition",
    "disposition_reason",
    "closed_at",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "protocol",
    "sensors",
]


def _safe(value: object) -> str:
    """Text for one CSV cell. Cells starting with = + - @ are prefixed with ' so Excel does not
    run them as a formula (CSV injection, e.g. a disposition reason typed as =HYPERLINK(...))."""
    if isinstance(value, Enum):
        value = value.value
    text = "" if value is None else str(value)
    if text and text[0] in "=+-@\t\r":
        return "'" + text
    return text


def _csv_rows(db: Session, stmt) -> Iterator[str]:
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    def flush() -> str:
        out = buffer.getvalue()
        buffer.seek(0)
        buffer.truncate()
        return out

    buffer.write("﻿")  # byte order mark, so Excel opens the file as UTF-8
    writer.writerow(CSV_COLUMNS)
    yield flush()
    for alert in db.scalars(stmt).unique():
        a = to_alert_out(alert)
        writer.writerow(
            [
                _safe(v)
                for v in [
                    a.id,
                    a.created_at.isoformat() if a.created_at else "",
                    a.severity,
                    a.confidence,
                    a.detection_type,
                    a.attack_category,
                    a.mitre.tactic if a.mitre else None,
                    a.mitre.technique if a.mitre else None,
                    a.status,
                    a.assigned_to.name if a.assigned_to else None,
                    a.disposition,
                    a.disposition_reason,
                    a.closed_at.isoformat() if a.closed_at else "",
                    a.flow.src_ip,
                    a.flow.src_port,
                    a.flow.dst_ip,
                    a.flow.dst_port,
                    a.flow.protocol,
                    "; ".join(a.sensors),
                ]
            ]
        )
        yield flush()


# Registered before the alerts router in main.py, so "export.csv" is not read as an alert id.
@router.get("/alerts/export.csv", response_class=StreamingResponse)
def export_alerts_csv(
    status_: AlertStatus | None = Query(None, alias="status"),
    severity: Severity | None = None,
    detection_type: DetectionType | None = None,
    q: str | None = None,
    sort: str = "-created_at",
    user: models.User = Depends(can_view),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    filename = f"vigil-alerts-{datetime.now(UTC):%Y%m%d-%H%M}.csv"
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if user.workspace_id is None:
        rows: Iterator[str] = iter(["﻿" + ",".join(CSV_COLUMNS) + "\r\n"])
    else:
        stmt = queue_query(user, status_, severity, detection_type, q).order_by(*order_by(sort))
        rows = _csv_rows(db, stmt)
    return StreamingResponse(rows, media_type="text/csv; charset=utf-8", headers=headers)
