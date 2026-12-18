
"""Alert queue and triage for the Analyst, Senior Analyst and Owner (UC-SU-08 to 18, 34, 35)."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app import models
from app.alerting import push, to_alert_out
from app.db import get_db
from app.schemas import (
    Alert,
    AlertHistoryItem,
    AlertStatus,
    AssignRequest,
    CloseRequest,
    DetectionType,
    EscalateRequest,
    Page,
    Role,
    Severity,
    StatusUpdate,
    UserRef,
)
from app.security import require_role

router = APIRouter(prefix="/api", tags=["alerts"])

# Roles allowed to view alerts
can_view = require_role(
    Role.owner,
    Role.soc_manager,
    Role.analyst,
    Role.senior_analyst,
    Role.it_admin,
)

# Roles allowed to perform alert triage
can_triage = require_role(
    Role.owner,
    Role.soc_manager,
    Role.analyst,
    Role.senior_analyst,
)

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
SORT_FIELDS = {"created_at", "severity", "confidence"}
# These roles may take over an escalated alert from the analyst who escalated it (UC-SU-35).
TAKE_OVER_ROLES = {Role.senior_analyst.value, Role.soc_manager.value, Role.owner.value}


def load_own_alert(db: Session, user: models.User, alert_id: int) -> models.Alert:
    alert = db.scalar(
        select(models.Alert)
        .options(joinedload(models.Alert.assigned_to), joinedload(models.Alert.flow))
        .where(models.Alert.id == alert_id)
    )

    # Another workspace's alert gets the same 404, so ids from other customers are not revealed.
    if alert is None or alert.workspace_id != user.workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    return alert


def check_open(alert: models.Alert) -> None:
    if alert.status == AlertStatus.closed.value:
        raise HTTPException(status.HTTP_409_CONFLICT, "This alert is already closed")


def check_not_waiting_for_review(alert: models.Alert, user: models.User) -> None:
    """An escalated alert waits for a Senior Analyst, SOC Manager or Owner (UC-SU-35).

    The analyst who escalated it stays its assignee, but may not close it or set it back to
    In Progress or On Hold, or the senior review would be skipped.
    """
    if alert.status == AlertStatus.escalated.value and user.role not in TAKE_OVER_ROLES:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This alert is escalated and waits for a Senior Analyst or SOC Manager",
        )


def check_assignee(db: Session, alert: models.Alert, user: models.User) -> None:
    """Only the assignee may change an alert. A Senior Analyst, SOC Manager or Owner may take over an escalated one.

    The analyst who escalates an alert stays its assignee, so without this rule nobody senior
    could review it.
    """
    if alert.assigned_to_id in (None, user.id):
        return
    if alert.status == AlertStatus.escalated.value and user.role in TAKE_OVER_ROLES:
        previous = alert.assigned_to.name if alert.assigned_to else "someone"
        alert.assigned_to_id = user.id
        alert.assigned_to = user
        log_event(db, alert, user, "Took over escalated alert", f"Previously assigned to {previous}")
        return
    raise HTTPException(status.HTTP_409_CONFLICT, f"Assigned to {alert.assigned_to.name}, not to you")


def log_event(db: Session, alert: models.Alert, user: models.User, action: str, note: str | None):
    db.add(models.AlertEvent(alert_id=alert.id, user_id=user.id, action=action, note=note))


def queue_query(
    user: models.User,
    status_: AlertStatus | None,
    severity: Severity | None,
    detection_type: DetectionType | None,
    q: str | None,
):
    stmt = (
        select(models.Alert)
        .options(joinedload(models.Alert.assigned_to), joinedload(models.Alert.flow))
        .where(models.Alert.workspace_id == user.workspace_id)
    )

    if status_:
        stmt = stmt.where(models.Alert.status == status_.value)
    if severity:
        stmt = stmt.where(models.Alert.severity == severity.value)
    if detection_type:
        stmt = stmt.where(models.Alert.detection_type == detection_type.value)
    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        # Search by attack category, by an IP in the flow, or by the alert number.
        flow_text = func.lower(cast(models.FlowRecord.data, String))
        stmt = stmt.join(models.FlowRecord, models.FlowRecord.id == models.Alert.flow_pk).where(
            or_(
                func.lower(func.coalesce(models.Alert.attack_category, "")).like(like),
                func.lower(models.Alert.detection_type).like(like),
                flow_text.like(like),
                cast(models.Alert.id, String) == q.strip().lstrip("#"),
            )
        )
    return stmt


def order_by(sort: str):
    field = sort.lstrip("-")
    if field not in SORT_FIELDS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"Cannot sort by {field}")
    if field == "severity":
        rank = case(SEVERITY_RANK, value=models.Alert.severity, else_=0)
        column = rank
    else:
        column = getattr(models.Alert, field)
    first = column.desc() if sort.startswith("-") else column.asc()
    return [first, models.Alert.id.desc()]


@router.get("/alerts")
def list_alerts(
    status_: AlertStatus | None = Query(None, alias="status"),
    severity: Severity | None = None,
    detection_type: DetectionType | None = None,
    q: str | None = None,
    sort: str = "-created_at",
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    user: models.User = Depends(can_view),
    db: Session = Depends(get_db),
) -> Page[Alert]:
    if user.workspace_id is None:
        return Page[Alert](items=[], total=0)
    stmt = queue_query(user, status_, severity, detection_type, q)
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery().alias("t")))
    # The joins above can repeat a row only if the join matched twice; ids are unique, so it cannot.
    rows = db.scalars(
        stmt.order_by(*order_by(sort)).offset((page - 1) * page_size).limit(page_size)
    ).unique()
    return Page[Alert](items=[to_alert_out(a) for a in rows], total=total or 0)


@router.get("/alerts/{alert_id}")
def get_alert(
    alert_id: int, user: models.User = Depends(can_view), db: Session = Depends(get_db)
) -> Alert:
    return to_alert_out(load_own_alert(db, user, alert_id))


@router.get("/alerts/{alert_id}/history")
def alert_history(
    alert_id: int, user: models.User = Depends(can_view), db: Session = Depends(get_db)
) -> list[AlertHistoryItem]:
    alert = load_own_alert(db, user, alert_id)
    events = db.scalars(
        select(models.AlertEvent)
        .options(joinedload(models.AlertEvent.user))
        .where(models.AlertEvent.alert_id == alert.id)
        .order_by(models.AlertEvent.at, models.AlertEvent.id)
    )
    return [
        AlertHistoryItem(
            at=e.at,
            user=UserRef(id=e.user.id, name=e.user.name) if e.user else None,
            action=e.action,
            note=e.note,
        )
        for e in events
    ]


@router.post("/alerts/{alert_id}/assign")
async def assign_alert(
    alert_id: int,
    body: AssignRequest | None = None,
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> Alert:
    if body is not None and body.user_id not in (None, user.id):
        # Assigning to a team member is UC-SU-32, a later sprint.
        raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED, "Assigning to others is not built yet")
    alert = load_own_alert(db, user, alert_id)
    check_open(alert)
    if alert.assigned_to_id not in (None, user.id) and not (
        alert.status == AlertStatus.escalated.value and user.role in TAKE_OVER_ROLES
    ):
        raise HTTPException(
            status.HTTP_409_CONFLICT, f"Already assigned to {alert.assigned_to.name}"
        )
    check_assignee(db, alert, user)
    alert.assigned_to_id = user.id
    alert.assigned_to = user
    if alert.status == AlertStatus.new.value:
        alert.status = AlertStatus.in_progress.value
    log_event(db, alert, user, "Assigned to self", None)
    db.commit()
    await push(alert.workspace_id, "alert.updated", alert)
    return to_alert_out(alert)


@router.patch("/alerts/{alert_id}/status")
async def update_status(
    alert_id: int,
    body: StatusUpdate,
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> Alert:
    alert = load_own_alert(db, user, alert_id)
    check_open(alert)
    check_not_waiting_for_review(alert, user)
    check_assignee(db, alert, user)
    old = alert.status
    alert.status = body.status.value
    log_event(db, alert, user, f"Status changed from {old} to {alert.status}", body.note)
    db.commit()
    await push(alert.workspace_id, "alert.updated", alert)
    return to_alert_out(alert)


@router.post("/alerts/{alert_id}/close")
async def close_alert(
    alert_id: int,
    body: CloseRequest,
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> Alert:
    alert = load_own_alert(db, user, alert_id)
    check_open(alert)
    check_not_waiting_for_review(alert, user)
    check_assignee(db, alert, user)
    alert.status = AlertStatus.closed.value
    # The label is what the model is retrained on later (UC-ML-14).
    alert.disposition = body.disposition.value
    alert.disposition_reason = body.reason.strip()
    alert.closed_at = datetime.now(UTC)
    alert.closed_by_id = user.id
    if alert.assigned_to_id is None:
        alert.assigned_to_id = user.id
        alert.assigned_to = user
    log_event(db, alert, user, f"Closed as {alert.disposition}", alert.disposition_reason)
    db.commit()
    await push(alert.workspace_id, "alert.updated", alert)
    return to_alert_out(alert)


@router.post("/alerts/{alert_id}/escalate")
async def escalate_alert(
    alert_id: int,
    body: EscalateRequest,
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> Alert:
    alert = load_own_alert(db, user, alert_id)
    check_open(alert)
    if alert.status == AlertStatus.escalated.value:
        raise HTTPException(status.HTTP_409_CONFLICT, "This alert is already escalated")
    if user.role in TAKE_OVER_ROLES:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "You review escalated alerts, so close this one yourself"
        )
    check_assignee(db, alert, user)
    alert.status = AlertStatus.escalated.value
    log_event(db, alert, user, "Escalated to a Senior Analyst", body.reason.strip())
    db.commit()
    await push(alert.workspace_id, "alert.updated", alert)
    return to_alert_out(alert)


@router.get("/me/triage-history")
def triage_history(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> Page[Alert]:
    """Alerts I closed, newest first, with the disposition and reason (UC-SU-18)."""
    where = (models.Alert.closed_by_id == user.id, models.Alert.status == "Closed")
    total = db.scalar(select(func.count()).select_from(models.Alert).where(*where))
    rows = db.scalars(
        select(models.Alert)
        .options(joinedload(models.Alert.assigned_to), joinedload(models.Alert.flow))
        .where(*where)
        .order_by(models.Alert.closed_at.desc(), models.Alert.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).unique()
    return Page[Alert](items=[to_alert_out(a) for a in rows], total=total or 0)
