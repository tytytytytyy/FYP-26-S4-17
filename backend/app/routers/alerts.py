
"""Alert queue and triage for the Analyst, Senior Analyst and Owner (UC-SU-08 to 18, 34, 35)."""

from datetime import UTC, datetime

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status
from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session, joinedload

from app import audit, models
from app.alerting import ESCALATED_ACTION, push, to_alert_out
from app.db import get_db
from app.routers.auth import as_utc
from app.schemas import (
    Alert,
    AlertHistoryItem,
    AlertStatus,
    AssignRequest,
    CloseRequest,
    DetectionType,
    EscalateRequest,
    NoteRequest,
    Page,
    Role,
    Severity,
    UserRef,
)
from app.security import require_role

# An id outside the database's integer range would crash the query, so it is refused up front.
AlertId = Annotated[int, Path(ge=1, le=2_147_483_647)]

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
ROLE_RANK = {
    Role.analyst.value: 1,
    Role.senior_analyst.value: 2,
    Role.soc_manager.value: 3,
    Role.owner.value: 4,
}


def alert_statement(alert_id: int, lock: bool = False):
    """The query that loads one alert. With lock=True it also locks the alert's row.

    A locked read must not join other tables. When the second of two simultaneous requests
    waits for the lock and then gets the updated alert, a joined table (the assignee) still holds
    the old value from before the wait, so the alert looked unassigned and both people got it.
    The assignee and flow are loaded after the lock instead, in their own queries.
    """
    stmt = select(models.Alert).where(models.Alert.id == alert_id)
    if lock:
        # One request at a time per alert. The second one waits here, then reads the new state and
        # gets a clear message. populate_existing makes sure that state is what it reads.
        return stmt.with_for_update(of=models.Alert).execution_options(populate_existing=True)
    return stmt.options(joinedload(models.Alert.assigned_to), joinedload(models.Alert.flow))


def load_own_alert(
    db: Session, user: models.User, alert_id: int, lock: bool = False
) -> models.Alert:
    alert = db.scalar(alert_statement(alert_id, lock))

    # Another workspace's alert gets the same 404, so ids from other customers are not revealed.
    if alert is None or alert.workspace_id != user.workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    return alert


def check_trial_active(user: models.User) -> None:
    """After the trial ends the workspace is read only: alerts can be viewed but not triaged."""
    ws = user.workspace
    trial_over = (
        ws is not None
        and ws.plan == "trial"
        and ws.trial_ends_at is not None
        and as_utc(ws.trial_ends_at) < datetime.now(UTC)
    )
    if ws is None or ws.plan == "read_only" or trial_over:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Your trial has ended. Subscribe to a plan to triage alerts"
        )


def check_open(alert: models.Alert) -> None:
    if alert.status == AlertStatus.closed.value:
        raise HTTPException(status.HTTP_409_CONFLICT, "This alert is already closed")


def check_not_waiting_for_review(alert: models.Alert, user: models.User) -> None:
    """An escalated alert waits for a Senior Analyst, SOC Manager or Owner (UC-SU-35).

    The analyst who escalated it is no longer its assignee and may not touch it again, or the
    senior review would be skipped.
    """
    if alert.status == AlertStatus.escalated.value and user.role not in TAKE_OVER_ROLES:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "This alert is escalated and waits for a Senior Analyst or SOC Manager",
        )


def check_assigned_to_me(alert: models.Alert, user: models.User) -> None:
    """Only the assignee may change an alert, and an alert has to be assigned first."""
    if alert.assigned_to_id == user.id:
        return
    if alert.assigned_to_id is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Assign this alert to yourself first")
    raise HTTPException(status.HTTP_409_CONFLICT, f"Assigned to {alert.assigned_to.name}, not to you")


def may_take_over(taker: models.User, holder: models.User) -> bool:
    """A higher rank may take an escalation from a lower one. SOC Managers may take from each
    other. Nobody takes from an Owner."""
    if taker.role == holder.role == Role.soc_manager.value:
        return True
    return ROLE_RANK.get(taker.role, 0) > ROLE_RANK.get(holder.role, 0)


def set_assignee(alert: models.Alert, user: models.User | None) -> None:
    alert.assigned_to_id = user.id if user else None
    alert.assigned_to = user


def log_event(db: Session, alert: models.Alert, user: models.User, action: str, note: str | None):
    db.add(models.AlertEvent(alert_id=alert.id, user_id=user.id, action=action, note=note))


def queue_query(
    user: models.User,
    status_: AlertStatus | None,
    severity: Severity | None,
    detection_type: DetectionType | None,
    q: str | None,
    open_only: bool = False,
):
    stmt = (
        select(models.Alert)
        .options(joinedload(models.Alert.assigned_to), joinedload(models.Alert.flow))
        .where(models.Alert.workspace_id == user.workspace_id)
    )

    if status_:
        stmt = stmt.where(models.Alert.status == status_.value)
    elif open_only:
        stmt = stmt.where(models.Alert.status != AlertStatus.closed.value)
    if severity:
        stmt = stmt.where(models.Alert.severity == severity.value)
    if detection_type:
        stmt = stmt.where(models.Alert.detection_type == detection_type.value)
    if q and q.strip():
        text = q.strip().replace("\x00", "")
        # % and _ are wildcards in LIKE, so they are escaped to search for the characters themselves.
        escaped = text.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{escaped}%"
        # Search by attack category, detection type, an IP address of the flow, or the alert number.
        # Only the IP values are searched, never the flow's field names (a search for "src" found everything).
        src_ip = func.lower(models.FlowRecord.data["src_ip"].as_string())
        dst_ip = func.lower(models.FlowRecord.data["dst_ip"].as_string())
        stmt = stmt.join(models.FlowRecord, models.FlowRecord.id == models.Alert.flow_pk).where(
            or_(
                func.lower(func.coalesce(models.Alert.attack_category, "")).like(like, escape="\\"),
                func.lower(models.Alert.detection_type).like(like, escape="\\"),
                func.coalesce(src_ip, "").like(like, escape="\\"),
                func.coalesce(dst_ip, "").like(like, escape="\\"),
                cast(models.Alert.id, String) == text.lstrip("#"),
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
    q: str | None = Query(None, max_length=100),
    open_only: bool = Query(False, alias="open", description="Every status except Closed"),
    sort: str = "-created_at",
    page: int = Query(1, ge=1, le=100_000),
    page_size: int = Query(50, ge=1, le=200),
    user: models.User = Depends(can_view),
    db: Session = Depends(get_db),
) -> Page[Alert]:
    if user.workspace_id is None:
        return Page[Alert](items=[], total=0)
    stmt = queue_query(user, status_, severity, detection_type, q, open_only)
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery().alias("t")))
    # The joins above can repeat a row only if the join matched twice; ids are unique, so it cannot.
    rows = db.scalars(
        stmt.order_by(*order_by(sort)).offset((page - 1) * page_size).limit(page_size)
    ).unique()
    return Page[Alert](items=[to_alert_out(a) for a in rows], total=total or 0)


@router.get("/alerts/{alert_id}")
def get_alert(
    alert_id: AlertId, user: models.User = Depends(can_view), db: Session = Depends(get_db)
) -> Alert:
    return to_alert_out(load_own_alert(db, user, alert_id))


@router.get("/alerts/{alert_id}/history")
def alert_history(
    alert_id: AlertId, user: models.User = Depends(can_view), db: Session = Depends(get_db)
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
    alert_id: AlertId,
    body: AssignRequest | None = None,
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> Alert:
    if body is not None and body.user_id not in (None, user.id):
        # Assigning to a team member is UC-SU-32, a later sprint.
        raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED, "Assigning to others is not built yet")
    check_trial_active(user)
    alert = load_own_alert(db, user, alert_id, lock=True)
    check_open(alert)
    check_not_waiting_for_review(alert, user)
    holder = alert.assigned_to
    if holder is not None and holder.id == user.id:
        return to_alert_out(alert)  # already mine, nothing to change

    if alert.status == AlertStatus.escalated.value:
        if holder is None:
            # The first reviewer to click takes it, and the others then see "Taken by".
            set_assignee(alert, user)
            log_event(db, alert, user, "Took the escalated alert", None)
        else:
            if not may_take_over(user, holder):
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    f"{holder.name} already has this alert and you cannot take it from them",
                )
            reason = (body.reason if body else None) or ""
            if not reason.strip():
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_ENTITY, "Give a reason for taking this over"
                )
            set_assignee(alert, user)
            log_event(db, alert, user, f"Took over from {holder.name}", reason.strip())
            audit.record(db, user, "Alert taken over", f"Alert {alert.id}", f"From {holder.name}: {reason.strip()}")
    else:
        if holder is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, f"Already assigned to {holder.name}")
        set_assignee(alert, user)
        alert.status = AlertStatus.in_progress.value
        log_event(db, alert, user, "Assigned to self", None)
    db.commit()
    await push(alert.workspace_id, "alert.updated", alert)
    return to_alert_out(alert)


@router.post("/alerts/{alert_id}/release")
async def release_alert(
    alert_id: AlertId,
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> Alert:
    """Gives an alert back. In Progress goes to New. A taken escalation goes back to waiting."""
    check_trial_active(user)
    alert = load_own_alert(db, user, alert_id, lock=True)
    check_open(alert)
    check_not_waiting_for_review(alert, user)
    check_assigned_to_me(alert, user)
    if alert.status == AlertStatus.escalated.value:
        log_event(db, alert, user, "Released back to the escalated queue", None)
    else:
        alert.status = AlertStatus.new.value
        log_event(db, alert, user, "Released", None)
    set_assignee(alert, None)
    db.commit()
    await push(alert.workspace_id, "alert.updated", alert)
    return to_alert_out(alert)


@router.post("/alerts/{alert_id}/notes", status_code=status.HTTP_201_CREATED)
def add_note(
    alert_id: AlertId,
    body: NoteRequest,
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> AlertHistoryItem:
    """A note on an open alert. It joins the Activity log and cannot be edited or deleted."""
    check_trial_active(user)
    alert = load_own_alert(db, user, alert_id)
    check_open(alert)
    event = models.AlertEvent(alert_id=alert.id, user_id=user.id, action="Note added", note=body.note)
    db.add(event)
    db.commit()
    db.refresh(event)
    return AlertHistoryItem(
        at=event.at, user=UserRef(id=user.id, name=user.name), action=event.action, note=event.note
    )


@router.post("/alerts/{alert_id}/close")
async def close_alert(
    alert_id: AlertId,
    body: CloseRequest,
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> Alert:
    check_trial_active(user)
    alert = load_own_alert(db, user, alert_id, lock=True)
    check_open(alert)
    check_not_waiting_for_review(alert, user)
    check_assigned_to_me(alert, user)
    alert.status = AlertStatus.closed.value
    # The label is what the model is retrained on later (UC-ML-14).
    alert.disposition = body.disposition.value
    alert.disposition_reason = body.reason.strip()
    alert.closed_at = datetime.now(UTC)
    alert.closed_by_id = user.id
    log_event(db, alert, user, f"Closed as {alert.disposition}", alert.disposition_reason)
    db.commit()
    await push(alert.workspace_id, "alert.updated", alert)
    return to_alert_out(alert)


@router.post("/alerts/{alert_id}/escalate")
async def escalate_alert(
    alert_id: AlertId,
    body: EscalateRequest,
    user: models.User = Depends(can_triage),
    db: Session = Depends(get_db),
) -> Alert:
    """One click for the analyst: assigns the alert to them if needed, then escalates it.

    After that nobody is assigned, so it waits in the escalated queue for any reviewer.
    """
    check_trial_active(user)
    alert = load_own_alert(db, user, alert_id, lock=True)
    check_open(alert)
    if alert.status == AlertStatus.escalated.value:
        raise HTTPException(status.HTTP_409_CONFLICT, "This alert is already escalated")
    if user.role in TAKE_OVER_ROLES:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "You review escalated alerts, so close this one yourself"
        )
    if alert.assigned_to_id is None:
        log_event(db, alert, user, "Assigned to self", None)
    else:
        check_assigned_to_me(alert, user)
    alert.status = AlertStatus.escalated.value
    set_assignee(alert, None)
    log_event(db, alert, user, ESCALATED_ACTION, body.reason.strip())
    db.commit()
    await push(alert.workspace_id, "alert.updated", alert)
    return to_alert_out(alert)


@router.get("/me/triage-history")
def triage_history(
    page: int = Query(1, ge=1, le=100_000),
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
