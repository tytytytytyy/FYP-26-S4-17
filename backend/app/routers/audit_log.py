"""Admin portal: read the audit log (UC-AD-14) and filter it (UC-AD-15).

The log is written by app/audit.py wherever something important changes. Admins only read it;
nobody can edit or delete a line.
"""

from datetime import UTC, date, datetime, time, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.models import AuditEntry, User
from app.routers.auth import as_utc
from app.schemas import AuditLogEntry, Page, Role, UserContact
from app.security import require_role

router = APIRouter(prefix="/api/admin", tags=["admin"])

is_admin = require_role(Role.admin)


def to_entry(entry: AuditEntry, user: User | None) -> AuditLogEntry:
    return AuditLogEntry(
        id=entry.id,
        at=as_utc(entry.at),
        user=UserContact(id=user.id, name=user.name, email=user.email) if user else None,
        # The user's role now. The log has no role column yet, so a later role change shows here.
        role=user.role if user else None,
        action=entry.action,
        target=entry.target,
        detail=entry.detail,
    )


@router.get("/audit-log")
def view_audit_log(
    user: str | None = Query(None, max_length=254, description="Part of a name or an email"),
    action: str | None = Query(None, max_length=100, description="Part of the action"),
    from_: date | None = Query(None, alias="from", description="First day, included"),
    to: date | None = Query(None, description="Last day, included"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    admin: User = Depends(is_admin),
    db: Session = Depends(get_db),
) -> Page[AuditLogEntry]:
    """Newest first, 50 a page. Every filter is optional."""
    if from_ and to and from_ > to:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "The From date must be on or before the To date"
        )

    query = select(AuditEntry, User).outerjoin(User, AuditEntry.user_id == User.id)
    if user and user.strip():
        term = f"%{user.strip()}%"
        query = query.where(or_(User.name.ilike(term), User.email.ilike(term)))
    if action and action.strip():
        query = query.where(AuditEntry.action.ilike(f"%{action.strip()}%"))
    if from_:
        query = query.where(AuditEntry.at >= datetime.combine(from_, time(), UTC))
    if to:
        query = query.where(AuditEntry.at < datetime.combine(to + timedelta(days=1), time(), UTC))

    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.execute(
        query.order_by(AuditEntry.at.desc(), AuditEntry.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    items = [to_entry(entry, author) for entry, author in rows]

    # UC-AD-14 step 2: opening the log is itself logged. Only page 1, so paging through the
    # results (or an export, which pages 200 at a time) adds one line, not one per page.
    if page == 1:
        audit.record(db, admin, "Audit log viewed")
        db.commit()
    return Page(items=items, total=total)