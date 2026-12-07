"""Customers send feedback about Vigil (UC-SU-22); Vigil admins read it (UC-AD-18)."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app import models
from app.db import get_db
from app.schemas import (
    FeedbackCategory,
    FeedbackCreate,
    FeedbackEntry,
    FeedbackSender,
    FeedbackStatus,
    Page,
    Role,
)
from app.security import require_role

router = APIRouter(prefix="/api", tags=["feedback"])

# Every customer role can send feedback. Vigil staff (admin, ml_engineer) cannot.
can_send = require_role(Role.owner, Role.soc_manager, Role.senior_analyst, Role.analyst, Role.it_admin)
admin_only = require_role(Role.admin)


def to_entry(f: models.Feedback) -> FeedbackEntry:
    return FeedbackEntry(
        id=f.id,
        category=f.category,
        rating=f.rating,
        comments=f.comments,
        status=f.status,
        created_at=f.created_at,
        sender=FeedbackSender(id=f.user.id, name=f.user.name, email=f.user.email) if f.user else None,
        workspace=f.workspace.name if f.workspace else None,
    )


@router.post("/feedback", status_code=status.HTTP_201_CREATED)
def send_feedback(
    body: FeedbackCreate, user: models.User = Depends(can_send), db: Session = Depends(get_db)
) -> FeedbackEntry:
    entry = models.Feedback(
        user_id=user.id,
        workspace_id=user.workspace_id,
        category=body.category.value,
        rating=body.rating,
        comments=body.comments,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return to_entry(entry)


@router.get("/admin/feedback")
def list_feedback(
    category: FeedbackCategory | None = None,
    rating: int | None = Query(None, ge=1, le=5),
    status_: FeedbackStatus | None = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    _: models.User = Depends(admin_only),
    db: Session = Depends(get_db),
) -> Page[FeedbackEntry]:
    """Newest first, 50 a page by default. Filter by category, rating and status."""
    where = []
    if category:
        where.append(models.Feedback.category == category.value)
    if rating:
        where.append(models.Feedback.rating == rating)
    if status_:
        where.append(models.Feedback.status == status_.value)
    total = db.scalar(select(func.count()).select_from(models.Feedback).where(*where))
    rows = db.scalars(
        select(models.Feedback)
        .options(joinedload(models.Feedback.user), joinedload(models.Feedback.workspace))
        .where(*where)
        .order_by(models.Feedback.created_at.desc(), models.Feedback.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    )
    return Page[FeedbackEntry](items=[to_entry(f) for f in rows], total=total or 0)


@router.post("/admin/feedback/{feedback_id}/review")
def mark_reviewed(
    feedback_id: int, admin: models.User = Depends(admin_only), db: Session = Depends(get_db)
) -> FeedbackEntry:
    entry = db.get(models.Feedback, feedback_id)
    if entry is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Feedback not found")
    if entry.status != FeedbackStatus.reviewed.value:  # marking twice changes nothing
        entry.status = FeedbackStatus.reviewed.value
        entry.reviewed_at = datetime.now(UTC)
        entry.reviewed_by_id = admin.id
        db.commit()
    return to_entry(entry)
