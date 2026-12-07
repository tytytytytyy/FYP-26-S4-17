"""Alert threshold of a workspace (UC-SU-44): how confident the model must be to raise an alert.

The value is Workspace.min_confidence, which alerting.py passes to the scorer for each workspace.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.models import User
from app.routers.rules import CUSTOMER_ROLES, MANAGER_ROLES, check_workspace_active
from app.schemas import Thresholds, ThresholdSettings
from app.security import require_role
from app.thresholds import Range, get_range

router = APIRouter(prefix="/api/settings/thresholds", tags=["thresholds"])

can_view = require_role(*CUSTOMER_ROLES)
can_change = require_role(*MANAGER_ROLES)


def to_out(user: User, allowed: Range) -> ThresholdSettings:
    return ThresholdSettings(
        min_confidence=user.workspace.min_confidence,
        allowed_min=allowed.min_confidence,
        allowed_max=allowed.max_confidence,
        default=allowed.default_confidence,
    )


def save(db: Session, user: User, value: float, action: str) -> None:
    old = user.workspace.min_confidence
    user.workspace.min_confidence = value
    audit.record(db, user, action, "Alert threshold", f"{old:.2f} -> {value:.2f}")
    db.commit()


@router.get("")
def get_thresholds(user: User = Depends(can_view), db: Session = Depends(get_db)) -> ThresholdSettings:
    """Any workspace member can see the threshold; only the owner and SOC Manager can change it."""
    return to_out(user, get_range(db))


@router.put("")
def set_thresholds(
    body: Thresholds, user: User = Depends(can_change), db: Session = Depends(get_db)
) -> ThresholdSettings:
    check_workspace_active(user)
    allowed = get_range(db)
    value = round(body.min_confidence, 2)
    if not allowed.min_confidence <= value <= allowed.max_confidence:
        # UC-SU-44 5a: show the allowed range.
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"The threshold must be between {allowed.min_confidence:.2f} and "
            f"{allowed.max_confidence:.2f} (the allowed range).",
        )
    save(db, user, value, "Alert threshold changed")
    return to_out(user, allowed)


@router.post("/reset")
def reset_thresholds(user: User = Depends(can_change), db: Session = Depends(get_db)) -> ThresholdSettings:
    """UC-SU-44 3a: back to the global default set by the ML Engineer."""
    check_workspace_active(user)
    allowed = get_range(db)
    save(db, user, allowed.default_confidence, "Alert threshold reset to default")
    return to_out(user, allowed)
