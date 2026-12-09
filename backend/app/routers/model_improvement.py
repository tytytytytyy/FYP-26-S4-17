"""Share Feedback for Model Improvement (UC-SU-51): the Owner opts the workspace in or out."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app import audit
from app.consent import consented_at, record_choice
from app.db import get_db
from app.models import User
from app.routers.auth import as_utc
from app.routers.rules import check_workspace_active
from app.schemas import ModelImprovementSettings, ModelImprovementUpdate, Role
from app.security import require_role

router = APIRouter(prefix="/api/settings/model-improvement", tags=["settings"])

owner_only = require_role(Role.owner)


def to_out(db: Session, user: User) -> ModelImprovementSettings:
    ws = user.workspace
    return ModelImprovementSettings(
        share=ws.model_improvement_opt_in, consented_at=as_utc(consented_at(db, ws))
    )


@router.get("")
def get_setting(user: User = Depends(owner_only), db: Session = Depends(get_db)) -> ModelImprovementSettings:
    return to_out(db, user)


@router.put("")
def set_setting(
    body: ModelImprovementUpdate, user: User = Depends(owner_only), db: Session = Depends(get_db)
) -> ModelImprovementSettings:
    check_workspace_active(user)
    ws = user.workspace
    if body.share == ws.model_improvement_opt_in:
        return to_out(db, user)  # nothing changed, so no consent row or audit line
    if body.share and not body.agreed:
        # Step 6-7: consent must be given before sharing is turned on (7a keeps it off).
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "Agree to share labelled alerts to turn sharing on"
        )
    record_choice(db, ws, user, body.share)
    audit.record(
        db,
        user,
        "Model improvement sharing turned on" if body.share else "Model improvement sharing turned off",
        "Model improvement",
    )
    db.commit()
    return to_out(db, user)
