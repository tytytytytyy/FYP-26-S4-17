"""Model improvement consent (UC-SU-51): whether a workspace shares its labelled alerts for retraining."""

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import ModelImprovementConsent, User, Workspace


def record_choice(db: Session, workspace: Workspace, user: User, share: bool) -> None:
    """Saves the choice and adds a consent row. The caller commits.

    Turning sharing off takes effect at once: retraining only reads labels from workspaces that
    currently share (retraining.DatabaseLabelSource), so this workspace's labels leave the pool.
    """
    workspace.model_improvement_opt_in = share
    db.add(ModelImprovementConsent(workspace_id=workspace.id, user_id=user.id, opted_in=share))


def consented_at(db: Session, workspace: Workspace) -> datetime | None:
    """When sharing was last turned on, or None while it is off."""
    if not workspace.model_improvement_opt_in:
        return None
    return db.scalar(
        select(ModelImprovementConsent.at)
        .where(
            ModelImprovementConsent.workspace_id == workspace.id,
            ModelImprovementConsent.opted_in.is_(True),
        )
        .order_by(ModelImprovementConsent.id.desc())
        .limit(1)
    )
