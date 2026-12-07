"""Writes lines to the audit log. The caller commits, so the log line and the change save together."""

from sqlalchemy.orm import Session

from app.models import AuditEntry, User


def record(db: Session, user: User, action: str, detail: str | None = None) -> None:
    db.add(AuditEntry(workspace_id=user.workspace_id, user_id=user.id, action=action, detail=detail))
