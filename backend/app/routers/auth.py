import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.email_sender import send_verify_email
from app.models import AuthToken, User, Workspace
from app.schemas import Me, Role, TrialSignup
from app.schemas import Workspace as WorkspaceOut
from app.security import hash_password

router = APIRouter(prefix="/api/auth", tags=["auth"])

TRIAL_DAYS = 14
VERIFY_HOURS = 24


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_token(db: Session, user: User, purpose: str, hours: int) -> str:
    """Saves a one-time token (hashed) and returns the raw token to email to the user."""
    raw = secrets.token_urlsafe(32)
    db.add(
        AuthToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            purpose=purpose,
            expires_at=datetime.now(UTC) + timedelta(hours=hours),
        )
    )
    return raw


def to_me(user: User) -> Me:
    ws = user.workspace
    workspace = (
        WorkspaceOut(id=ws.id, name=ws.name, plan=ws.plan, trial_ends_at=ws.trial_ends_at)
        if ws
        else None
    )
    return Me(id=user.id, name=user.name, email=user.email, role=user.role, workspace=workspace)


@router.post("/trial", status_code=status.HTTP_201_CREATED)
def start_trial(body: TrialSignup, db: Session = Depends(get_db)) -> Me:
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists")

    workspace = Workspace(
        name=body.company,
        plan="trial",
        trial_ends_at=datetime.now(UTC) + timedelta(days=TRIAL_DAYS),
    )
    user = User(
        workspace=workspace,
        name=body.name,
        email=email,
        password_hash=hash_password(body.password),
        role=Role.owner.value,
    )
    db.add_all([workspace, user])
    db.flush()  # gives the user an id before we create the token
    raw = new_token(db, user, "verify", VERIFY_HOURS)
    db.commit()

    send_verify_email(email, raw)
    return to_me(user)