import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app import audit, mfa
from app.consent import record_choice
from app.db import get_db
from app.email_sender import send_reset_email, send_verify_email
from app.models import AuthToken, User, Workspace
from app.schemas import (
    ForgotPassword,
    LoginRequest,
    LoginResponse,
    LoginStep,
    Me,
    ResetLinkCheck,
    ResetPassword,
    Role,
    TrialSignup,
)
from app.schemas import Workspace as WorkspaceOut
from app.security import (
    create_access_token,
    get_current_user,
    hash_password,
    needs_rehash,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])

TRIAL_DAYS = 14
VERIFY_HOURS = 24
RESET_HOURS = 0.25 #15 minutes


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def new_token(db: Session, user: User, purpose: str, hours: float) -> str:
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


def end_reset_links(db: Session, user: User) -> None:
    """Ends every reset link this user has not used yet, so an older email can't be used.
    Team and staff invites are reset links too, so this ends a waiting invite as well."""
    db.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == user.id,
            AuthToken.purpose == "reset",
            AuthToken.used_at.is_(None),
        )
        .values(used_at=datetime.now(UTC))
    )


def to_me(user: User) -> Me:
    ws = user.workspace
    workspace = (
        WorkspaceOut(id=ws.id, name=ws.name, plan=ws.plan, trial_ends_at=ws.trial_ends_at)
        if ws
        else None
    )
    return Me(
        id=user.id,
        name=user.name,
        email=user.email,
        role=user.role,
        created_at=as_utc(user.created_at),
        workspace=workspace
        )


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
    if body.share_for_model_improvement:
        record_choice(db, workspace, user, True)
    raw = new_token(db, user, "verify", VERIFY_HOURS)
    db.commit()

    send_verify_email(email, raw)
    return to_me(user)

# Checked against when the email is unknown, so a wrong email takes as long as a wrong password
# and the login page cannot be used to find out which emails have accounts.
DUMMY_HASH = hash_password("not-a-real-password")
LOCK_AFTER = 5
LOCK_MINUTES = 15


def as_utc(dt: datetime | None) -> datetime | None:
    """Treats a time without a timezone as UTC (SQLite in tests drops the timezone)."""
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


@router.get("/verify")
def verify_email(token: str, db: Session = Depends(get_db)) -> dict:
    record = db.scalar(
        select(AuthToken).where(
            AuthToken.token_hash == hash_token(token), AuthToken.purpose == "verify"
        )
    )
    now = datetime.now(UTC)
    if record is None or record.used_at is not None or as_utc(record.expires_at) < now:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This link is invalid or has expired")
    user = db.get(User, record.user_id)
    user.email_verified = True
    record.used_at = now
    db.commit()
    return {"status": "verified"}


def check_not_locked(user: User) -> None:
    locked_until = as_utc(user.locked_until)
    if locked_until and locked_until > datetime.now(UTC):
        raise HTTPException(status.HTTP_423_LOCKED, "Too many failed attempts. Try again later")


def record_failure(db: Session, user: User, detail: str) -> None:
    """Counts a wrong password or MFA code. The 5th in a row locks the account."""
    user.failed_logins += 1
    if user.failed_logins >= LOCK_AFTER:
        user.locked_until = datetime.now(UTC) + timedelta(minutes=LOCK_MINUTES)
        user.failed_logins = 0
        audit.record(db, user, "Account locked", f"User {user.id}", "5 failed logins in a row")
    else:
        audit.record(db, user, "Login failed", f"User {user.id}", detail)
    db.commit()


def finish_login(db: Session, user: User) -> LoginResponse:
    """Every step passed: clear the failed tries and hand out the login token."""
    user.failed_logins = 0
    user.locked_until = None
    audit.record(db, user, "Logged in", f"User {user.id}")
    db.commit()
    return LoginResponse(access_token=create_access_token(user), role=user.role)


@router.post("/login")
def login(body: LoginRequest, db: Session = Depends(get_db)) -> LoginStep:
    bad_login = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if user is None:
        verify_password(body.password, DUMMY_HASH)
        raise bad_login

    check_not_locked(user)
    if not verify_password(body.password, user.password_hash):
        record_failure(db, user, "Wrong password")
        raise bad_login

    if not user.email_verified:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Please verify your email first")
    if user.is_suspended:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account suspended")

    if needs_rehash(user.password_hash):
        # Only possible now, while we have the plain password: upgrade an older hash.
        user.password_hash = hash_password(body.password)

    if mfa.is_on(user) or mfa.is_required(user):
        # Not logged in yet. The failed tries are not cleared here, or someone with the password
        # could log in again after every 4 wrong codes and never be locked out.
        db.commit()
        return LoginStep(
            next_step="mfa_code" if mfa.is_on(user) else "mfa_setup",
            mfa_token=mfa.create_login_step(user),
        )
    done = finish_login(db, user)
    return LoginStep(access_token=done.access_token, role=done.role)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> None:
    user.token_version += 1
    audit.record(db, user, "Logged out", f"User {user.id}")
    db.commit()

@router.post("/forgot-password", status_code=status.HTTP_202_ACCEPTED)
def forgot_password(body: ForgotPassword, db: Session = Depends(get_db)) -> dict:
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if user is not None:
        end_reset_links(db, user)  # only the newest email works
        raw = new_token(db, user, "reset", RESET_HOURS)
        db.commit()
        send_reset_email(user.email, raw)
    # Same reply either way, so nobody can use this to check which emails have accounts.
    return {"status": "If that email has an account, a reset link has been sent"}


def find_reset_link(db: Session, token: str) -> AuthToken:
    """The reset (or invite) link for this token, or 400 if it is unknown, used, ended or expired."""
    record = db.scalar(
        select(AuthToken).where(AuthToken.token_hash == hash_token(token), AuthToken.purpose == "reset")
    )
    if record is None or record.used_at is not None or as_utc(record.expires_at) < datetime.now(UTC):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This link is invalid or has expired")
    return record


@router.post("/reset-password/check")
def check_reset_link(body: ResetLinkCheck, db: Session = Depends(get_db)) -> dict:
    """The Reset Password page calls this as soon as it opens, so an old link shows the
    expired page straight away. It changes nothing. The token is sent in the body, not the
    address, so it does not end up in server logs."""
    find_reset_link(db, body.token)
    return {"status": "valid"}


@router.post("/reset-password")
def reset_password(body: ResetPassword, db: Session = Depends(get_db)) -> dict:
    record = find_reset_link(db, body.token)
    now = datetime.now(UTC)
    user = db.get(User, record.user_id)
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1  # logs out every device that was using the old password
    user.failed_logins = 0
    user.locked_until = None
    user.email_verified = True  # they opened a link sent to this email, so it's theirs
    record.used_at = now
    audit.record(db, user, "Password reset", f"User {user.id}", "Through the emailed link")
    db.commit()
    return {"status": "password_reset"}