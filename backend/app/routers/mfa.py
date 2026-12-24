"""Two-step login (MFA): the second login step, and managing it from the Profile page."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit, mfa
from app.db import get_db
from app.models import MfaBackupCode, User
from app.routers.auth import check_not_locked, finish_login, record_failure
from app.schemas import (
    LoginResponse,
    MfaBackupCodes,
    MfaCode,
    MfaConfirm,
    MfaEnabled,
    MfaLoginCode,
    MfaLoginStep,
    MfaSetup,
    MfaStatus,
)
from app.security import get_current_user, verify_password

router = APIRouter(prefix="/api", tags=["mfa"])

# 400, not 401, for wrong codes and passwords: the frontend logs the user out on any 401.
WRONG_CODE = "The code is expired or invalid. Please try again."


def user_at_login_step(db: Session, token: str) -> User:
    user = mfa.user_from_login_step(db, token)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "This login has expired. Log in again")
    check_not_locked(user)
    return user


def check_code(db: Session, user: User, code: str) -> None:
    """Uses up a code, or counts a failed try: 5 in a row lock the account for 15 minutes."""
    used = mfa.use_code(db, user, code)
    if used is None:
        record_failure(db, user, "Wrong MFA code")
        raise HTTPException(status.HTTP_400_BAD_REQUEST, WRONG_CODE)
    if used == "backup":
        audit.record(db, user, "MFA backup code used", f"User {user.id}")


def confirm_it_is_them(db: Session, user: User, body: MfaConfirm) -> None:
    """Changing MFA needs the password, and a code too if MFA is already on. Without this,
    someone at an unlocked computer could turn it off or move it to their own phone."""
    check_not_locked(user)
    if not verify_password(body.password, user.password_hash):
        record_failure(db, user, "Wrong password")
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Incorrect password")
    if mfa.is_on(user):
        check_code(db, user, body.code or "")
    user.failed_logins = 0


# ---------- While logging in (no login token yet) ----------


@router.post("/auth/mfa/verify")
def verify_code(body: MfaLoginCode, db: Session = Depends(get_db)) -> LoginResponse:
    """The second step of a login, for a user with MFA on."""
    user = user_at_login_step(db, body.mfa_token)
    check_code(db, user, body.code)
    return finish_login(db, user)


@router.post("/auth/mfa/setup")
def setup_at_login(body: MfaLoginStep, db: Session = Depends(get_db)) -> MfaSetup:
    """The QR code for someone whose role requires MFA and who has not set it up yet."""
    user = user_at_login_step(db, body.mfa_token)
    check_still_off(user)
    secret, url = mfa.start_setup(user)
    db.commit()
    return MfaSetup(secret=secret, otpauth_url=url)


@router.post("/auth/mfa/enable")
def enable_at_login(body: MfaLoginCode, db: Session = Depends(get_db)) -> MfaEnabled:
    """Checks the first code, turns MFA on and finishes the login."""
    user = user_at_login_step(db, body.mfa_token)
    check_still_off(user)
    codes = turn_on(db, user, body.code)
    login = finish_login(db, user)
    return MfaEnabled(access_token=login.access_token, role=login.role, backup_codes=codes)


def check_still_off(user: User) -> None:
    # Otherwise knowing the password alone would be enough to move MFA to another phone.
    if mfa.is_on(user):
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA is already on. Log in again")


def turn_on(db: Session, user: User, code: str) -> list[str]:
    codes = mfa.finish_setup(db, user, code)
    if codes is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, WRONG_CODE)
    audit.record(db, user, "MFA turned on", f"User {user.id}")
    return codes


# ---------- From the Profile page (logged in) ----------


@router.get("/me/mfa")
def my_mfa(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> MfaStatus:
    left = db.scalar(
        select(func.count())
        .select_from(MfaBackupCode)
        .where(MfaBackupCode.user_id == user.id, MfaBackupCode.used_at.is_(None))
    )
    return MfaStatus(enabled=mfa.is_on(user), required=mfa.is_required(user), backup_codes_left=left)


@router.post("/me/mfa/setup")
def setup_mine(
    body: MfaConfirm, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> MfaSetup:
    """Starts MFA, or moves it to a new phone. The old phone works until the new one is confirmed."""
    confirm_it_is_them(db, user, body)
    secret, url = mfa.start_setup(user)
    db.commit()
    return MfaSetup(secret=secret, otpauth_url=url)


@router.post("/me/mfa/enable")
def enable_mine(
    body: MfaCode, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> MfaBackupCodes:
    codes = turn_on(db, user, body.code)
    db.commit()
    return MfaBackupCodes(backup_codes=codes)


@router.post("/me/mfa/disable")
def disable_mine(
    body: MfaConfirm, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> MfaStatus:
    if mfa.is_required(user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Your role must use MFA")
    confirm_it_is_them(db, user, body)
    mfa.turn_off(db, user)
    audit.record(db, user, "MFA turned off", f"User {user.id}")
    db.commit()
    return MfaStatus(enabled=False, required=False, backup_codes_left=0)


@router.post("/me/mfa/backup-codes")
def replace_backup_codes(
    body: MfaConfirm, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> MfaBackupCodes:
    """Makes 8 new backup codes. The old ones stop working."""
    if not mfa.is_on(user):
        raise HTTPException(status.HTTP_409_CONFLICT, "Turn on MFA first")
    confirm_it_is_them(db, user, body)
    codes = mfa.new_backup_codes(db, user)
    audit.record(db, user, "New MFA backup codes made", f"User {user.id}")
    db.commit()
    return MfaBackupCodes(backup_codes=codes)
