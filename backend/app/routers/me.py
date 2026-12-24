"""The logged-in user's own profile: view it, change the name, change the password (SU/AD/ML-04 to 06)."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.email_sender import send_password_changed_email
from app.models import User
from app.routers.auth import end_reset_links, to_me
from app.schemas import ChangePassword, LoginResponse, Me, MeUpdate
from app.security import create_access_token, get_current_user, hash_password, verify_password

router = APIRouter(prefix="/api/me", tags=["me"])


@router.get("")
def get_me(user: User = Depends(get_current_user)) -> Me:
    return to_me(user)


@router.patch("")
def update_me(
    body: MeUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> Me:
    old = user.name
    user.name = body.name.strip()
    if user.name != old:
        audit.record(db, user, "Profile updated", f"User {user.id}", f"Name: {old} -> {user.name}")
    db.commit()
    return to_me(user)


@router.post("/password")
def change_password(
    body: ChangePassword, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> LoginResponse:
    # 400, not 401: the frontend logs the user out on any 401.
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Incorrect current password")
    if body.new_password == body.current_password:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "New password must be different")
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1  # signs out every other device
    end_reset_links(db, user)  # a reset link asked for earlier could undo this change
    audit.record(db, user, "Password changed", f"User {user.id}")
    db.commit()
    send_password_changed_email(user.email)
    # A fresh token, so this device stays logged in.
    return LoginResponse(access_token=create_access_token(user), role=user.role)


@router.post("/refresh")
def refresh_token(user: User = Depends(get_current_user)) -> LoginResponse:
    """Swaps a still-valid token for a fresh 30-minute one (NFR-S3: log out after 30 minutes
    without activity). The frontend calls this in the background while the user is active.
    Expired, logged-out, reset and suspended tokens are refused by get_current_user."""
    return LoginResponse(access_token=create_access_token(user), role=user.role)