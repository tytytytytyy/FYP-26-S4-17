"""Admin portal: find, view, create, re-role, suspend and unsuspend accounts (UC-AD-07 to 12).

Deleting accounts (UC-AD-13) needs ownership transfer and pseudonymising, so it is a later sprint.
"""

import secrets

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app import audit, mfa
from app.db import get_db
from app.email_sender import send_staff_invite_email
from app.models import Alert, AlertEvent, User
from app.routers.auth import as_utc, new_token
from app.schemas import (
    AccountStatus,
    AdminUser,
    AlertStatus,
    Page,
    Role,
    RoleChange,
    StaffCreate,
    StaffRole,
    SuspendRequest,
)
from app.security import hash_password, require_role, verify_password

router = APIRouter(prefix="/api/admin", tags=["admin"])

is_admin = require_role(Role.admin)

STAFF_ROLES = {r.value for r in StaffRole}
CUSTOMER_ROLES = {r.value for r in Role} - STAFF_ROLES
INVITE_HOURS = 24


def to_admin_user(user: User) -> AdminUser:
    ws = user.workspace
    if user.is_suspended:
        account_status = AccountStatus.suspended
    elif not user.email_verified:
        account_status = AccountStatus.unverified
    else:
        account_status = AccountStatus.active
    return AdminUser(
        id=user.id,
        name=user.name,
        email=user.email,
        role=user.role,
        company=ws.name if ws else None,
        plan=ws.plan if ws else None,
        status=account_status,
        email_verified=user.email_verified,
        mfa_enabled=mfa.is_on(user),
        created_at=as_utc(user.created_at),
    )


def check_admin_password(admin: User, password: str) -> None:
    # 400, not 401: the frontend logs the user out on any 401.
    if not verify_password(password, admin.password_hash):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Incorrect password")


def get_user_or_404(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    return user


def is_last_active_admin(db: Session, user: User) -> bool:
    if user.role != Role.admin.value or user.is_suspended:
        return False
    others = db.scalar(
        select(func.count())
        .select_from(User)
        .where(User.role == Role.admin.value, User.is_suspended.is_(False), User.id != user.id)
    )
    return others == 0


@router.get("/users")
def search_users(
    q: str | None = Query(
        None, max_length=254, description="User ID, part of a name or part of an email"
    ),
    role: str | None = Query(None, pattern="^(customer|ml_engineer|admin)$"),
    status_: AccountStatus | None = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    admin: User = Depends(is_admin),
    db: Session = Depends(get_db),
) -> Page[AdminUser]:
    query = select(User)
    if q and q.strip():
        term = q.strip()
        matches = [User.name.ilike(f"%{term}%"), User.email.ilike(f"%{term}%")]
        if term.isdigit():
            matches.append(User.id == int(term))
        query = query.where(or_(*matches))
    if role == "customer":
        query = query.where(User.role.in_(CUSTOMER_ROLES))
    elif role:
        query = query.where(User.role == role)
    if status_ is AccountStatus.suspended:
        query = query.where(User.is_suspended.is_(True))
    elif status_ is AccountStatus.unverified:
        query = query.where(User.is_suspended.is_(False), User.email_verified.is_(False))
    elif status_ is AccountStatus.active:
        query = query.where(User.is_suspended.is_(False), User.email_verified.is_(True))

    total = db.scalar(select(func.count()).select_from(query.subquery()))
    users = db.scalars(
        query.options(selectinload(User.workspace))
        .order_by(User.id)
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()
    return Page(items=[to_admin_user(u) for u in users], total=total)


@router.get("/users/{user_id}")
def view_user(
    user_id: int, admin: User = Depends(is_admin), db: Session = Depends(get_db)
) -> AdminUser:
    return to_admin_user(get_user_or_404(db, user_id))


@router.post("/staff", status_code=status.HTTP_201_CREATED)
def create_staff(
    body: StaffCreate, admin: User = Depends(is_admin), db: Session = Depends(get_db)
) -> AdminUser:
    check_admin_password(admin, body.admin_password)
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists")

    # Nobody knows this password. The new staff member sets their own through the emailed link.
    user = User(
        name=body.name,
        email=email,
        password_hash=hash_password(secrets.token_urlsafe(32)),
        role=body.role.value,
        email_verified=False,
    )
    db.add(user)
    db.flush()  # gives the user an id before we create the token
    # A "reset" token, so the existing Reset Password page sets the password and verifies the email.
    raw = new_token(db, user, "reset", INVITE_HOURS)
    audit.record(db, admin, "Staff account created", f"User {user.id}", f"{email} as {user.role}")
    db.commit()
    send_staff_invite_email(email, raw)
    return to_admin_user(user)


@router.patch("/users/{user_id}/role")
def change_staff_role(
    user_id: int, body: RoleChange, admin: User = Depends(is_admin), db: Session = Depends(get_db)
) -> AdminUser:
    user = get_user_or_404(db, user_id)
    if user.id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "You cannot change your own role")
    if user.role not in STAFF_ROLES:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Only staff roles can be changed here")
    if user.is_suspended:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "Unsuspend the account before changing its role"
        )
    if user.role == body.role.value:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The account already has this role")
    if is_last_active_admin(db, user):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "You cannot remove the last active Admin")
    check_admin_password(admin, body.admin_password)

    old_role = user.role
    user.role = body.role.value
    user.token_version += 1  # ends their sessions, so the new role applies at once
    audit.record(db, admin, "Staff role changed", f"User {user.id}", f"{old_role} -> {user.role}")
    db.commit()
    return to_admin_user(user)


@router.post("/users/{user_id}/suspend")
def suspend_user(
    user_id: int,
    body: SuspendRequest,
    admin: User = Depends(is_admin),
    db: Session = Depends(get_db),
) -> AdminUser:
    user = get_user_or_404(db, user_id)
    if user.id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "You cannot suspend your own account")
    if user.is_suspended:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The account is already suspended")
    if is_last_active_admin(db, user):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "You cannot suspend the last active Admin")
    check_admin_password(admin, body.admin_password)

    user.is_suspended = True
    user.token_version += 1  # ends every session straight away
    # Their open alerts are handed on (UC-AD-11), and the Activity log says the System did it.
    # In Progress alerts escalate so a reviewer picks them up. A taken escalation goes back to
    # waiting. Nothing stays assigned to a suspended user.
    held = db.scalars(
        select(Alert).where(Alert.assigned_to_id == user.id, Alert.status != AlertStatus.closed.value)
    ).all()
    for alert in held:
        alert.assigned_to_id = None
        if alert.status == AlertStatus.in_progress.value:
            alert.status = AlertStatus.escalated.value
            action = f"Escalated: {user.name} was suspended"
        elif alert.status == AlertStatus.escalated.value:
            action = f"Back to the escalated queue: {user.name} was suspended"
        else:
            action = f"Unassigned: {user.name} was suspended"
        db.add(AlertEvent(alert_id=alert.id, action=action))
    audit.record(db, admin, "Account suspended", f"User {user.id}", body.reason)
    db.commit()
    return to_admin_user(user)


@router.post("/users/{user_id}/unsuspend")
def unsuspend_user(
    user_id: int,
    body: SuspendRequest,
    admin: User = Depends(is_admin),
    db: Session = Depends(get_db),
) -> AdminUser:
    user = get_user_or_404(db, user_id)
    if not user.is_suspended:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "The account is not suspended")
    check_admin_password(admin, body.admin_password)

    user.is_suspended = False
    user.failed_logins = 0
    user.locked_until = None
    audit.record(db, admin, "Account unsuspended", f"User {user.id}", body.reason)
    db.commit()
    return to_admin_user(user)


@router.post("/users/{user_id}/mfa/reset")
def reset_mfa(
    user_id: int,
    body: SuspendRequest,
    admin: User = Depends(is_admin),
    db: Session = Depends(get_db),
) -> AdminUser:
    """For someone who lost their phone and their backup codes. Check it is really them first."""
    user = get_user_or_404(db, user_id)
    if user.id == admin.id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Change your own MFA on your Profile page")
    if not mfa.is_on(user):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "This account does not have MFA on")
    check_admin_password(admin, body.admin_password)

    mfa.turn_off(db, user)
    user.token_version += 1  # ends every session, in case someone else has the phone
    audit.record(db, admin, "MFA reset", f"User {user.id}", body.reason)
    db.commit()
    return to_admin_user(user)
