"""Team page: the Owner or a SOC Manager invites people to their workspace (UC-PU-06).

An invite works like a staff invite: the new member gets a 24-hour link to the Reset Password page,
sets their own password there, and that also verifies their email. Until Brevo is set up, the link is
printed in the backend terminal (email_sender.py). Removing members and changing roles (UC-PU-07) come next.
"""

import secrets
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.email_sender import send_member_invite_email
from app.models import AuditEntry, AuthToken, User
from app.routers.auth import as_utc, new_token
from app.schemas import MemberInvite, MemberStatus, Page, Role, TeamMember
from app.security import hash_password, require_role

router = APIRouter(prefix="/api/team", tags=["team"])

# The SOC Manager has the same invite powers as the Owner, except giving the SOC Manager role:
# only the Owner can make someone a SOC Manager (formats.md section 5).
can_manage = require_role(Role.owner, Role.soc_manager)

INVITE_HOURS = 24
# The trial allows five people, the Owner and waiting invites included, so a pile of invites
# cannot get round the limit. Cancelling an invite frees its place.
TRIAL_MEMBER_LIMIT = 5
ROLE_ORDER = ["owner", "soc_manager", "senior_analyst", "analyst", "it_admin"]


def latest_invite(db: Session, user: User) -> AuthToken | None:
    return db.scalar(
        select(AuthToken)
        .where(AuthToken.user_id == user.id, AuthToken.purpose == "reset")
        .order_by(AuthToken.expires_at.desc())
    )


def to_member(db: Session, user: User) -> TeamMember:
    expires_at = None
    if user.is_suspended:
        member_status = MemberStatus.suspended
    elif user.email_verified:
        member_status = MemberStatus.active
    else:
        token = latest_invite(db, user)
        live = token and token.used_at is None and as_utc(token.expires_at) > datetime.now(UTC)
        member_status = MemberStatus.invited if live else MemberStatus.invite_expired
        expires_at = as_utc(token.expires_at) if live else None
    return TeamMember(
        id=user.id,
        name=user.name,
        email=user.email,
        role=user.role,
        status=member_status,
        joined_at=as_utc(user.created_at),
        invite_expires_at=expires_at,
    )


def check_can_invite(user: User) -> None:
    """Same rule as sensors and rules: an expired trial is read-only."""
    ws = user.workspace
    trial_over = (
        ws.plan == "trial" and ws.trial_ends_at and as_utc(ws.trial_ends_at) < datetime.now(UTC)
    )
    if ws.plan == "read_only" or trial_over:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Your trial has ended. Subscribe to a plan to invite members"
        )


def check_can_give_role(user: User, role: str) -> None:
    if role == Role.soc_manager.value and user.role != Role.owner.value:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the Owner can invite a SOC Manager")


def get_waiting_invite(db: Session, user: User, member_id: int) -> User:
    member = db.get(User, member_id)
    # Someone in another workspace gets the same 404, so ids from other customers are not revealed.
    if member is None or member.workspace_id != user.workspace_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Member not found")
    if member.email_verified:
        raise HTTPException(status.HTTP_409_CONFLICT, "This member has already accepted the invite")
    check_can_give_role(user, member.role)
    return member


def send_invite(db: Session, member: User) -> str:
    """Ends any earlier link for this member, so only the newest email works."""
    now = datetime.now(UTC)
    db.execute(
        update(AuthToken)
        .where(
            AuthToken.user_id == member.id,
            AuthToken.purpose == "reset",
            AuthToken.used_at.is_(None),
        )
        .values(used_at=now)
    )
    return new_token(db, member, "reset", INVITE_HOURS)


@router.get("/members")
def list_members(user: User = Depends(can_manage), db: Session = Depends(get_db)) -> Page[TeamMember]:
    members = db.scalars(select(User).where(User.workspace_id == user.workspace_id)).all()
    members = sorted(members, key=lambda m: (ROLE_ORDER.index(m.role), m.created_at))
    return Page(items=[to_member(db, m) for m in members], total=len(members))


@router.post("/invites", status_code=status.HTTP_201_CREATED)
def invite_member(
    body: MemberInvite, user: User = Depends(can_manage), db: Session = Depends(get_db)
) -> TeamMember:
    check_can_invite(user)
    check_can_give_role(user, body.role.value)
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "An account with this email already exists")
    ws = user.workspace
    if ws.plan == "trial":
        count = db.scalar(
            select(func.count()).select_from(User).where(User.workspace_id == ws.id)
        )
        if count >= TRIAL_MEMBER_LIMIT:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"The trial allows {TRIAL_MEMBER_LIMIT} members, including you and waiting invites. "
                "Cancel an invite or subscribe to add more",
            )

    # Nobody knows this password. The member sets their own through the link.
    member = User(
        workspace_id=ws.id,
        name=body.name,
        email=email,
        password_hash=hash_password(secrets.token_urlsafe(32)),
        role=body.role.value,
        email_verified=False,
    )
    db.add(member)
    db.flush()  # gives the member an id before we create the token
    raw = send_invite(db, member)
    audit.record(db, user, "Member invited", f"User {member.id}", f"{email} as {member.role}")
    db.commit()
    send_member_invite_email(email, ws.name, raw)
    return to_member(db, member)


@router.post("/invites/{user_id}/resend")
def resend_invite(
    user_id: int, user: User = Depends(can_manage), db: Session = Depends(get_db)
) -> TeamMember:
    check_can_invite(user)
    member = get_waiting_invite(db, user, user_id)
    raw = send_invite(db, member)
    audit.record(db, user, "Invite resent", f"User {member.id}", member.email)
    db.commit()
    send_member_invite_email(member.email, user.workspace.name, raw)
    return to_member(db, member)


@router.delete("/invites/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def cancel_invite(
    user_id: int, user: User = Depends(can_manage), db: Session = Depends(get_db)
) -> Response:
    """Removes an invite that was never accepted, for example a typo in the email.

    The account was never used, so it is deleted and its email is free again. Audit lines about it
    (like failed logins) are kept, with the user left empty and the target still naming the account.
    """
    member = get_waiting_invite(db, user, user_id)
    email = member.email
    db.execute(update(AuditEntry).where(AuditEntry.user_id == member.id).values(user_id=None))
    db.execute(delete(AuthToken).where(AuthToken.user_id == member.id))
    db.execute(delete(User).where(User.id == member.id))
    audit.record(db, user, "Invite cancelled", f"User {user_id}", email)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)