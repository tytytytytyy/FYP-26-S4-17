"""Two-step login (MFA): 6-digit codes from an authenticator app, and backup codes.

The app and the server share a secret (the QR code). Both turn it and the current time into the
same 6-digit code, which changes every 30 seconds (TOTP, RFC 6238).
"""

import base64
import hashlib
import hmac
import secrets
import time
from datetime import UTC, datetime, timedelta

import jwt
import pyotp
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import delete, or_, update
from sqlalchemy.orm import Session

from app.config import settings
from app.models import MfaBackupCode, User

STEP_SECONDS = 30
BACKUP_CODES = 8
# Letters and digits that are hard to mix up (no 0/O or 1/I/L).
BACKUP_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
LOGIN_STEP_MINUTES = 10  # time to finish the second step after the password
AUDIENCE = "mfa"


def is_on(user: User) -> bool:
    return user.mfa_secret is not None


def is_required(user: User) -> bool:
    return user.role in [r.strip() for r in settings.mfa_required_roles.split(",")]


# ---------- Keeping the secrets safe ----------


def _key(use: str) -> bytes:
    """A separate key for each use, made from JWT_SECRET. If JWT_SECRET changes, everyone's MFA
    must be reset, so keep the same one when moving servers."""
    return hashlib.sha256(f"vigil:{use}:{settings.jwt_secret}".encode()).digest()


def _fernet() -> Fernet:
    return Fernet(base64.urlsafe_b64encode(_key("mfa-secret")))


def _hash_backup_code(code: str) -> str:
    plain = code.replace("-", "").replace(" ", "").upper()
    return hmac.new(_key("mfa-backup"), plain.encode(), hashlib.sha256).hexdigest()


# ---------- Between the password and the code ----------


def create_login_step(user: User) -> str:
    """Proves the password was right. It only works for the MFA step: its audience makes every
    other route refuse it, so it can't be used as a login token."""
    payload = {
        "sub": str(user.id),
        "tv": user.token_version,
        "aud": AUDIENCE,
        "exp": datetime.now(UTC) + timedelta(minutes=LOGIN_STEP_MINUTES),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def user_from_login_step(db: Session, token: str) -> User | None:
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"], audience=AUDIENCE)
    except jwt.PyJWTError:
        return None
    user = db.get(User, int(payload["sub"]))
    if user is None or payload.get("tv") != user.token_version or user.is_suspended:
        return None
    return user


# ---------- Setting up ----------


def start_setup(user: User) -> tuple[str, str]:
    """Makes a new secret and returns it with the address for the QR code. It is not used for
    logging in until finish_setup, so a half-finished setup can't lock anyone out."""
    secret = pyotp.random_base32()
    user.mfa_pending_secret = _fernet().encrypt(secret.encode()).decode()
    return secret, pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="Vigil")


def finish_setup(db: Session, user: User, code: str) -> list[str] | None:
    """Turns MFA on if the code matches the new secret. Returns the backup codes, or None."""
    step = _matching_step(user.mfa_pending_secret, code)
    if step is None:
        return None
    user.mfa_secret = user.mfa_pending_secret
    user.mfa_pending_secret = None
    user.mfa_last_step = step
    return new_backup_codes(db, user)


def new_backup_codes(db: Session, user: User) -> list[str]:
    """Replaces every backup code. Only hashes are saved, so the codes can be shown just once."""
    db.execute(delete(MfaBackupCode).where(MfaBackupCode.user_id == user.id))
    codes = []
    for _ in range(BACKUP_CODES):
        raw = "".join(secrets.choice(BACKUP_ALPHABET) for _ in range(10))
        codes.append(f"{raw[:5]}-{raw[5:]}")
        db.add(MfaBackupCode(user_id=user.id, code_hash=_hash_backup_code(raw)))
    return codes


def turn_off(db: Session, user: User) -> None:
    user.mfa_secret = None
    user.mfa_pending_secret = None
    user.mfa_last_step = None
    db.execute(delete(MfaBackupCode).where(MfaBackupCode.user_id == user.id))


# ---------- Checking a code ----------


def _matching_step(encrypted: str | None, code: str) -> int | None:
    """The 30-second step this code belongs to, or None. One step either side is allowed, for
    phones with a slightly wrong clock."""
    if encrypted is None:
        return None
    try:
        totp = pyotp.TOTP(_fernet().decrypt(encrypted.encode()).decode())
    except InvalidToken:  # JWT_SECRET has changed since it was saved
        return None
    typed = code.replace(" ", "")
    now = int(time.time()) // STEP_SECONDS
    for step in (now, now - 1, now + 1):
        if hmac.compare_digest(totp.generate_otp(step).encode(), typed.encode()):
            return step
    return None


def use_code(db: Session, user: User, code: str) -> str | None:
    """Checks a code and uses it up. Returns "app" or "backup", or None if it is wrong.

    Each code works once. The UPDATEs only match an unused code, so two logins with the same
    code at the same moment can't both get in.
    """
    step = _matching_step(user.mfa_secret, code)
    if step is not None:
        used = db.execute(
            update(User)
            .where(User.id == user.id, or_(User.mfa_last_step.is_(None), User.mfa_last_step < step))
            .values(mfa_last_step=step)
        )
        return "app" if used.rowcount == 1 else None
    used = db.execute(
        update(MfaBackupCode)
        .where(
            MfaBackupCode.user_id == user.id,
            MfaBackupCode.code_hash == _hash_backup_code(code),
            MfaBackupCode.used_at.is_(None),
        )
        .values(used_at=datetime.now(UTC))
    )
    return "backup" if used.rowcount == 1 else None
