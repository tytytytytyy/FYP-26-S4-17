import base64
import hashlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.models import User
from app.schemas import Role

ALGORITHM = "HS256"
TOKEN_MINUTES = 30  # agreed session timeout

bearer = HTTPBearer(auto_error=False)


# Marks hashes made with the SHA-256 step below. Hashes without it were made before that step
# was added; they still work and are replaced at the next successful login.
PREHASH_PREFIX = "sha256-bcrypt$"


def _prehash(password: str) -> bytes:
    """bcrypt only reads the first 72 bytes of a password, but we allow up to 128 characters.

    So the password is first turned into a SHA-256 digest (44 bytes once base64 encoded, which
    also removes any zero bytes bcrypt cannot take), and that is what bcrypt hashes. Every
    character of a long passphrase then counts.
    """
    return base64.b64encode(hashlib.sha256(password.encode()).digest())


def hash_password(password: str) -> str:
    return PREHASH_PREFIX + bcrypt.hashpw(_prehash(password), bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    if password_hash.startswith(PREHASH_PREFIX):
        stored = password_hash.removeprefix(PREHASH_PREFIX).encode()
        return bcrypt.checkpw(_prehash(password), stored)
    # Older hash: bcrypt of the password itself.
    return bcrypt.checkpw(password.encode(), password_hash.encode())


def needs_rehash(password_hash: str) -> bool:
    """True for a hash made before the SHA-256 step, so login can replace it."""
    return not password_hash.startswith(PREHASH_PREFIX)


def create_access_token(user: User) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "tv": user.token_version,
        "iat": now,
        "exp": now + timedelta(minutes=TOKEN_MINUTES),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=ALGORITHM)


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    unauthorized = HTTPException(
        status.HTTP_401_UNAUTHORIZED,
        "Not logged in or session expired",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if creds is None:
        raise unauthorized
    try:
        payload = jwt.decode(creds.credentials, settings.jwt_secret, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        raise unauthorized from None
    user = db.get(User, int(payload["sub"]))
    if user is None or payload.get("tv") != user.token_version:
        raise unauthorized
    if user.is_suspended:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account suspended")
    return user


def require_role(*roles: Role) -> Callable[..., User]:
    allowed = {r.value for r in roles}

    def checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Not allowed for your role")
        return user

    return checker


def user_from_token(db: Session, token: str | None) -> User | None:
    """The user a login token belongs to, or None. Used by the WebSocket, which cannot send headers."""
    if not token:
        return None
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=[ALGORITHM])
        user = db.get(User, int(payload["sub"]))
    except (jwt.PyJWTError, KeyError, ValueError):
        return None
    if user is None or payload.get("tv") != user.token_version or user.is_suspended:
        return None
    return user
