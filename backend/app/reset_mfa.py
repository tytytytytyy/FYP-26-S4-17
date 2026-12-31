"""Turns off MFA for one account, for when the only Admin has lost their phone and backup codes.

Everyone else can ask an Admin to reset it in the portal.
Run from backend/ with: python -m app.reset_mfa --email admin@vigil.dev
"""

import argparse

from sqlalchemy import select

from app import audit, mfa
from app.db import SessionLocal
from app.models import User


def main() -> None:
    parser = argparse.ArgumentParser(description="Reset MFA for one Vigil account.")
    parser.add_argument("--email", required=True)
    email = parser.parse_args().email.strip().lower()
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        if user is None:
            raise SystemExit(f"No account with {email}.")
        mfa.turn_off(db, user)
        user.token_version += 1  # signs out every device
        audit.record(db, user, "MFA reset", f"User {user.id}", "From the server command line")
        db.commit()
    print(f"MFA is off for {email}. If their role needs it, they set it up again at the next login.")


if __name__ == "__main__":
    main()
