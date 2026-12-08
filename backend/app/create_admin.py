"""Creates the first Admin account, since staff cannot sign up themselves.

Run from backend/ with: python -m app.create_admin --name "Ty" --email admin@vigil.dev
It asks for the password without showing it. This Admin then creates other staff in the portal.
"""

import argparse
import getpass

from sqlalchemy import select

from app.db import SessionLocal
from app.models import User
from app.schemas import Role
from app.security import hash_password

PASSWORD_MIN = 8
PASSWORD_MAX = 128


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a Vigil Admin account.")
    parser.add_argument("--name", required=True)
    parser.add_argument("--email", required=True)
    args = parser.parse_args()

    email = args.email.strip().lower()
    password = getpass.getpass("Password (8 to 128 characters): ")
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise SystemExit("Use 8 to 128 characters.")
    if password != getpass.getpass("Type it again: "):
        raise SystemExit("Passwords do not match.")

    with SessionLocal() as db:
        if db.scalar(select(User).where(User.email == email)):
            raise SystemExit(f"An account with {email} already exists.")
        db.add(
            User(
                name=args.name.strip(),
                email=email,
                password_hash=hash_password(password),
                role=Role.admin.value,
                email_verified=True,
            )
        )
        db.commit()
    print(f"Admin {email} created. Log in at the dashboard.")


if __name__ == "__main__":
    main()