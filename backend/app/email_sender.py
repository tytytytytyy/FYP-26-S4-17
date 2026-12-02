"""Sends account emails. For now it prints the link; Brevo replaces this in a later sprint."""

BASE_URL = "http://localhost:8000"


def send_verify_email(email: str, token: str) -> None:
    print(f"[email to {email}] Verify your account: {BASE_URL}/api/auth/verify?token={token}")


def send_reset_email(email: str, token: str) -> None:
    print(f"[email to {email}] Reset your password with this token: {token}")