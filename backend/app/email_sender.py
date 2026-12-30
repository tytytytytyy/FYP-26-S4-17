"""Sends account emails. For now it prints the link; Brevo replaces this in a later sprint."""

# The links open Jerome's frontend pages, which then call the backend.
FRONTEND_URL = "http://localhost:5173"


def send_verify_email(email: str, token: str) -> None:
    print(f"[email to {email}] Verify your account: {FRONTEND_URL}/verify?token={token}")


def send_reset_email(email: str, token: str) -> None:
    print(f"[email to {email}] Reset your password: {FRONTEND_URL}/reset-password?token={token}")


def send_password_changed_email(email: str) -> None:
    print(f"[email to {email}] Your password was changed. Not you? Reset it: {FRONTEND_URL}/forgot-password")


def send_staff_invite_email(email: str, token: str) -> None:
    link = f"{FRONTEND_URL}/reset-password?token={token}"
    print(f"[email to {email}] You have a Vigil staff account. Set your password (24 hours): {link}")


def send_member_invite_email(email: str, workspace_name: str, token: str) -> None:
    # invite=1 lets the page say "Set up your account" instead of "Reset your password".
    link = f"{FRONTEND_URL}/reset-password?token={token}&invite=1"
    print(f"[email to {email}] You are invited to {workspace_name} on Vigil. Set your password (24 hours): {link}")