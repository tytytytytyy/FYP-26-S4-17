import pytest

from app.config import settings


@pytest.fixture(autouse=True)
def mfa_not_required(monkeypatch):
    """Most tests log in with a password only. tests/test_mfa.py turns the MFA rule back on."""
    monkeypatch.setattr(settings, "mfa_required_roles", "")
