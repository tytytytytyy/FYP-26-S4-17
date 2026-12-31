"""merge triage and mfa

Revision ID: d3ab2f09ff94
Revises: 8f137d687bdf, 0002
Create Date: 2026-12-31 17:34:20.733597

"""
from typing import Sequence, Union



# revision identifiers, used by Alembic.
revision: str = 'd3ab2f09ff94'
down_revision: Union[str, Sequence[str], None] = ('8f137d687bdf', '0002')
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
