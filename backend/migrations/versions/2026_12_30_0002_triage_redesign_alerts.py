"""Triage redesign: no On Hold status, and escalated alerts wait for a reviewer.

Only data changes, no table changes.

- An On Hold alert becomes In Progress (or New if nobody held it).
- Before the redesign an escalated alert stayed assigned to the analyst who escalated it. Now
  "assigned" on an escalated alert means a reviewer has taken it, so those are unassigned and
  wait in the escalated queue. An alert a Senior Analyst, SOC Manager or Owner already holds
  stays with them. Who escalated it is still in the Activity log.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-30
"""
from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0002'
down_revision: Union[str, Sequence[str], None] = '0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("UPDATE alerts SET status = 'In Progress' WHERE status = 'On Hold' AND assigned_to_id IS NOT NULL")
    op.execute("UPDATE alerts SET status = 'New' WHERE status = 'On Hold'")
    op.execute(
        "UPDATE alerts SET assigned_to_id = NULL WHERE status = 'Escalated' AND assigned_to_id IN "
        "(SELECT id FROM users WHERE role NOT IN ('senior_analyst', 'soc_manager', 'owner'))"
    )


def downgrade() -> None:
    # The old status and the old assignee cannot be recovered, so there is nothing to undo.
    pass
