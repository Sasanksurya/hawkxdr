"""Mark the guard decisions taken on an MCP tool result, and whether all of it was read (8c).

Empty on every other decision. ``truncated`` means the result was longer than the gateway
scans, and its tail was passed on unread.

Revision ID: 0019
Revises: 0018
"""

import sqlalchemy as sa
from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | None = None
depends_on: str | None = None

TABLE = "guard_decisions"
CONSTRAINT = f"ck_{TABLE}_result_scan"


def upgrade() -> None:
    """Add the column. Existing rows are not results, so they stay empty."""
    op.add_column(TABLE, sa.Column("result_scan", sa.String(16), nullable=True))
    op.create_check_constraint(op.f(CONSTRAINT), TABLE, "result_scan IN ('complete', 'truncated')")


def downgrade() -> None:
    """Drop the column and its constraint."""
    op.drop_constraint(op.f(CONSTRAINT), TABLE, type_="check")
    op.drop_column(TABLE, "result_scan")
