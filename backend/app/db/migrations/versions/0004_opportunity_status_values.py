"""opportunity_status_values

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-28 00:28:30.000000

"""
from collections.abc import Sequence

from alembic import op

# revision identifiers, used by Alembic.
revision: str = '0004'
down_revision: str | Sequence[str] | None = '0003'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add Phase 9 operational OpportunityStatus enum values."""
    op.execute(
        "ALTER TYPE opportunity_status_enum ADD VALUE IF NOT EXISTS 'APPROVED'"
    )
    op.execute(
        "ALTER TYPE opportunity_status_enum ADD VALUE IF NOT EXISTS 'OUTREACH_SENT'"
    )
    op.execute(
        "ALTER TYPE opportunity_status_enum ADD VALUE IF NOT EXISTS 'CALL_BOOKED'"
    )


def downgrade() -> None:
    """Downgrade schema (PostgreSQL enum values remain backwards-compatible)."""
