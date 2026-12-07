"""opportunity_type_and_signal_reason

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-07 16:30:00.000000

"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0006"
down_revision: str | Sequence[str] | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add indexed opportunity_type and signal_reason columns to opportunities."""
    op.add_column(
        "opportunities",
        sa.Column(
            "opportunity_type",
            sa.String(length=32),
            server_default=sa.text("'job'"),
            nullable=False,
        ),
    )
    op.add_column(
        "opportunities",
        sa.Column("signal_reason", sa.String(length=128), nullable=True),
    )
    op.create_index(
        op.f("ix_opportunities_opportunity_type"),
        "opportunities",
        ["opportunity_type"],
        unique=False,
    )


def downgrade() -> None:
    """Remove opportunity_type and signal_reason columns from opportunities."""
    op.drop_index(op.f("ix_opportunities_opportunity_type"), table_name="opportunities")
    op.drop_column("opportunities", "signal_reason")
    op.drop_column("opportunities", "opportunity_type")
