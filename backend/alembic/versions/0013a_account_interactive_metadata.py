"""Account Windows interactive metadata.

Revision ID: 0013a
Revises: 0013
Create Date: 2026-08-11
"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0013a"
down_revision = "0013"
branch_labels = None
depends_on = None

INTERACTIVE_STATUS_VALUES = (
    "interactive_capable",
    "non_interactive_only",
    "service_or_batch_only",
    "network_only",
    "unknown_review_required",
)


def upgrade() -> None:
    # PG 12+ permits ADD VALUE inside a transaction as long as the new values
    # are not used within this migration. IF NOT EXISTS makes re-upgrade safe
    # because PostgreSQL cannot remove these values during downgrade.
    for value in INTERACTIVE_STATUS_VALUES:
        op.execute(
            f"ALTER TYPE interactive_status_enum ADD VALUE IF NOT EXISTS '{value}'"
        )

    op.add_column(
        "accounts_normalized",
        sa.Column("interactive_confidence", sa.SmallInteger(), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("interactive_detection_method", sa.String(128), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("interactive_evidence_summary", postgresql.JSONB(), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("interactive_last_observed_logon_type", sa.String(32), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("allows_local_logon", sa.Boolean(), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("allows_remote_interactive_logon", sa.Boolean(), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("allows_service_logon", sa.Boolean(), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("allows_batch_logon", sa.Boolean(), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("allows_network_logon", sa.Boolean(), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("review_required_reason", sa.String(512), nullable=True),
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("principal_source", sa.String(32), nullable=True),
    )


def downgrade() -> None:
    for column in (
        "principal_source",
        "review_required_reason",
        "allows_network_logon",
        "allows_batch_logon",
        "allows_service_logon",
        "allows_remote_interactive_logon",
        "allows_local_logon",
        "interactive_last_observed_logon_type",
        "interactive_evidence_summary",
        "interactive_detection_method",
        "interactive_confidence",
    ):
        op.drop_column("accounts_normalized", column)
    # The five added values stay on interactive_status_enum: PostgreSQL cannot
    # safely remove enum values. A later re-upgrade is idempotent via IF NOT EXISTS.
