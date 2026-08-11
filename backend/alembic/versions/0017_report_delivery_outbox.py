"""Add durable report email delivery outbox state.

Revision ID: 0017
Revises: 0016
Create Date: 2026-08-11
"""
import sqlalchemy as sa

from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "report_runs",
        sa.Column(
            "delivery_status",
            sa.String(16),
            nullable=False,
            server_default="not_requested",
        ),
    )
    op.add_column(
        "report_runs",
        sa.Column("delivery_started_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_report_runs_delivery_recovery",
        "report_runs",
        ["status", "delivery_status", "delivery_started_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_report_runs_delivery_recovery", table_name="report_runs")
    op.drop_column("report_runs", "delivery_started_at")
    op.drop_column("report_runs", "delivery_status")
