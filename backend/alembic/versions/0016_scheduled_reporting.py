"""Scheduled reporting: schedules and run history with frozen artifacts.

Revision ID: 0016
Revises: 0015
Create Date: 2026-08-08
"""
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE TYPE report_type_enum AS ENUM ('account_lifecycle')")

    op.create_table(
        "report_schedules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False, unique=True),
        sa.Column("description", sa.String(512), nullable=True),
        sa.Column(
            "report_type",
            postgresql.ENUM(name="report_type_enum", create_type=False),
            nullable=False,
        ),
        sa.Column("cron", sa.String(64), nullable=False),
        sa.Column("parameters", postgresql.JSONB(), nullable=False),
        sa.Column("format", sa.String(8), nullable=False, server_default="csv"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("email_recipients", postgresql.JSONB(), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(255), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_report_schedules_enabled", "report_schedules", ["enabled"])
    op.create_index(
        "ix_report_schedules_next_run_at", "report_schedules", ["next_run_at"]
    )

    op.create_table(
        "report_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "schedule_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("report_schedules.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "report_type",
            postgresql.ENUM(name="report_type_enum", create_type=False),
            nullable=False,
        ),
        sa.Column("parameters", postgresql.JSONB(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("row_count", sa.Integer(), nullable=True),
        sa.Column("coverage_snapshot", postgresql.JSONB(), nullable=True),
        sa.Column("artifact_gzip", sa.LargeBinary(), nullable=True),
        sa.Column("artifact_filename", sa.String(255), nullable=True),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("delivery_error", sa.Text(), nullable=True),
        sa.Column(
            "delivery_status",
            sa.String(16),
            nullable=False,
            server_default="not_requested",
        ),
        sa.Column("delivery_started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_report_runs_schedule_id", "report_runs", ["schedule_id"])
    op.create_index("ix_report_runs_status", "report_runs", ["status"])
    op.create_index(
        "ix_report_runs_delivery_recovery",
        "report_runs",
        ["status", "delivery_status", "delivery_started_at"],
    )


def downgrade() -> None:
    op.drop_table("report_runs")
    op.drop_index(
        "ix_report_schedules_next_run_at", table_name="report_schedules"
    )
    op.drop_index("ix_report_schedules_enabled", table_name="report_schedules")
    op.drop_table("report_schedules")
    op.execute("DROP TYPE report_type_enum")
