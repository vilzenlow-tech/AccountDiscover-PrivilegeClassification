"""Scheduled reporting: schedules and run history with frozen artifacts.

Revision ID: 0021
Revises: 0020
Create Date: 2026-08-08
"""
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None

# A database migrated on the pre-merge lifecycle branch already holds every
# object below under that branch's id 0016; app.cli.reconcile_alembic_revision
# re-stamps it to 0013 so 0014-0017 can run, and this revision then skips what
# exists. Offline (--sql) output cannot inspect, so it emits every statement.


def _exists(probe) -> bool:
    if op.get_context().as_sql:
        return False
    return probe(sa.inspect(op.get_bind()))


def _create_index(name: str, table: str, columns: list[str]) -> None:
    if not _exists(lambda insp: name in {index["name"] for index in insp.get_indexes(table)}):
        op.create_index(name, table, columns)


def _create_table(name: str, *elements) -> None:
    if not _exists(lambda insp: insp.has_table(name)):
        op.create_table(name, *elements)


def upgrade() -> None:
    if not _exists(lambda insp: "report_type_enum" in {e["name"] for e in insp.get_enums()}):
        op.execute("CREATE TYPE report_type_enum AS ENUM ('account_lifecycle')")

    _create_table(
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
    _create_index("ix_report_schedules_enabled", "report_schedules", ["enabled"])
    _create_index(
        "ix_report_schedules_next_run_at", "report_schedules", ["next_run_at"]
    )

    _create_table(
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
    _create_index("ix_report_runs_schedule_id", "report_runs", ["schedule_id"])
    _create_index("ix_report_runs_status", "report_runs", ["status"])
    _create_index(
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
