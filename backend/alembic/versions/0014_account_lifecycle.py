"""Account lifecycle events, expected-account rules, native id and lifecycle state.

Revision ID: 0014
Revises: 0013
Create Date: 2026-08-08
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TYPE lifecycle_event_type_enum AS ENUM "
        "('baseline','created','disappeared','reappeared','renamed')"
    )
    op.execute(
        "CREATE TYPE event_disposition_enum AS ENUM "
        "('pending','not_applicable','not_reviewed_backfill','auto_suppressed',"
        "'expected_provisioned','unauthorized_revoked','false_positive_rename','accepted_risk')"
    )
    op.execute("CREATE TYPE event_risk_enum AS ENUM ('critical','high','medium','low')")

    op.add_column("accounts_normalized", sa.Column("native_id", sa.String(255), nullable=True))
    op.create_index("ix_accounts_normalized_native_id", "accounts_normalized", ["native_id"])
    op.add_column(
        "accounts_normalized",
        sa.Column("lifecycle_state", sa.String(16), nullable=False, server_default="present"),
    )
    op.create_index(
        "ix_accounts_normalized_lifecycle_state", "accounts_normalized", ["lifecycle_state"]
    )

    op.create_table(
        "expected_account_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("scope", sa.String(32), nullable=False),
        sa.Column("target", postgresql.JSONB(), nullable=False),
        sa.Column("account_name_glob", sa.String(255), nullable=False),
        sa.Column("match_principal_types", postgresql.JSONB(), nullable=True),
        sa.Column("approved_by", sa.String(255), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index("ix_expected_account_rules_active", "expected_account_rules", ["active"])

    op.create_table(
        "account_lifecycle_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "account_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("accounts_normalized.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "asset_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("assets.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("account_name", sa.String(255), nullable=False),
        sa.Column("previous_account_name", sa.String(255), nullable=True),
        sa.Column(
            "auth_source", postgresql.ENUM(name="auth_source_enum", create_type=False), nullable=False
        ),
        sa.Column(
            "platform", postgresql.ENUM(name="platform_enum", create_type=False), nullable=False
        ),
        sa.Column("native_id", sa.String(255), nullable=True),
        sa.Column(
            "event_type",
            postgresql.ENUM(name="lifecycle_event_type_enum", create_type=False),
            nullable=False,
        ),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "job_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("discovery_jobs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "job_target_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("discovery_job_targets.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "privilege_classification_at_event",
            postgresql.ENUM(name="privilege_class_enum", create_type=False),
            nullable=False,
        ),
        sa.Column("is_privileged_at_event", sa.Boolean(), nullable=False),
        sa.Column(
            "principal_type_at_event",
            postgresql.ENUM(name="principal_type_enum", create_type=False),
            nullable=False,
        ),
        sa.Column(
            "enabled_status_at_event",
            postgresql.ENUM(name="enabled_status_enum", create_type=False),
            nullable=False,
        ),
        sa.Column("asset_criticality_at_event", sa.String(16), nullable=True),
        sa.Column("asset_environment_at_event", sa.String(32), nullable=True),
        sa.Column(
            "risk_at_event", postgresql.ENUM(name="event_risk_enum", create_type=False), nullable=False
        ),
        sa.Column("collection_mode", sa.String(32), nullable=True),
        sa.Column(
            "disposition",
            postgresql.ENUM(name="event_disposition_enum", create_type=False),
            nullable=False,
            server_default="pending",
        ),
        sa.Column("disposition_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("disposition_by", sa.String(255), nullable=True),
        sa.Column("disposition_note", sa.Text(), nullable=True),
        sa.Column("ticket_reference", sa.String(128), nullable=True),
        sa.Column(
            "suppressed_by_rule_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("expected_account_rules.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint(
            "account_id", "event_type", "detected_at", name="uq_lifecycle_event_idempotent"
        ),
        sa.UniqueConstraint(
            "job_target_id",
            "account_id",
            "event_type",
            name="uq_lifecycle_event_scan_event",
        ),
    )
    for col in (
        "account_id",
        "asset_id",
        "account_name",
        "platform",
        "event_type",
        "detected_at",
        "is_privileged_at_event",
        "risk_at_event",
        "disposition",
    ):
        op.create_index(f"ix_account_lifecycle_events_{col}", "account_lifecycle_events", [col])
    op.create_index(
        "ix_lifecycle_events_dashboard",
        "account_lifecycle_events",
        ["detected_at", "event_type", "is_privileged_at_event", "disposition"],
    )


def downgrade() -> None:
    op.drop_table("account_lifecycle_events")
    op.drop_index("ix_expected_account_rules_active", table_name="expected_account_rules")
    op.drop_table("expected_account_rules")
    op.drop_index("ix_accounts_normalized_lifecycle_state", table_name="accounts_normalized")
    op.drop_column("accounts_normalized", "lifecycle_state")
    op.drop_index("ix_accounts_normalized_native_id", table_name="accounts_normalized")
    op.drop_column("accounts_normalized", "native_id")
    op.execute("DROP TYPE event_risk_enum")
    op.execute("DROP TYPE event_disposition_enum")
    op.execute("DROP TYPE lifecycle_event_type_enum")
