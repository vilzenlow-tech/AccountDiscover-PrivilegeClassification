"""Account Windows interactive metadata.

Revision ID: 0013a
Revises: 0013
Create Date: 2026-08-11
"""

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

# These columns reached deployed databases via the ORM before any migration
# described them, so this revision closes an ORM/migration parity gap rather
# than introducing new schema. On an existing deployment the columns are
# already present; on a fresh database they are not. Every statement here is
# therefore conditional, matching the ADD VALUE IF NOT EXISTS treatment the
# enum values already receive.
INTERACTIVE_COLUMNS: tuple[tuple[str, str], ...] = (
    ("interactive_confidence", "SMALLINT"),
    ("interactive_detection_method", "VARCHAR(128)"),
    ("interactive_evidence_summary", "JSONB"),
    ("interactive_last_observed_logon_type", "VARCHAR(32)"),
    ("allows_local_logon", "BOOLEAN"),
    ("allows_remote_interactive_logon", "BOOLEAN"),
    ("allows_service_logon", "BOOLEAN"),
    ("allows_batch_logon", "BOOLEAN"),
    ("allows_network_logon", "BOOLEAN"),
    ("review_required_reason", "VARCHAR(512)"),
    ("principal_source", "VARCHAR(32)"),
)


def upgrade() -> None:
    # PG 12+ permits ADD VALUE inside a transaction as long as the new values
    # are not used within this migration. IF NOT EXISTS makes re-upgrade safe
    # because PostgreSQL cannot remove these values during downgrade.
    for value in INTERACTIVE_STATUS_VALUES:
        op.execute(
            f"ALTER TYPE interactive_status_enum ADD VALUE IF NOT EXISTS '{value}'"
        )

    for name, ddl_type in INTERACTIVE_COLUMNS:
        op.execute(
            f"ALTER TABLE accounts_normalized ADD COLUMN IF NOT EXISTS {name} {ddl_type}"
        )


def downgrade() -> None:
    for name, _ in reversed(INTERACTIVE_COLUMNS):
        op.execute(f"ALTER TABLE accounts_normalized DROP COLUMN IF EXISTS {name}")
    # The five added values stay on interactive_status_enum: PostgreSQL cannot
    # safely remove enum values. A later re-upgrade is idempotent via IF NOT EXISTS.
