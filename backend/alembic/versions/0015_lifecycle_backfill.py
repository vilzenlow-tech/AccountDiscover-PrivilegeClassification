"""Backfill lifecycle events from Account.discovered_at.

Revision ID: 0015
Revises: 0014
Create Date: 2026-08-08

All accounts written by one scan share an identical discovered_at (one ``now``
per scan), and discovered_at is set only on insert.  Therefore exact equality
with an asset's MIN(discovered_at) identifies accounts present on its first
scan; no tolerance window is needed.

Backfilled creations are marked not_reviewed_backfill, never acknowledged:
labelling unexamined history as reviewed would fabricate assurance.
"""
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None

PRIVILEGED = (
    "'full_admin','admin_equivalent','operator_high_impact',"
    "'delegated_admin','privileged_service','dormant_privileged'"
)


def upgrade() -> None:
    op.execute(
        f"""
        INSERT INTO account_lifecycle_events (
            id, account_id, asset_id, account_name, auth_source, platform, native_id,
            event_type, detected_at,
            privilege_classification_at_event, is_privileged_at_event,
            principal_type_at_event, enabled_status_at_event,
            asset_criticality_at_event, asset_environment_at_event, risk_at_event,
            collection_mode, disposition, created_at
        )
        SELECT
            gen_random_uuid(), a.id, a.asset_id, a.account_name, a.auth_source,
            a.platform, a.native_id,
            CASE WHEN a.discovered_at = f.first_seen
                 THEN 'baseline'::lifecycle_event_type_enum
                 ELSE 'created'::lifecycle_event_type_enum END,
            a.discovered_at,
            a.privilege_classification,
            (a.privilege_classification::text IN ({PRIVILEGED})),
            a.principal_type, a.enabled_status,
            ast.criticality, ast.environment,
            CASE
              WHEN a.privilege_classification::text IN ({PRIVILEGED})
                   AND (ast.criticality IN ('high', 'crit') OR ast.environment = 'prod')
                THEN 'critical'::event_risk_enum
              WHEN a.privilege_classification::text IN ({PRIVILEGED})
                THEN 'high'::event_risk_enum
              WHEN ast.criticality IN ('high', 'crit') OR ast.environment = 'prod'
                THEN 'medium'::event_risk_enum
              ELSE 'low'::event_risk_enum
            END,
            a.collection_mode,
            CASE WHEN a.discovered_at = f.first_seen
                 THEN 'not_applicable'::event_disposition_enum
                 ELSE 'not_reviewed_backfill'::event_disposition_enum END,
            now()
        FROM accounts_normalized a
        JOIN (
            SELECT asset_id, MIN(discovered_at) AS first_seen
            FROM accounts_normalized
            GROUP BY asset_id
        ) f ON f.asset_id = a.asset_id
        LEFT JOIN assets ast ON ast.id = a.asset_id
        ON CONFLICT ON CONSTRAINT uq_lifecycle_event_idempotent DO NOTHING
        """
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM account_lifecycle_events "
        "WHERE disposition IN ('not_applicable', 'not_reviewed_backfill')"
    )
