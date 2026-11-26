"""Backfill lifecycle events from Account.discovered_at.

Revision ID: 0020
Revises: 0019
Create Date: 2026-08-08

All accounts written by one scan share an identical discovered_at (one ``now``
per scan), and discovered_at is set only on insert.  Therefore exact equality
with an asset's MIN(discovered_at) identifies accounts present on its first
scan; no tolerance window is needed.

Backfilled creations are marked not_reviewed_backfill, never acknowledged:
labelling unexamined history as reviewed would fabricate assurance.

The backfill only describes history from before lifecycle tracking began, so
it runs only against an empty account_lifecycle_events table. Any row there,
whether backfill-origin or live, means that phase has passed: a database
migrated on the pre-merge lifecycle branch ran this backfill as that branch's
0015 (with the same row ids), and the live recorder has described everything
since. A second backfill beside that history would contradict it. So the
INSERT adds nothing when the table already holds any event, and it never
updates or deletes existing ones. Fresh and publish-line databases reach this
revision with the table 0019 just created, which is empty, so they backfill.
"""

from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None

PRIVILEGED = (
    "'full_admin','admin_equivalent','operator_high_impact',"
    "'delegated_admin','privileged_service','dormant_privileged'"
)
# Matches only the ids this backfill mints (see the id expression below).
BACKFILL_ID_PATTERN = "d0150015-____-5___-8___-____________"


def upgrade() -> None:
    op.execute(
        f"""
        INSERT INTO account_lifecycle_events (
            id, account_id, asset_id, asset_id_at_event,
            asset_hostname_at_event, asset_ip_address_at_event,
            account_name, auth_source, platform, native_id,
            event_type, detected_at,
            privilege_classification_at_event, is_privileged_at_event,
            principal_type_at_event, enabled_status_at_event,
            asset_criticality_at_event, asset_environment_at_event, risk_at_event,
            collection_mode, disposition, created_at
        )
        SELECT
            -- d0150015 is reserved to this backfill. The UUIDv5-shaped ID
            -- cannot match ordinary uuid4-generated event IDs, while its 88
            -- MD5-derived bits are domain-separated by migration and account.
            -- That makes provenance auditable and lets downgrade find these
            -- rows even if a reviewer later changes their disposition.
            (
                'd0150015-' ||
                substring(md5('adpct.lifecycle-backfill.0015:' || a.id::text) FROM 1 FOR 4) ||
                '-5' ||
                substring(md5('adpct.lifecycle-backfill.0015:' || a.id::text) FROM 5 FOR 3) ||
                '-8' ||
                substring(md5('adpct.lifecycle-backfill.0015:' || a.id::text) FROM 8 FOR 3) ||
                '-' ||
                substring(md5('adpct.lifecycle-backfill.0015:' || a.id::text) FROM 11 FOR 12)
            )::uuid,
            a.id, a.asset_id, a.asset_id, ast.hostname, ast.ip_address,
            a.account_name, a.auth_source,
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
                   AND (
                     lower(ast.criticality) IN ('high', 'crit', 'critical')
                     OR lower(ast.environment) IN ('prod', 'production')
                   )
                THEN 'critical'::event_risk_enum
              WHEN a.privilege_classification::text IN ({PRIVILEGED})
                THEN 'high'::event_risk_enum
              WHEN lower(ast.criticality) IN ('high', 'crit', 'critical')
                   OR lower(ast.environment) IN ('prod', 'production')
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
        JOIN assets ast ON ast.id = a.asset_id
        WHERE NOT EXISTS (SELECT 1 FROM account_lifecycle_events)
        ON CONFLICT ON CONSTRAINT uq_lifecycle_event_idempotent DO NOTHING
        """
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM account_lifecycle_events "
        f"WHERE id::text LIKE '{BACKFILL_ID_PATTERN}'"
    )
