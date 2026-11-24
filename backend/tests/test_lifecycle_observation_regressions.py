"""Coverage must be based on explicit authoritative account observations."""

import uuid
from datetime import UTC, datetime, timedelta

from app.models.asset import Asset
from app.models.enums import Platform
from app.services.lifecycle_coverage import compute_coverage

NOW = datetime(2026, 8, 8, tzinfo=UTC)


def _observation(db, asset, *, eligible, observed_at, source="discovery_target", reason=None):
    from app.models.account_lifecycle import LifecycleObservation

    row = LifecycleObservation(
        asset_id=asset.id,
        observed_at=observed_at,
        source_kind=source,
        source_id=uuid.uuid4(),
        collection_mode="live" if eligible else "mock",
        accounts_observed=2 if eligible else 0,
        account_enumeration_complete=eligible,
        full_enumeration=eligible,
        lifecycle_succeeded=True,
        eligible=eligible,
        ineligible_reason=reason,
    )
    db.add(row)
    return row


def test_coverage_uses_only_enabled_assets_and_latest_eligible_observation(db_session):
    current = Asset(hostname="current", platform=Platform.windows, discovery_enabled=True)
    never = Asset(hostname="never", platform=Platform.windows, discovery_enabled=True)
    disabled = Asset(hostname="disabled", platform=Platform.windows, discovery_enabled=False)
    db_session.add_all([current, never, disabled])
    db_session.flush()
    _observation(
        db_session,
        current,
        eligible=True,
        observed_at=NOW - timedelta(days=2),
        source="connector_agent_result",
    )
    _observation(
        db_session,
        current,
        eligible=False,
        observed_at=NOW - timedelta(days=1),
        reason="mock",
    )
    _observation(db_session, disabled, eligible=True, observed_at=NOW)
    db_session.commit()

    coverage = compute_coverage(db_session, sla_days=7, now=NOW)

    assert coverage["assets_total"] == 2
    assert coverage["assets_in_sla"] == 1
    assert coverage["assets_never_scanned"] == 1
    assert coverage["stale_asset_ids"] == [str(never.id)]
    assert coverage["basis"] == "latest_eligible_account_enumeration_freshness"
    assert coverage["as_of"] == NOW.isoformat()


def test_ineligible_observation_matrix_does_not_establish_coverage(db_session):
    reasons = ["mock", "empty", "narrowed", "partial", "lifecycle_error"]
    assets = [Asset(hostname=f"excluded-{reason}", platform=Platform.windows) for reason in reasons]
    db_session.add_all(assets)
    db_session.flush()
    for asset, reason in zip(assets, reasons, strict=True):
        _observation(db_session, asset, eligible=False, observed_at=NOW, reason=reason)
    db_session.commit()

    coverage = compute_coverage(db_session, sla_days=7, now=NOW)

    assert coverage["assets_in_sla"] == 0
    assert coverage["assets_never_scanned"] == len(reasons)
