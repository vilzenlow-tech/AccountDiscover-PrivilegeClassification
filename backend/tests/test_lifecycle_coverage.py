"""Coverage calculations include successful discovery evidence only."""
from datetime import UTC, datetime, timedelta
import uuid

import pytest
from pydantic import ValidationError

from app.config import get_settings
from app.services.lifecycle_coverage import compute_coverage, coverage_percent, is_in_sla
from app.models.asset import Asset
from app.models.account_lifecycle import LifecycleObservation
from app.models.enums import JobStatus, Platform
from app.models.job import DiscoveryJob, DiscoveryJobTarget

NOW = datetime(2026, 8, 8, tzinfo=UTC)


def _target(db_session, asset, *, status, finished_at):
    job = DiscoveryJob(scope_description="coverage", scope={})
    db_session.add(job)
    db_session.flush()
    target = DiscoveryJobTarget(
        job_id=job.id,
        asset_id=asset.id,
        platform=asset.platform,
        status=status,
        finished_at=finished_at,
    )
    db_session.add(target)
    db_session.flush()
    if status == JobStatus.success:
        db_session.add(
            LifecycleObservation(
                asset_id=asset.id,
                observed_at=finished_at,
                source_kind="discovery_target",
                source_id=target.id,
                job_target_id=target.id,
                collection_mode="live",
                accounts_observed=1,
                account_enumeration_complete=True,
                full_enumeration=True,
                lifecycle_succeeded=True,
                eligible=True,
            )
        )
    return target


def test_recent_successful_scan_is_in_sla():
    assert is_in_sla(NOW - timedelta(days=2), now=NOW, sla_days=7) is True


def test_old_scan_is_out_of_sla():
    assert is_in_sla(NOW - timedelta(days=30), now=NOW, sla_days=7) is False


def test_never_scanned_is_out_of_sla():
    assert is_in_sla(None, now=NOW, sla_days=7) is False


def test_boundary_is_inclusive():
    assert is_in_sla(NOW - timedelta(days=7), now=NOW, sla_days=7) is True


def test_is_in_sla_rejects_negative_sla_days():
    with pytest.raises(ValueError, match="sla_days must be zero or greater"):
        is_in_sla(NOW, now=NOW, sla_days=-1)


def test_coverage_percent_rounds_to_one_decimal():
    assert coverage_percent(1, 3) == 33.3


def test_coverage_percent_of_empty_estate_is_zero_not_error():
    assert coverage_percent(0, 0) == 0.0


def test_full_coverage_is_one_hundred():
    assert coverage_percent(5, 5) == 100.0


def test_compute_coverage_counts_only_newest_successful_target_per_asset(db_session):
    current = Asset(hostname="current", platform=Platform.windows)
    stale = Asset(hostname="stale", platform=Platform.windows)
    db_session.add_all([current, stale])
    db_session.flush()
    _target(db_session, current, status=JobStatus.success, finished_at=NOW - timedelta(days=9))
    _target(db_session, current, status=JobStatus.success, finished_at=NOW - timedelta(days=2))
    _target(db_session, stale, status=JobStatus.success, finished_at=NOW - timedelta(days=8))
    _target(db_session, stale, status=JobStatus.failed, finished_at=NOW - timedelta(days=1))
    db_session.commit()

    coverage = compute_coverage(db_session, sla_days=7, now=NOW)

    assert coverage == {
        "as_of": NOW.isoformat(),
        "basis": "latest_eligible_account_enumeration_freshness",
        "basis_definition": (
            "Current point-in-time freshness of the latest live, non-empty, "
            "complete, full account enumeration; not historical interval coverage."
        ),
        "sla_days": 7,
        "assets_total": 2,
        "assets_in_sla": 1,
        "assets_stale": 1,
        "assets_never_scanned": 0,
        "coverage_pct": 50.0,
        "stale_asset_ids": [str(stale.id)],
    }


def test_compute_coverage_counts_never_scanned_assets_as_stale(db_session):
    asset = Asset(hostname="never", platform=Platform.windows)
    db_session.add(asset)
    db_session.commit()

    coverage = compute_coverage(db_session, sla_days=7, now=NOW)

    assert coverage["assets_never_scanned"] == 1
    assert coverage["assets_stale"] == 1
    assert coverage["stale_asset_ids"] == [str(asset.id)]


def test_compute_coverage_caps_stale_asset_ids_at_one_hundred(db_session):
    assets = [
        Asset(
            id=uuid.UUID(int=101 - number),
            hostname=f"unscanned-{number}",
            platform=Platform.windows,
        )
        for number in range(101)
    ]
    db_session.add_all(assets)
    db_session.commit()

    coverage = compute_coverage(db_session, sla_days=7, now=NOW)

    assert coverage["assets_total"] == 101
    assert coverage["assets_stale"] == 101
    assert coverage["stale_asset_ids"] == sorted(str(asset.id) for asset in assets)[:100]


def test_compute_coverage_uses_configured_sla_when_not_overridden(db_session, monkeypatch):
    asset = Asset(hostname="configured-sla", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    _target(db_session, asset, status=JobStatus.success, finished_at=NOW - timedelta(days=8))
    db_session.commit()
    monkeypatch.setenv("LIFECYCLE_COVERAGE_SLA_DAYS", "10")
    get_settings.cache_clear()

    coverage = compute_coverage(db_session, now=NOW)

    assert coverage["sla_days"] == 10
    assert coverage["assets_in_sla"] == 1
    monkeypatch.delenv("LIFECYCLE_COVERAGE_SLA_DAYS")
    get_settings.cache_clear()


def test_compute_coverage_empty_estate_uses_default_sla(db_session):
    get_settings.cache_clear()

    coverage = compute_coverage(db_session, now=NOW)

    assert coverage == {
        "as_of": NOW.isoformat(),
        "basis": "latest_eligible_account_enumeration_freshness",
        "basis_definition": (
            "Current point-in-time freshness of the latest live, non-empty, "
            "complete, full account enumeration; not historical interval coverage."
        ),
        "sla_days": 7,
        "assets_total": 0,
        "assets_in_sla": 0,
        "assets_stale": 0,
        "assets_never_scanned": 0,
        "coverage_pct": 0.0,
        "stale_asset_ids": [],
    }


def test_compute_coverage_rejects_negative_explicit_sla_days(db_session):
    with pytest.raises(ValueError, match="sla_days must be zero or greater"):
        compute_coverage(db_session, sla_days=-1, now=NOW)


def test_config_rejects_negative_lifecycle_coverage_sla_days(monkeypatch):
    monkeypatch.setenv("LIFECYCLE_COVERAGE_SLA_DAYS", "-1")
    get_settings.cache_clear()

    with pytest.raises(ValidationError, match="greater than or equal to 0"):
        get_settings()

    monkeypatch.delenv("LIFECYCLE_COVERAGE_SLA_DAYS")
    get_settings.cache_clear()
