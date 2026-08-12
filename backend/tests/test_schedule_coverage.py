"""Schedule coverage answers 'is anything scanning automatically?'.

Scan coverage already reports that assets are stale. It never says WHY, and the
most common why is that no recurring scan exists at all. A dashboard that shows
staleness without naming the cause trains people to ignore it.
"""
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from app.models.asset import Asset, AssetGroup
from app.models.enums import Platform, ScanMode
from app.models.job import ScanProfile, ScheduledScan
from app.services.schedule_coverage import (
    compute_schedule_coverage,
    eligible_asset_ids_for_schedule,
    schedule_covers_asset,
)

ASSET = uuid.UUID("11111111-1111-1111-1111-111111111111")
OTHER = uuid.UUID("22222222-2222-2222-2222-222222222222")
GROUP = uuid.UUID("33333333-3333-3333-3333-333333333333")
NOW = datetime(2026, 8, 12, tzinfo=UTC)


def test_all_enabled_scope_covers_every_asset():
    assert schedule_covers_asset({"all_enabled": True}, ASSET, set()) is True


def test_explicit_asset_id_covers_that_asset():
    assert schedule_covers_asset({"asset_ids": [str(ASSET)]}, ASSET, set()) is True


def test_explicit_asset_id_does_not_cover_another_asset():
    assert schedule_covers_asset({"asset_ids": [str(OTHER)]}, ASSET, set()) is False


def test_group_scope_covers_member_assets():
    assert schedule_covers_asset({"group_ids": [str(GROUP)]}, ASSET, {GROUP}) is True


def test_group_scope_does_not_cover_non_member():
    assert schedule_covers_asset({"group_ids": [str(GROUP)]}, ASSET, set()) is False


def test_empty_scope_covers_nothing():
    assert schedule_covers_asset({}, ASSET, set()) is False


def test_none_scope_is_treated_as_empty_not_as_everything():
    # Failing open here would report full coverage for a misconfigured schedule.
    assert schedule_covers_asset(None, ASSET, set()) is False


def test_malformed_asset_id_is_ignored_rather_than_raising():
    assert schedule_covers_asset({"asset_ids": ["not-a-uuid"]}, ASSET, set()) is False


def test_uuid_and_string_forms_both_match():
    assert schedule_covers_asset({"asset_ids": [ASSET]}, ASSET, set()) is True


def _asset(db_session, hostname, *, asset_id=None, discovery_enabled=True, platform=Platform.windows):
    asset = Asset(
        id=asset_id,
        hostname=hostname,
        platform=platform,
        discovery_enabled=discovery_enabled,
    )
    db_session.add(asset)
    db_session.flush()
    return asset


def _schedule(
    db_session,
    name,
    scope,
    *,
    enabled=True,
    next_run_at=NOW + timedelta(days=1),
    requires_approval=False,
    profile_platforms=None,
    probe_selection=None,
):
    profile = ScanProfile(
        name=f"{name}-profile",
        platforms=profile_platforms or [],
        mode=ScanMode.safe,
        probe_selection=probe_selection,
    )
    db_session.add(profile)
    db_session.flush()
    schedule = ScheduledScan(
        name=name,
        cron="0 0 * * *",
        profile_id=profile.id,
        scope=scope,
        enabled=enabled,
        next_run_at=next_run_at,
        requires_approval=requires_approval,
    )
    db_session.add(schedule)
    db_session.flush()
    return schedule


def test_compute_schedule_coverage_empty_estate_has_no_assets_mode(db_session):
    assert compute_schedule_coverage(db_session) == {
        "assets_total": 0,
        "assets_scheduled": 0,
        "assets_unscheduled": 0,
        "enabled_schedule_count": 0,
        "unscheduled_asset_ids": [],
        "detection_mode": "no_assets",
    }


def test_compute_schedule_coverage_aggregates_enabled_asset_and_group_scopes(db_session):
    explicit = _asset(db_session, "explicit")
    grouped = _asset(db_session, "grouped")
    unscheduled = _asset(db_session, "unscheduled")
    group = AssetGroup(name="scheduled-group", assets=[grouped])
    db_session.add(group)
    db_session.flush()
    _schedule(db_session, "explicit", {"asset_ids": [str(explicit.id)]})
    _schedule(db_session, "group", {"group_ids": [str(group.id)]})
    _schedule(db_session, "disabled-all", {"all_enabled": True}, enabled=False)
    db_session.commit()

    coverage = compute_schedule_coverage(db_session)

    assert coverage == {
        "assets_total": 3,
        "assets_scheduled": 2,
        "assets_unscheduled": 1,
        "enabled_schedule_count": 2,
        "unscheduled_asset_ids": [str(unscheduled.id)],
        "detection_mode": "partial",
    }


def test_compute_schedule_coverage_all_enabled_scope_is_automatic(db_session):
    _asset(db_session, "first")
    _asset(db_session, "second")
    _schedule(db_session, "all", {"all_enabled": True})
    db_session.commit()

    coverage = compute_schedule_coverage(db_session)

    assert coverage["assets_scheduled"] == 2
    assert coverage["assets_unscheduled"] == 0
    assert coverage["unscheduled_asset_ids"] == []
    assert coverage["detection_mode"] == "automatic"


def test_compute_schedule_coverage_disabled_schedules_leave_manual_only_mode(db_session):
    asset = _asset(db_session, "manual")
    _schedule(db_session, "disabled", {"all_enabled": True}, enabled=False)
    db_session.commit()

    coverage = compute_schedule_coverage(db_session)

    assert coverage["enabled_schedule_count"] == 0
    assert coverage["assets_scheduled"] == 0
    assert coverage["assets_unscheduled"] == 1
    assert coverage["unscheduled_asset_ids"] == [str(asset.id)]
    assert coverage["detection_mode"] == "manual_only"


def test_disabled_assets_are_outside_the_discovery_estate(db_session):
    enabled = _asset(db_session, "enabled")
    _asset(db_session, "disabled", discovery_enabled=False)
    schedule = _schedule(db_session, "all", {"all_enabled": True})
    db_session.commit()

    assert eligible_asset_ids_for_schedule(db_session, schedule) == {enabled.id}
    coverage = compute_schedule_coverage(db_session)
    assert coverage["assets_total"] == 1
    assert coverage["detection_mode"] == "automatic"


def test_schedule_without_next_run_is_not_ready_for_coverage(db_session):
    asset = _asset(db_session, "unset-next-run")
    schedule = _schedule(
        db_session,
        "unset-next-run",
        {"all_enabled": True},
        next_run_at=None,
    )
    db_session.commit()

    assert eligible_asset_ids_for_schedule(db_session, schedule) == set()
    assert compute_schedule_coverage(db_session)["unscheduled_asset_ids"] == [str(asset.id)]


def test_approval_gated_schedule_is_not_automatic(db_session):
    asset = _asset(db_session, "approval")
    schedule = _schedule(
        db_session,
        "approval",
        {"all_enabled": True},
        requires_approval=True,
    )
    db_session.commit()

    assert eligible_asset_ids_for_schedule(db_session, schedule) == set()
    assert compute_schedule_coverage(db_session)["unscheduled_asset_ids"] == [str(asset.id)]


def test_profile_platform_mismatch_is_not_automatic(db_session):
    asset = _asset(db_session, "windows")
    schedule = _schedule(
        db_session,
        "linux-only",
        {"all_enabled": True},
        profile_platforms=[Platform.rhel.value],
    )
    db_session.commit()

    assert eligible_asset_ids_for_schedule(db_session, schedule) == set()
    assert compute_schedule_coverage(db_session)["unscheduled_asset_ids"] == [str(asset.id)]


def test_profile_without_account_enumeration_capability_is_not_automatic(db_session):
    asset = _asset(db_session, "non-account-profile")
    schedule = _schedule(
        db_session,
        "non-account-profile",
        {"all_enabled": True},
        probe_selection={"probes": ["user_rights_assignment"]},
    )
    db_session.commit()

    assert eligible_asset_ids_for_schedule(db_session, schedule) == set()
    assert compute_schedule_coverage(db_session)["unscheduled_asset_ids"] == [str(asset.id)]


@pytest.mark.parametrize(
    ("scope", "profile_platforms", "probe_selection"),
    [
        ({}, None, None),
        ({"all_enabled": True}, [Platform.rhel.value], None),
        ({"all_enabled": True}, None, {"probes": ["user_rights_assignment"]}),
    ],
    ids=["invalid-scope", "platform-mismatch", "non-account-profile"],
)
def test_enabled_schedule_count_excludes_schedules_with_no_eligible_assets(
    db_session,
    scope,
    profile_platforms,
    probe_selection,
):
    _asset(db_session, "windows")
    _schedule(
        db_session,
        "enabled-but-ineligible",
        scope,
        profile_platforms=profile_platforms,
        probe_selection=probe_selection,
    )
    db_session.commit()

    coverage = compute_schedule_coverage(db_session)

    assert coverage["enabled_schedule_count"] == 0
    assert coverage["detection_mode"] == "manual_only"


def test_compute_schedule_coverage_caps_unscheduled_ids_at_one_hundred(db_session):
    assets = [
        _asset(db_session, f"unscheduled-{number}", asset_id=uuid.UUID(int=number + 1))
        for number in range(101)
    ]
    db_session.commit()

    coverage = compute_schedule_coverage(db_session)

    assert coverage["assets_total"] == 101
    assert coverage["assets_unscheduled"] == 101
    assert len(coverage["unscheduled_asset_ids"]) == 100
    assert set(coverage["unscheduled_asset_ids"]).issubset(
        {str(asset.id) for asset in assets}
    )
    assert coverage["detection_mode"] == "manual_only"
