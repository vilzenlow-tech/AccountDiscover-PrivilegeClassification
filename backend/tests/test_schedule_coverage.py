"""Schedule coverage answers 'is anything scanning automatically?'.

Scan coverage already reports that assets are stale. It never says WHY, and the
most common why is that no recurring scan exists at all. A dashboard that shows
staleness without naming the cause trains people to ignore it.
"""
import uuid

from app.services.schedule_coverage import schedule_covers_asset

ASSET = uuid.UUID("11111111-1111-1111-1111-111111111111")
OTHER = uuid.UUID("22222222-2222-2222-2222-222222222222")
GROUP = uuid.UUID("33333333-3333-3333-3333-333333333333")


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
