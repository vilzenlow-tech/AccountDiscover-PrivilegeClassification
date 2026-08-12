"""Schedule coverage: is anything scanning automatically?

Scan coverage (lifecycle_coverage.py) reports that assets are stale. This
reports WHY: an asset with no enabled recurring scan will never become fresh on
its own, and detection for it is manual only.
"""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.collectors import get_collector
from app.models.asset import Asset
from app.models.job import ScanProfile, ScheduledScan
from app.services.lifecycle import enumeration_is_authoritative

_UNSCHEDULED_ID_CAP = 100


def _as_uuid(value: Any) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None


def schedule_covers_asset(
    scope: dict | None,
    asset_id: uuid.UUID,
    group_ids: set[uuid.UUID],
) -> bool:
    """Whether a schedule's scope selects this asset.

    A missing or empty scope covers nothing. Failing open here would report an
    estate as fully scheduled when a misconfigured schedule scans nothing.
    """
    if not scope:
        return False
    if scope.get("all_enabled"):
        return True
    for raw in scope.get("asset_ids", []) or []:
        if _as_uuid(raw) == asset_id:
            return True
    for raw in scope.get("group_ids", []) or []:
        parsed = _as_uuid(raw)
        if parsed is not None and parsed in group_ids:
            return True
    return False


def _profile_supports_asset(profile: ScanProfile, asset: Asset) -> bool:
    if profile.platforms and asset.platform.value not in set(profile.platforms):
        return False
    try:
        collector = get_collector(asset.platform)
    except ValueError:
        return False
    return enumeration_is_authoritative(
        profile.probe_selection,
        collector.account_enumeration_probes,
    )


def eligible_asset_ids_for_schedule(
    db: Session,
    schedule: ScheduledScan,
) -> set[uuid.UUID]:
    """Resolve exactly the account-capable targets dispatch may enqueue."""
    if (
        schedule.enabled is not True
        or schedule.next_run_at is None
        or schedule.requires_approval is True
        or not isinstance(schedule.scope, dict)
    ):
        return set()
    profile = db.get(ScanProfile, schedule.profile_id)
    if profile is None:
        return set()

    eligible: set[uuid.UUID] = set()
    for asset in db.query(Asset).filter(Asset.discovery_enabled.is_(True)).all():
        groups = {group.id for group in asset.groups}
        if schedule_covers_asset(schedule.scope, asset.id, groups) and _profile_supports_asset(
            profile, asset
        ):
            eligible.add(asset.id)
    return eligible


def compute_schedule_coverage(db: Session) -> dict:
    """Report how much of the estate has automatic recurring discovery."""
    schedules = db.query(ScheduledScan).all()
    scheduled_asset_ids: set[uuid.UUID] = set()
    ready_schedule_count = 0
    for schedule in schedules:
        asset_ids = eligible_asset_ids_for_schedule(db, schedule)
        if asset_ids:
            ready_schedule_count += 1
        scheduled_asset_ids.update(asset_ids)

    asset_ids = [
        row[0]
        for row in db.query(Asset.id).filter(Asset.discovery_enabled.is_(True)).all()
    ]
    unscheduled: list[str] = []
    for asset_id in asset_ids:
        if asset_id not in scheduled_asset_ids:
            unscheduled.append(str(asset_id))

    total = len(asset_ids)
    scheduled = total - len(unscheduled)
    if total == 0:
        detection_mode = "no_assets"
    elif scheduled == 0:
        detection_mode = "manual_only"
    elif unscheduled:
        detection_mode = "partial"
    else:
        detection_mode = "automatic"

    return {
        "assets_total": total,
        "assets_scheduled": scheduled,
        "assets_unscheduled": len(unscheduled),
        "enabled_schedule_count": ready_schedule_count,
        "unscheduled_asset_ids": unscheduled[:_UNSCHEDULED_ID_CAP],
        "detection_mode": detection_mode,
    }
