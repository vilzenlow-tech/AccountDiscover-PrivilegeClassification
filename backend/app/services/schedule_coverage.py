"""Schedule coverage: is anything scanning automatically?

Scan coverage (lifecycle_coverage.py) reports that assets are stale. This
reports WHY: an asset with no enabled recurring scan will never become fresh on
its own, and detection for it is manual only.
"""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models.asset import Asset, AssetGroup
from app.models.job import ScheduledScan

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


def compute_schedule_coverage(db: Session) -> dict:
    """Report how much of the estate has automatic recurring discovery."""
    schedules = db.query(ScheduledScan).filter(ScheduledScan.enabled.is_(True)).all()

    membership: dict[uuid.UUID, set[uuid.UUID]] = {}
    for group in db.query(AssetGroup).all():
        for asset in group.assets:
            membership.setdefault(asset.id, set()).add(group.id)

    asset_ids = [row[0] for row in db.query(Asset.id).all()]
    unscheduled: list[str] = []
    for asset_id in asset_ids:
        groups = membership.get(asset_id, set())
        if not any(schedule_covers_asset(s.scope, asset_id, groups) for s in schedules):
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
        "enabled_schedule_count": len(schedules),
        "unscheduled_asset_ids": unscheduled[:_UNSCHEDULED_ID_CAP],
        "detection_mode": detection_mode,
    }
