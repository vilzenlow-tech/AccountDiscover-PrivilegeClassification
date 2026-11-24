"""Scan coverage.

A creation count without coverage is not evidence: "0 new privileged accounts"
is otherwise indistinguishable from "we scanned nothing".
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.account_lifecycle import LifecycleObservation
from app.models.asset import Asset

_STALE_ID_CAP = 100


def _validate_sla_days(sla_days: int) -> None:
    if sla_days < 0:
        raise ValueError("sla_days must be zero or greater")


def is_in_sla(last_success: datetime | None, *, now: datetime, sla_days: int) -> bool:
    """Return whether a successful scan falls within the inclusive SLA window."""
    _validate_sla_days(sla_days)
    if last_success is None:
        return False
    if last_success.tzinfo is None:
        last_success = last_success.replace(tzinfo=UTC)
    return last_success >= now - timedelta(days=sla_days)


def coverage_percent(in_sla: int, total: int) -> float:
    """Return the percentage of assets scanned within SLA."""
    if total <= 0:
        return 0.0
    return round(in_sla * 100.0 / total, 1)


def compute_coverage(
    db: Session, *, sla_days: int | None = None, now: datetime | None = None
) -> dict:
    """Compute current freshness from explicit eligible account observations."""
    now = now or datetime.now(UTC)
    sla_days = sla_days if sla_days is not None else get_settings().lifecycle_coverage_sla_days
    _validate_sla_days(sla_days)

    last_success = dict(
        db.query(LifecycleObservation.asset_id, func.max(LifecycleObservation.observed_at))
        .filter(LifecycleObservation.eligible.is_(True))
        .group_by(LifecycleObservation.asset_id)
        .all()
    )

    asset_ids = [
        row[0]
        for row in db.query(Asset.id)
        .filter(Asset.discovery_enabled.is_(True))
        .order_by(Asset.id)
        .all()
    ]
    in_sla, stale, never = 0, [], 0
    for asset_id in asset_ids:
        successful_at = last_success.get(asset_id)
        if successful_at is None:
            never += 1
            stale.append(str(asset_id))
        elif is_in_sla(successful_at, now=now, sla_days=sla_days):
            in_sla += 1
        else:
            stale.append(str(asset_id))

    return {
        "as_of": now.isoformat(),
        "basis": "latest_eligible_account_enumeration_freshness",
        "basis_definition": (
            "Current point-in-time freshness of the latest live, non-empty, "
            "complete, full account enumeration; not historical interval coverage."
        ),
        "sla_days": sla_days,
        "assets_total": len(asset_ids),
        "assets_in_sla": in_sla,
        "assets_stale": len(stale),
        "assets_never_scanned": never,
        "coverage_pct": coverage_percent(in_sla, len(asset_ids)),
        "stale_asset_ids": stale[:_STALE_ID_CAP],
    }
