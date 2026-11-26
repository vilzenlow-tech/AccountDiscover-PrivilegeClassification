"""Account lifecycle events, metrics, and disposition."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.account_lifecycle import AccountLifecycleEvent
from app.models.enums import (
    PLATFORM_SCOPE,
    EventDisposition,
    EventRisk,
    LifecycleEventType,
    Platform,
)
from app.schemas.common import Page
from app.schemas.lifecycle import (
    BulkDispositionRequest,
    DispositionRequest,
    LifecycleEventOut,
)
from app.security import Principal, get_current_principal, require_roles
from app.services.audit import log_action
from app.services.lifecycle_coverage import compute_coverage

router = APIRouter(prefix="/lifecycle", tags=["lifecycle"])

LifecycleScope = Literal["os", "db"]
CollectionMode = Literal["live", "mock"]

_OS_PLATFORMS = [platform for platform, scope in PLATFORM_SCOPE.items() if scope == "os"]
_DB_PLATFORMS = [platform for platform, scope in PLATFORM_SCOPE.items() if scope == "db"]


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        raise HTTPException(
            status_code=422, detail="date filters must include a timezone offset"
        )
    return value.astimezone(UTC)


def _apply_filters(
    query,
    *,
    event_type,
    is_privileged,
    risk,
    disposition,
    scope,
    platform,
    asset_id,
    date_from,
    date_to,
    collection_mode,
):
    if event_type is not None:
        query = query.filter(AccountLifecycleEvent.event_type == event_type)
    if is_privileged is not None:
        query = query.filter(AccountLifecycleEvent.is_privileged_at_event.is_(is_privileged))
    if risk is not None:
        query = query.filter(AccountLifecycleEvent.risk_at_event == risk)
    if disposition is not None:
        query = query.filter(AccountLifecycleEvent.disposition == disposition)
    if scope == "os":
        query = query.filter(AccountLifecycleEvent.platform.in_(_OS_PLATFORMS))
    elif scope == "db":
        query = query.filter(AccountLifecycleEvent.platform.in_(_DB_PLATFORMS))
    if platform is not None:
        query = query.filter(AccountLifecycleEvent.platform == platform)
    if asset_id is not None:
        query = query.filter(AccountLifecycleEvent.asset_id_at_event == asset_id)
    if date_from is not None:
        query = query.filter(AccountLifecycleEvent.detected_at >= _utc(date_from))
    if date_to is not None:
        query = query.filter(AccountLifecycleEvent.detected_at <= _utc(date_to))
    if collection_mode is not None:
        query = query.filter(AccountLifecycleEvent.collection_mode == collection_mode)
    else:
        query = query.filter(AccountLifecycleEvent.collection_mode.is_distinct_from("mock"))
    return query


def _daily_bucket(dialect_name: str):
    timestamp = AccountLifecycleEvent.detected_at
    if dialect_name == "postgresql":
        timestamp = func.timezone("UTC", timestamp)
    return func.date(timestamp)


def _pending_privileged_count(db: Session) -> int:
    """Return the unbounded actionable privileged-creation backlog."""
    return db.query(AccountLifecycleEvent).filter(
        AccountLifecycleEvent.event_type == LifecycleEventType.created,
        AccountLifecycleEvent.disposition == EventDisposition.pending,
        AccountLifecycleEvent.is_privileged_at_event.is_(True),
        AccountLifecycleEvent.collection_mode.is_distinct_from("mock"),
    ).count()


@router.get("/events", response_model=Page[LifecycleEventOut])
def list_events(
    event_type: LifecycleEventType | None = None,
    is_privileged: bool | None = None,
    risk: EventRisk | None = None,
    disposition: EventDisposition | None = None,
    scope: LifecycleScope | None = None,
    platform: Platform | None = None,
    asset_id: uuid.UUID | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    collection_mode: CollectionMode | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    if date_from is not None and date_to is not None and _utc(date_from) > _utc(date_to):
        raise HTTPException(status_code=422, detail="date_from must be before or equal to date_to")
    query = _apply_filters(
        db.query(AccountLifecycleEvent),
        event_type=event_type,
        is_privileged=is_privileged,
        risk=risk,
        disposition=disposition,
        scope=scope,
        platform=platform,
        asset_id=asset_id,
        date_from=date_from,
        date_to=date_to,
        collection_mode=collection_mode,
    )
    total = query.count()
    items = (
        query.order_by(AccountLifecycleEvent.detected_at.desc(), AccountLifecycleEvent.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.get("/metrics")
def metrics(
    window_days: int = Query(default=30, ge=1, le=365),
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    since = datetime.now(UTC) - timedelta(days=window_days)
    base = db.query(AccountLifecycleEvent).filter(
        AccountLifecycleEvent.detected_at >= since,
        AccountLifecycleEvent.collection_mode.is_distinct_from("mock"),
    )

    def count(**filters):
        query = base
        for attribute, value in filters.items():
            query = query.filter(getattr(AccountLifecycleEvent, attribute) == value)
        return query.count()

    created = count(event_type=LifecycleEventType.created)
    created_privileged = base.filter(
        AccountLifecycleEvent.event_type == LifecycleEventType.created,
        AccountLifecycleEvent.is_privileged_at_event.is_(True),
    ).count()
    pending_privileged = _pending_privileged_count(db)

    risk_rows = (
        base.with_entities(
            AccountLifecycleEvent.risk_at_event,
            func.count(AccountLifecycleEvent.id),
        )
        .group_by(AccountLifecycleEvent.risk_at_event)
        .all()
    )
    risk_counts = dict(risk_rows)

    created_rows = (
        base.filter(AccountLifecycleEvent.event_type == LifecycleEventType.created)
        .with_entities(
            AccountLifecycleEvent.platform,
            AccountLifecycleEvent.is_privileged_at_event,
            func.count(AccountLifecycleEvent.id),
        )
        .group_by(
            AccountLifecycleEvent.platform,
            AccountLifecycleEvent.is_privileged_at_event,
        )
        .all()
    )
    by_platform: dict[str, dict[str, int]] = {}
    by_scope = {
        "os": {"created": 0, "privileged": 0},
        "db": {"created": 0, "privileged": 0},
    }
    for platform, privileged, row_count in created_rows:
        platform_counts = by_platform.setdefault(platform.value, {"created": 0, "privileged": 0})
        platform_counts["created"] += row_count
        scope_counts = by_scope[PLATFORM_SCOPE[platform]]
        scope_counts["created"] += row_count
        if privileged:
            platform_counts["privileged"] += row_count
            scope_counts["privileged"] += row_count

    day = _daily_bucket(db.get_bind().dialect.name)
    series_rows = (
        base.filter(AccountLifecycleEvent.event_type == LifecycleEventType.created)
        .with_entities(
            day,
            AccountLifecycleEvent.is_privileged_at_event,
            func.count(AccountLifecycleEvent.id),
        )
        .group_by(day, AccountLifecycleEvent.is_privileged_at_event)
        .order_by(day)
        .all()
    )
    series: dict[str, dict[str, int | str]] = {}
    for date_value, privileged, row_count in series_rows:
        key = str(date_value)
        point = series.setdefault(key, {"date": key, "normal": 0, "privileged": 0})
        point["privileged" if privileged else "normal"] += row_count

    return {
        "window_days": window_days,
        "totals": {
            "created": created,
            "created_privileged": created_privileged,
            "created_normal": created - created_privileged,
            "disappeared": count(event_type=LifecycleEventType.disappeared),
            "renamed": count(event_type=LifecycleEventType.renamed),
            "pending": count(disposition=EventDisposition.pending),
            "pending_privileged": pending_privileged,
        },
        "by_risk": {risk.value: risk_counts.get(risk, 0) for risk in EventRisk},
        "by_scope": by_scope,
        "by_platform": [{"platform": key, **value} for key, value in sorted(by_platform.items())],
        "timeseries": [series[key] for key in sorted(series)],
        "coverage": compute_coverage(db),
    }


def _set_disposition(
    event: AccountLifecycleEvent, body: DispositionRequest, principal: Principal
) -> None:
    event.disposition = body.disposition
    event.disposition_at = datetime.now(UTC)
    event.disposition_by = principal.email
    event.disposition_note = body.note
    event.ticket_reference = body.ticket_reference


@router.post("/events/disposition-bulk")
def set_disposition_bulk(
    body: BulkDispositionRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_roles("admin", "security_analyst")),
):
    events = (
        db.query(AccountLifecycleEvent).filter(AccountLifecycleEvent.id.in_(body.event_ids)).all()
    )
    for event in events:
        _set_disposition(event, body, principal)
    log_action(
        db,
        "lifecycle.disposition_bulk",
        actor_id=principal.id,
        actor_email=principal.email,
        context={"count": len(events), "disposition": body.disposition.value},
    )
    db.commit()
    return {"updated": len(events)}


@router.post("/events/{event_id}/disposition", response_model=LifecycleEventOut)
def set_disposition(
    event_id: uuid.UUID,
    body: DispositionRequest,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_roles("admin", "security_analyst")),
):
    event = db.get(AccountLifecycleEvent, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Lifecycle event not found")
    _set_disposition(event, body, principal)
    log_action(
        db,
        "lifecycle.disposition",
        actor_id=principal.id,
        actor_email=principal.email,
        subject_type="lifecycle_event",
        subject_id=str(event_id),
        context={"disposition": body.disposition.value},
    )
    db.commit()
    db.refresh(event)
    return event
