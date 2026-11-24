"""Durable live state and coverage observations for lifecycle detection."""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.models.account import Account
from app.models.account_lifecycle import (
    AccountLifecycleEvent,
    LifecycleAccountState,
    LifecycleAssetState,
    LifecycleObservation,
)
from app.models.enums import LifecycleEventType
from app.services.lifecycle_core import AccountKey


@dataclass(frozen=True)
class PriorAccountSnapshot:
    account_id: object | None
    native_id: str | None
    privilege_classification: object
    principal_type: object
    enabled_status: object
    lifecycle_state: str


@dataclass(frozen=True)
class PriorState:
    known: dict[AccountKey, str | None]
    previously_gone: set[AccountKey]
    snapshots: dict[AccountKey, PriorAccountSnapshot] = field(default_factory=dict)
    has_authoritative_baseline: bool = False


def load_prior_account_state(db: Session, asset_id) -> PriorState:
    """Load durable live lifecycle state before mutable inventory upserts."""
    checkpoint = db.get(LifecycleAssetState, asset_id)
    legacy_baseline_exists = False
    if checkpoint is None:
        legacy_baseline_exists = (
            db.query(AccountLifecycleEvent.id)
            .filter(
                AccountLifecycleEvent.asset_id_at_event == asset_id,
                AccountLifecycleEvent.event_type == LifecycleEventType.baseline,
                AccountLifecycleEvent.collection_mode.is_distinct_from("mock"),
            )
            .first()
            is not None
        )
    rows = (
        db.query(
            LifecycleAccountState.account_name,
            LifecycleAccountState.auth_source,
            LifecycleAccountState.native_id,
            LifecycleAccountState.lifecycle_state,
            LifecycleAccountState.account_id,
            LifecycleAccountState.privilege_classification,
            LifecycleAccountState.principal_type,
            LifecycleAccountState.enabled_status,
        )
        .filter(LifecycleAccountState.asset_id == asset_id)
        .all()
    )
    if not rows:
        rows = (
            db.query(
                Account.account_name,
                Account.auth_source,
                Account.native_id,
                Account.lifecycle_state,
                Account.id,
                Account.privilege_classification,
                Account.principal_type,
                Account.enabled_status,
            )
            .filter(
                Account.asset_id == asset_id,
                or_(
                    Account.collection_mode == "live",
                    Account.collection_mode.is_(None),
                ),
            )
            .all()
        )
    known: dict[AccountKey, str | None] = {}
    gone: set[AccountKey] = set()
    snapshots: dict[AccountKey, PriorAccountSnapshot] = {}
    for name, auth, native_id, state, account_id, privilege, principal, enabled in rows:
        key = (name, auth)
        known[key] = native_id
        snapshots[key] = PriorAccountSnapshot(
            account_id, native_id, privilege, principal, enabled, state
        )
        if state == "disappeared":
            gone.add(key)
    return PriorState(
        known=known,
        previously_gone=gone,
        snapshots=snapshots,
        has_authoritative_baseline=bool(
            (checkpoint and checkpoint.authoritative_baseline_at is not None)
            or legacy_baseline_exists
        ),
    )


def record_observation(
    db: Session,
    *,
    asset_id,
    now,
    collection_mode,
    accounts_observed,
    complete,
    full,
    job_target_id,
    connector_agent_job_id,
    connector_agent_result_id,
) -> bool:
    """Persist explicit eligibility facts and return authoritative status."""
    source_kind = "connector_agent_result" if connector_agent_result_id else "discovery_target"
    source_id = connector_agent_result_id or job_target_id
    eligible = bool(collection_mode == "live" and accounts_observed > 0 and complete and full)
    if source_id is None:
        return eligible
    reason = None
    if not eligible:
        reason = (
            "mock"
            if collection_mode != "live"
            else "empty"
            if accounts_observed == 0
            else "partial"
            if not complete
            else "narrowed"
        )
    exists = (
        db.query(LifecycleObservation.id)
        .filter(
            LifecycleObservation.source_kind == source_kind,
            LifecycleObservation.source_id == source_id,
            LifecycleObservation.asset_id == asset_id,
        )
        .first()
    )
    if exists is None:
        db.add(
            LifecycleObservation(
                asset_id=asset_id,
                observed_at=now,
                source_kind=source_kind,
                source_id=source_id,
                job_target_id=job_target_id,
                connector_agent_job_id=connector_agent_job_id,
                connector_agent_result_id=connector_agent_result_id,
                collection_mode=collection_mode or "unknown",
                accounts_observed=accounts_observed,
                account_enumeration_complete=complete,
                full_enumeration=full,
                lifecycle_succeeded=True,
                eligible=eligible,
                ineligible_reason=reason,
            )
        )
    return eligible


def sync_live_state(
    db: Session,
    asset_id,
    by_key: dict[AccountKey, object],
    disappeared: set[AccountKey],
    *,
    destructive: bool,
    prior_snapshots: dict[AccountKey, PriorAccountSnapshot],
) -> None:
    """Advance durable live state only inside the lifecycle savepoint."""
    existing = {
        (row.account_name, row.auth_source): row
        for row in db.query(LifecycleAccountState)
        .filter(LifecycleAccountState.asset_id == asset_id)
        .all()
    }
    for key, snapshot in prior_snapshots.items():
        if key in existing or key in by_key:
            continue
        row = LifecycleAccountState(
            asset_id=asset_id,
            account_id=snapshot.account_id,
            account_name=key[0],
            auth_source=key[1],
            native_id=snapshot.native_id,
            lifecycle_state=snapshot.lifecycle_state,
            privilege_classification=snapshot.privilege_classification,
            principal_type=snapshot.principal_type,
            enabled_status=snapshot.enabled_status,
        )
        db.add(row)
        existing[key] = row
    for key, account in by_key.items():
        row = existing.get(key)
        if row is None:
            row = LifecycleAccountState(
                asset_id=asset_id,
                account_name=key[0],
                auth_source=key[1],
                privilege_classification=account.privilege_classification,
                principal_type=account.principal_type,
                enabled_status=account.enabled_status,
            )
            db.add(row)
        row.account_id = getattr(account, "id", None)
        observed_native_id = getattr(account, "native_id", None)
        if observed_native_id is not None:
            row.native_id = observed_native_id
        row.lifecycle_state = "present"
        row.privilege_classification = account.privilege_classification
        row.principal_type = account.principal_type
        row.enabled_status = account.enabled_status
    if destructive:
        for key in disappeared:
            row = existing.get(key)
            if row is not None:
                row.lifecycle_state = "disappeared"
