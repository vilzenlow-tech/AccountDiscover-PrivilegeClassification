"""Account lifecycle detection.

Pure functions first (no DB, no clock), then a thin persistence wrapper.
Mirrors the compute_activity_status / recompute_all_activity split.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.account import Account
from app.models.account_lifecycle import AccountLifecycleEvent, ExpectedAccountRule
from app.models.enums import (
    PRIVILEGED_CLASSES,
    RENAME_DETECTION_PLATFORMS,
    AuthSource,
    EventDisposition,
    EventRisk,
    LifecycleEventType,
    Platform,
    PrincipalType,
)
from app.models.notification import Notification

# An account is identified within one asset by name + auth source.
AccountKey = tuple[str, AuthSource]

_HIGH_VALUE_CRITICALITY = {"high", "crit"}
_HIGH_VALUE_ENVIRONMENT = {"prod"}


@dataclass(frozen=True)
class LifecycleDiff:
    created: set[AccountKey] = field(default_factory=set)
    disappeared: set[AccountKey] = field(default_factory=set)
    reappeared: set[AccountKey] = field(default_factory=set)
    renamed: list[tuple[AccountKey, AccountKey]] = field(default_factory=list)


def diff_accounts(
    observed: dict[AccountKey, str | None],
    known: dict[AccountKey, str | None],
    previously_gone: set[AccountKey],
    *,
    detect_renames: bool = False,
) -> LifecycleDiff:
    """Compare an observed account set against what was known for one asset.

    ``observed`` and ``known`` map account key -> native_id (or None).
    ``previously_gone`` is the set of keys already marked disappeared, so a
    returning account is reported as reappeared rather than created again.

    A rename consumes exactly one created and one disappeared entry, replacing
    a misleading delete+create pair with a single accurate event.
    """
    created = set(observed) - set(known)
    disappeared = (set(known) - set(observed)) - previously_gone
    reappeared = set(observed) & previously_gone
    renamed: list[tuple[AccountKey, AccountKey]] = []

    if detect_renames:
        gone_by_native_id: dict[str, AccountKey] = {}
        for key in disappeared:
            native_id = known.get(key)
            if native_id:
                gone_by_native_id.setdefault(native_id, key)

        for new_key in sorted(created):
            native_id = observed.get(new_key)
            if native_id and native_id in gone_by_native_id:
                old_key = gone_by_native_id.pop(native_id)
                renamed.append((old_key, new_key))
                created.discard(new_key)
                disappeared.discard(old_key)

    return LifecycleDiff(
        created=created, disappeared=disappeared, reappeared=reappeared, renamed=renamed
    )


def event_risk(
    is_privileged: bool,
    criticality: str | None,
    environment: str | None,
) -> EventRisk:
    """Rank an event by privilege against asset value.

    Assets with no criticality or environment fall to the non-high-value
    branch, which under-reports risk. Asset classification hygiene is a
    prerequisite for trustworthy severity.
    """
    high_value = (
        (criticality or "").lower() in _HIGH_VALUE_CRITICALITY
        or (environment or "").lower() in _HIGH_VALUE_ENVIRONMENT
    )
    if is_privileged and high_value:
        return EventRisk.critical
    if is_privileged:
        return EventRisk.high
    if high_value:
        return EventRisk.medium
    return EventRisk.low


def rule_matches(
    rule: Any,
    *,
    account_name: str,
    principal_type: PrincipalType,
    platform: Platform,
    asset_id: str,
    asset_tags: dict,
    now: datetime,
) -> bool:
    """Whether an approved expected-account rule covers this account.

    Uses fnmatch globs, never regex: user-supplied regex evaluated against
    every account name on every scan is a ReDoS vector.
    """
    if not rule.active:
        return False
    if rule.expires_at is not None and rule.expires_at <= now:
        return False
    if not fnmatch.fnmatchcase(account_name, rule.account_name_glob):
        return False

    allowed_types = rule.match_principal_types
    if allowed_types and principal_type.value not in allowed_types:
        return False

    target = rule.target or {}
    scope = rule.scope
    if scope == "global":
        return True
    if scope == "platform":
        return target.get("platform") == platform.value
    if scope == "asset":
        return str(target.get("asset_id")) == str(asset_id)
    if scope == "asset_group":
        return str(asset_id) in {str(item) for item in target.get("asset_ids", [])}
    if scope == "tag":
        return (asset_tags or {}).get(target.get("key")) == target.get("value")
    return False


@dataclass(frozen=True)
class PriorState:
    known: dict[AccountKey, str | None]
    previously_gone: set[AccountKey]


def load_prior_account_state(db: Session, asset_id) -> PriorState:
    """Snapshot an asset's account keys before account upserts run."""
    rows = (
        db.query(
            Account.account_name,
            Account.auth_source,
            Account.native_id,
            Account.lifecycle_state,
        )
        .filter(Account.asset_id == asset_id)
        .all()
    )
    known: dict[AccountKey, str | None] = {}
    previously_gone: set[AccountKey] = set()
    for name, auth_source, native_id, state in rows:
        key = (name, auth_source)
        known[key] = native_id
        if state == "disappeared":
            previously_gone.add(key)
    return PriorState(known=known, previously_gone=previously_gone)


def _active_rules(db: Session) -> list[ExpectedAccountRule]:
    return db.query(ExpectedAccountRule).filter(ExpectedAccountRule.active.is_(True)).all()


_NOTIFY_SEVERITY = {EventRisk.critical: "critical", EventRisk.high: "warning"}


def _maybe_notify(
    db: Session,
    *,
    asset,
    account_name: str,
    risk: EventRisk,
    disposition: EventDisposition,
    collection_mode: str | None,
) -> None:
    """Notify only for actionable, high-risk privileged creations."""
    if collection_mode == "mock" or disposition is not EventDisposition.pending:
        return
    severity = _NOTIFY_SEVERITY.get(risk)
    if severity is None:
        return
    title = f"New privileged account '{account_name}' on {asset.hostname}"[:255]
    db.add(
        Notification(
            kind="lifecycle.privileged_account_created",
            severity=severity,
            title=title,
            body=(
                f"Risk {risk.value}. Detected by scan-delta; "
                "review and set a disposition."
            ),
            context={
                "asset_id": str(asset.id),
                "account_name": account_name,
                "hostname": asset.hostname,
                "risk": risk.value,
            },
        )
    )


def record_lifecycle_events(
    db: Session,
    *,
    asset,
    accounts: list,
    prior: PriorState,
    job_id,
    job_target_id,
    collection_mode: str | None,
    probe_selection_active: bool,
    is_first_scan: bool,
    now: datetime,
) -> dict[str, int]:
    """Write events after a successful full or narrowed account collection."""
    observed: dict[AccountKey, str | None] = {
        (account.account_name, account.auth_source): account.native_id
        for account in accounts
    }
    if not observed:
        return {}

    by_key = {(account.account_name, account.auth_source): account for account in accounts}
    counts: dict[str, int] = {}

    def emit(event_type, account, key, *, disposition, previous_name=None, rule_id=None):
        account_id = getattr(account, "id", None)
        if account_id is not None:
            duplicate_query = db.query(AccountLifecycleEvent.id).filter(
                AccountLifecycleEvent.account_id == account_id,
                AccountLifecycleEvent.event_type == event_type,
            )
            if job_target_id is not None:
                duplicate_query = duplicate_query.filter(
                    AccountLifecycleEvent.job_target_id == job_target_id
                )
            else:
                duplicate_query = duplicate_query.filter(
                    AccountLifecycleEvent.detected_at == now
                )
            exists = duplicate_query.first()
            if exists is not None:
                return False
        privileged = account.privilege_classification in PRIVILEGED_CLASSES
        db.add(
            AccountLifecycleEvent(
                account_id=account_id,
                asset_id=asset.id,
                account_name=key[0],
                previous_account_name=previous_name,
                auth_source=key[1],
                platform=asset.platform,
                native_id=getattr(account, "native_id", None),
                event_type=event_type,
                detected_at=now,
                job_id=job_id,
                job_target_id=job_target_id,
                privilege_classification_at_event=account.privilege_classification,
                is_privileged_at_event=privileged,
                principal_type_at_event=account.principal_type,
                enabled_status_at_event=account.enabled_status,
                asset_criticality_at_event=getattr(asset, "criticality", None),
                asset_environment_at_event=getattr(asset, "environment", None),
                risk_at_event=event_risk(
                    privileged,
                    getattr(asset, "criticality", None),
                    getattr(asset, "environment", None),
                ),
                collection_mode=collection_mode,
                disposition=disposition,
                suppressed_by_rule_id=rule_id,
            )
        )
        counts[event_type.value] = counts.get(event_type.value, 0) + 1
        return True

    if is_first_scan:
        for key, account in by_key.items():
            emit(
                LifecycleEventType.baseline,
                account,
                key,
                disposition=EventDisposition.not_applicable,
            )
        db.flush()
        return counts

    detect_renames = (
        asset.platform in RENAME_DETECTION_PLATFORMS and not probe_selection_active
    )
    diff = diff_accounts(
        observed,
        prior.known,
        prior.previously_gone,
        detect_renames=detect_renames,
    )

    try:
        rules = _active_rules(db)
    except SQLAlchemyError:
        # A database error can leave a PostgreSQL transaction unusable. Do not
        # conceal it by continuing toward an event write that cannot persist.
        raise
    except Exception:
        # Rule evaluation outages must fail toward visibility: created events
        # remain pending rather than disappearing with the suppression system.
        rules = []

    for key in sorted(diff.created):
        account = by_key[key]
        disposition = EventDisposition.pending
        rule_id = None
        try:
            for rule in rules:
                if rule_matches(
                    rule,
                    account_name=key[0],
                    principal_type=account.principal_type,
                    platform=asset.platform,
                    asset_id=str(asset.id),
                    asset_tags=getattr(asset, "tags", None) or {},
                    now=now,
                ):
                    disposition = EventDisposition.auto_suppressed
                    rule_id = rule.id
                    break
        except Exception:
            disposition = EventDisposition.pending
            rule_id = None
        emitted = emit(
            LifecycleEventType.created,
            account,
            key,
            disposition=disposition,
            rule_id=rule_id,
        )
        if emitted and account.privilege_classification in PRIVILEGED_CLASSES:
            _maybe_notify(
                db,
                asset=asset,
                account_name=key[0],
                risk=event_risk(
                    True,
                    getattr(asset, "criticality", None),
                    getattr(asset, "environment", None),
                ),
                disposition=disposition,
                collection_mode=collection_mode,
            )

    for key in sorted(diff.reappeared):
        account = by_key[key]
        emit(
            LifecycleEventType.reappeared,
            account,
            key,
            disposition=EventDisposition.pending,
        )
        account.lifecycle_state = "present"

    for old_key, new_key in diff.renamed:
        account = by_key[new_key]
        emit(
            LifecycleEventType.renamed,
            account,
            new_key,
            disposition=EventDisposition.pending,
            previous_name=old_key[0],
        )
        old = (
            db.query(Account)
            .filter(
                Account.asset_id == asset.id,
                Account.account_name == old_key[0],
                Account.auth_source == old_key[1],
            )
            .first()
        )
        if old is not None:
            old.lifecycle_state = "disappeared"
        account.lifecycle_state = "present"

    if not probe_selection_active:
        for key in sorted(diff.disappeared):
            gone = (
                db.query(Account)
                .filter(
                    Account.asset_id == asset.id,
                    Account.account_name == key[0],
                    Account.auth_source == key[1],
                )
                .first()
            )
            if gone is None:
                continue
            emit(
                LifecycleEventType.disappeared,
                gone,
                key,
                disposition=EventDisposition.pending,
            )
            gone.lifecycle_state = "disappeared"

    db.flush()
    return counts
