"""Account lifecycle detection.

Pure functions first (no DB, no clock), then a thin persistence wrapper.
Mirrors the compute_activity_status / recompute_all_activity split.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.models.account import Account
from app.models.account_lifecycle import (
    AccountLifecycleEvent,
    ExpectedAccountRule,
    LifecycleAssetState,
)
from app.models.enums import (
    PRIVILEGED_CLASSES,
    RENAME_DETECTION_PLATFORMS,
    EventDisposition,
    EventRisk,
    LifecycleEventType,
)
from app.models.notification import Notification
from app.services.lifecycle_core import (
    AccountKey,
    diff_accounts,
    event_risk,
    rule_matches,
)
from app.services.lifecycle_state import PriorState as PriorState
from app.services.lifecycle_state import (
    load_prior_account_state as load_prior_account_state,
)
from app.services.lifecycle_state import record_observation, sync_live_state
from app.services.scan_profile_defaults import canonical_probe_keys


def _active_rules(db: Session) -> list[ExpectedAccountRule]:
    return db.query(ExpectedAccountRule).filter(ExpectedAccountRule.active.is_(True)).all()


_NOTIFY_SEVERITY = {EventRisk.critical: "critical", EventRisk.high: "warning"}


def validated_probe_keys(probe_selection: object) -> frozenset[str] | None:
    """Validate persisted profile JSON and return its narrowing plan.

    Only ``None`` and an empty dictionary are full scans. Falsey values of any
    other shape are malformed rather than aliases for unrestricted execution.
    Probe keys saved before the shared-vocabulary rename are read through
    ``LEGACY_PROBE_KEY_ALIASES``, so old profiles keep narrowing correctly.
    """
    if probe_selection is None or probe_selection == {}:
        return None
    if not isinstance(probe_selection, dict):
        raise ValueError("Malformed probe selection: expected an object")
    selected = probe_selection.get("probes")
    if not isinstance(selected, list) or not all(
        isinstance(probe, str) for probe in selected
    ):
        raise ValueError("Malformed probe selection: 'probes' must be a list of strings")
    return frozenset(canonical_probe_keys(selected))


def enumeration_is_authoritative(
    probe_selection: dict | None,
    required_probes: tuple[str, ...],
) -> bool:
    """Whether a scan's probe selection enumerated the full account list.

    An unnarrowed scan always is. A narrowed scan is only authoritative when it
    ran every probe the collector declares as necessary for a complete account
    list. Anything unrecognised fails closed: a false 'account deleted' is a
    fire drill that teaches people to ignore the report.
    """
    try:
        selected = validated_probe_keys(probe_selection)
    except ValueError:
        return False
    if selected is None:
        return True
    if not required_probes:
        return False
    return set(required_probes).issubset(selected)


def collection_is_authoritative(
    probe_selection: object,
    required_probes: tuple[str, ...],
    probe_results: list,
    *,
    account_enumeration_complete: bool,
) -> bool:
    """Require configured coverage, successful evidence, and completeness."""
    if account_enumeration_complete is not True:
        return False
    if not required_probes or not enumeration_is_authoritative(
        probe_selection, required_probes
    ):
        return False
    for required in required_probes:
        matching = [result for result in probe_results if result.probe_key == required]
        if not matching or any(result.exit_code != 0 for result in matching):
            return False
    return True


def _asset_rule_tags(asset) -> dict:
    """Merge managed tag assignments with the legacy JSON tag map."""
    merged: dict[str, set[str]] = {}
    for key, value in (getattr(asset, "tags", None) or {}).items():
        values = value if isinstance(value, (list, tuple, set)) else [value]
        merged.setdefault(str(key), set()).update(str(item) for item in values)
    for assignment in getattr(asset, "tag_assignments", []) or []:
        tag = getattr(assignment, "tag", None)
        if tag is None or getattr(getattr(tag, "status", None), "value", "active") != "active":
            continue
        key = getattr(getattr(tag, "category", None), "value", None)
        if not key:
            continue
        values = {tag.tag_name}
        if tag.tag_code:
            values.add(tag.tag_code)
        merged.setdefault(key, set()).update(values)
    return merged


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
    if collection_mode != "live" or disposition is not EventDisposition.pending:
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
            body=(f"Risk {risk.value}. Detected by scan-delta; review and set a disposition."),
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
    connector_agent_job_id=None,
    connector_agent_result_id=None,
    collection_mode: str | None,
    probe_selection_active: bool,
    enumeration_authoritative: bool | None = None,
    account_enumeration_complete: bool = True,
    is_first_scan: bool,
    now: datetime,
) -> dict[str, int]:
    """Write events and live state after one successful inventory collection."""
    observed: dict[AccountKey, str | None] = {
        (account.account_name, account.auth_source): account.native_id for account in accounts
    }
    # Service-boundary callers pass actual probe authority. The None fallback
    # preserves the legacy direct-call contract for connector/test callers that
    # can only declare whether their payload was narrowed.
    full_enumeration = (
        not probe_selection_active
        if enumeration_authoritative is None
        else enumeration_authoritative
    )
    destructive = full_enumeration and account_enumeration_complete
    authoritative = record_observation(
        db,
        asset_id=asset.id,
        now=now,
        collection_mode=collection_mode,
        accounts_observed=len(observed),
        complete=account_enumeration_complete,
        full=full_enumeration,
        job_target_id=job_target_id,
        connector_agent_job_id=connector_agent_job_id,
        connector_agent_result_id=connector_agent_result_id,
    )
    if collection_mode != "live" or not observed:
        return {}
    if is_first_scan and not authoritative:
        return {}

    by_key = {(account.account_name, account.auth_source): account for account in accounts}
    counts: dict[str, int] = {}

    def emit(
        event_type,
        account,
        key,
        *,
        disposition,
        previous_name=None,
        rule_id=None,
        snapshot=None,
        native_id=None,
    ):
        account_id = snapshot.account_id if snapshot else getattr(account, "id", None)
        if account_id is not None:
            duplicate_query = db.query(AccountLifecycleEvent.id).filter(
                AccountLifecycleEvent.account_id == account_id,
                AccountLifecycleEvent.event_type == event_type,
            )
            if job_target_id is not None:
                duplicate_query = duplicate_query.filter(
                    AccountLifecycleEvent.job_target_id == job_target_id
                )
            elif connector_agent_result_id is not None:
                duplicate_query = duplicate_query.filter(
                    AccountLifecycleEvent.connector_agent_result_id == connector_agent_result_id
                )
            else:
                duplicate_query = duplicate_query.filter(AccountLifecycleEvent.detected_at == now)
            exists = duplicate_query.first()
            if exists is not None:
                return False
        privilege = (
            snapshot.privilege_classification if snapshot else account.privilege_classification
        )
        principal = snapshot.principal_type if snapshot else account.principal_type
        enabled = snapshot.enabled_status if snapshot else account.enabled_status
        privileged = privilege in PRIVILEGED_CLASSES
        db.add(
            AccountLifecycleEvent(
                account_id=account_id,
                asset_id=asset.id,
                asset_id_at_event=asset.id,
                asset_hostname_at_event=asset.hostname,
                asset_ip_address_at_event=getattr(asset, "ip_address", None),
                account_name=key[0],
                previous_account_name=previous_name,
                auth_source=key[1],
                platform=asset.platform,
                native_id=(
                    native_id
                    if native_id is not None
                    else snapshot.native_id
                    if snapshot
                    else getattr(account, "native_id", None)
                ),
                event_type=event_type,
                detected_at=now,
                job_id=job_id,
                job_target_id=job_target_id,
                connector_agent_job_id=connector_agent_job_id,
                connector_agent_result_id=connector_agent_result_id,
                privilege_classification_at_event=privilege,
                is_privileged_at_event=privileged,
                principal_type_at_event=principal,
                enabled_status_at_event=enabled,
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
            account.lifecycle_state = "present"
        checkpoint = db.get(LifecycleAssetState, asset.id)
        if checkpoint is None:
            checkpoint = LifecycleAssetState(asset_id=asset.id)
            db.add(checkpoint)
        checkpoint.authoritative_baseline_at = now
        sync_live_state(
            db,
            asset.id,
            by_key,
            set(),
            destructive=True,
            prior_snapshots={},
        )
        db.flush()
        return counts

    detect_renames = asset.platform in RENAME_DETECTION_PLATFORMS and destructive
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

    def emit_created(key):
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
                    asset_tags=_asset_rule_tags(asset),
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
        account.lifecycle_state = "present"

    for key in sorted(diff.created, key=lambda item: (item[0], item[1].value)):
        emit_created(key)

    for key in sorted(diff.replaced, key=lambda item: (item[0], item[1].value)):
        account = by_key[key]
        snapshot = prior.snapshots.get(key)
        if destructive and key not in prior.previously_gone:
            emit(
                LifecycleEventType.disappeared,
                account,
                key,
                disposition=EventDisposition.pending,
                snapshot=snapshot,
                native_id=prior.known[key],
            )
        emit_created(key)
        account.lifecycle_state = "present"

    for key in sorted(diff.reappeared, key=lambda item: (item[0], item[1].value)):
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

    if destructive:
        for key in sorted(diff.disappeared, key=lambda item: (item[0], item[1].value)):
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
                snapshot=prior.snapshots.get(key),
                native_id=prior.known.get(key),
            )
            gone.lifecycle_state = "disappeared"

    state_disappeared = diff.disappeared | {old_key for old_key, _ in diff.renamed}
    sync_live_state(
        db,
        asset.id,
        by_key,
        state_disappeared,
        destructive=destructive,
        prior_snapshots=prior.snapshots,
    )
    db.flush()
    return counts
