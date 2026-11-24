"""Ingest completed connector-agent result payloads into canonical tables."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.collectors.base import NormalizedAccount, NormalizedEntitlement
from app.models.account import Account, AccountEntitlement
from app.models.asset import Asset
from app.models.connector_agent import ConnectorAgentJob, ConnectorAgentResult
from app.models.enums import (
    PRIVILEGE_SEVERITY,
    AuthSource,
    EnabledStatus,
    InteractiveStatus,
    Platform,
    PrincipalType,
)
from app.models.finding import PrivilegeFinding
from app.models.notification import Notification
from app.models.rule import ClassificationRule
from app.rules_engine.engine import RulesEngine, RuleSpec
from app.services.lifecycle import load_prior_account_state, record_lifecycle_events

_WINDOWS_DATE_RE = re.compile(r"^/Date\\(([-0-9]+)\\)/$")
_MAX_AGENT_FUTURE_SKEW = timedelta(minutes=5)
log = structlog.get_logger("adpct.connector_ingestion")


def ingest_connector_result(db: Session, result: ConnectorAgentResult) -> None:
    """Persist agent-discovered accounts so the normal Accounts UI can show them."""
    payload = result.payload or {}
    target_results = payload.get("target_results")
    if not isinstance(target_results, list):
        return

    for target, asset in _claim_connector_targets(db, target_results):
        collection_mode = _collection_mode(target.get("collection_mode"))
        enumeration_complete = target.get("account_enumeration_complete") is True
        full_enumeration = target.get("full_enumeration") is True
        prior = load_prior_account_state(db, asset.id)
        observations = [a for a in target.get("accounts") or [] if isinstance(a, dict)]
        normalized = [_normalized_account(a) for a in observations]
        complete = target.get("coverage", {}).get("entitlements", "complete") == "complete"
        partial_status = target.get("status") == "partial_success"
        accounts = _upsert_accounts(
            db,
            asset,
            normalized,
            collection_mode=collection_mode,
            replace_entitlements=complete,
            observations=observations,
            partial=partial_status or not complete,
        )
        # Classify before lifecycle recording so a newly privileged account is
        # recognised (and alerted) even when entitlement coverage is partial;
        # partial coverage may only escalate an established classification.
        _classify_accounts(db, result.job_id, accounts, normalized, partial=not complete)
        from app.services.password_policy_ingestion import ingest_agent_policies

        ingest_agent_policies(
            db, asset, accounts, target.get("password_policies") or [],
            result.job_id, partial=partial_status,
        )
        db.flush()
        lifecycle_savepoint = db.begin_nested()
        try:
            job = db.get(ConnectorAgentJob, result.job_id) if result.job_id else None
            observed_at = _trusted_observed_at(target.get("scanned_at"), datetime.now(UTC))
            record_lifecycle_events(
                db,
                asset=asset,
                accounts=accounts,
                prior=prior,
                job_id=job.discovery_job_id if job else None,
                job_target_id=None,
                connector_agent_job_id=result.job_id,
                connector_agent_result_id=result.id,
                collection_mode=collection_mode,
                probe_selection_active=not full_enumeration,
                account_enumeration_complete=enumeration_complete,
                is_first_scan=not prior.has_authoritative_baseline,
                now=observed_at,
            )
            db.flush()
            lifecycle_savepoint.commit()
        except Exception as exc:
            lifecycle_savepoint.rollback()
            log.exception(
                "connector.lifecycle_error",
                connector_agent_result_id=str(result.id),
                asset_id=str(asset.id),
            )
            db.add(
                Notification(
                    kind="lifecycle.processing_failed",
                    severity="warning",
                    title=f"Lifecycle processing failed for {asset.hostname}"[:255],
                    body="Connector inventory was saved, but lifecycle processing must be retried.",
                    context={
                        "asset_id": str(asset.id),
                        "connector_agent_result_id": str(result.id),
                        "error": str(exc)[:1024],
                    },
                )
            )


def _connector_identity_key(target: dict) -> str:
    """Return the stable pre-resolution lock identity for one connector target."""
    supplied_id = target.get("asset_id")
    if supplied_id:
        try:
            return f"asset:{uuid.UUID(str(supplied_id))}"
        except (TypeError, ValueError) as exc:
            raise ValueError("connector target asset_id must be a UUID") from exc
    hostname = str(target.get("hostname") or target.get("ip_address") or "unknown").strip()
    return f"host:{hostname.casefold()}|instance:"


def _connector_identity_lock_statement(identity_key: str):
    """Build a transaction-scoped PostgreSQL lock for fallback identities."""
    return text("SELECT pg_advisory_xact_lock(hashtextextended(:identity_key, 0))").bindparams(
        identity_key=identity_key
    )


def _successful_targets_in_lock_order(target_results: list) -> list[dict]:
    """Return successful targets in stable pre-resolution identity order."""
    prepared: list[tuple[str, dict]] = []
    for target in target_results:
        if not isinstance(target, dict) or target.get("status") not in {"success", "partial_success"}:
            continue
        prepared.append((_connector_identity_key(target), target))
    return [target for _, target in sorted(prepared, key=lambda item: item[0])]


def _claim_connector_targets(db: Session, target_results: list) -> list[tuple[dict, Asset]]:
    """Resolve identities, then claim every asset row in UUID order."""
    targets = _successful_targets_in_lock_order(target_results)
    if db.get_bind().dialect.name == "postgresql":
        for identity_key in sorted({_connector_identity_key(target) for target in targets}):
            db.execute(_connector_identity_lock_statement(identity_key))

    resolved = [(target, _upsert_asset(db, target)) for target in targets]
    if not resolved:
        return []
    db.flush()
    asset_ids = sorted({asset.id for _, asset in resolved})
    locked = db.execute(
        select(Asset).where(Asset.id.in_(asset_ids)).order_by(Asset.id).with_for_update()
    ).scalars()
    by_id = {asset.id: asset for asset in locked}
    if len(by_id) != len(asset_ids):
        raise ValueError("connector target asset disappeared while being claimed")

    claimed = []
    for target, asset in resolved:
        locked_asset = by_id[asset.id]
        _apply_asset_payload(locked_asset, target)
        claimed.append((target, locked_asset))
    db.flush()
    return sorted(
        claimed,
        key=lambda item: (str(item[1].id), _connector_identity_key(item[0])),
    )


def _collection_mode(value: Any) -> str:
    """Normalize connector provenance while retaining legacy live payloads."""
    if value is None:
        return "live"
    return value if isinstance(value, str) and value in {"live", "mock"} else "unknown"


def _trusted_observed_at(value: Any, received_at: datetime) -> datetime:
    """Use agent time unless it is naive, invalid, or materially future-dated."""
    parsed = _parse_datetime(value)
    if parsed is None or parsed.tzinfo is None:
        return received_at
    parsed = parsed.astimezone(UTC)
    if parsed > received_at + _MAX_AGENT_FUTURE_SKEW:
        return received_at
    return parsed


def _upsert_asset(db: Session, target: dict) -> Asset:
    hostname = str(target.get("hostname") or target.get("ip_address") or "unknown").strip()
    platform = _enum(Platform, target.get("platform"), Platform.windows)
    supplied_id = target.get("asset_id")
    asset = None
    if supplied_id:
        try:
            asset = db.get(Asset, uuid.UUID(str(supplied_id)))
        except (TypeError, ValueError):
            raise ValueError("Agent result has an invalid asset_id") from None
        if asset is None:
            raise ValueError("Agent result references an unknown asset_id")
        if asset.platform != platform:
            raise ValueError("Agent result platform does not match its asset")
    else:
        asset = (
            db.query(Asset)
            .filter(Asset.hostname == hostname, Asset.instance.is_(None), Asset.platform == platform)
            .order_by(Asset.id)
            .first()
        )
    if asset is None:
        asset = Asset(hostname=hostname, platform=platform, discovery_enabled=True)
        db.add(asset)
        db.flush()
    return asset


def _apply_asset_payload(asset: Asset, target: dict) -> None:
    """Apply mutable connector inventory only after the asset row is claimed."""
    asset.platform = _enum(Platform, target.get("platform"), Platform.windows)
    if target.get("ip_address"):
        asset.ip_address = str(target.get("ip_address"))
    asset.connection_type = "connector_agent"


def _normalized_account(data: dict) -> NormalizedAccount:
    auth_source = _enum(AuthSource, data.get("auth_source"), AuthSource.unknown)
    account_name = str(data.get("account_name") or "")
    if auth_source == AuthSource.local and "\\" in account_name:
        account_name = account_name.rsplit("\\", 1)[-1]
    return NormalizedAccount(
        account_name=account_name,
        source_type=str(data.get("source_type") or "connector_agent"),
        principal_type=_enum(PrincipalType, data.get("principal_type"), PrincipalType.unknown),
        auth_source=auth_source,
        enabled_status=_enum(EnabledStatus, data.get("enabled_status"), EnabledStatus.unknown),
        interactive_status=_enum(
            InteractiveStatus, data.get("interactive_status"), InteractiveStatus.unknown
        ),
        last_login=_parse_datetime(data.get("last_login")),
        password_last_changed=_parse_datetime(data.get("password_last_changed")),
        password_expires_at=_parse_datetime(data.get("password_expires_at")),
        account_expires_at=_parse_datetime(data.get("account_expires_at")),
        platform_created_at=_parse_datetime(data.get("platform_created_at")),
        never_logged_in=data.get("never_logged_in"),
        last_login_source=data.get("last_login_source"),
        is_shared=bool(data.get("is_shared") or False),
        password_never_expires=bool(data.get("password_never_expires") or False),
        native_id=(
            str(data.get("native_id"))
            if data.get("native_id")
            else str((data.get("evidence_summary") or {}).get("sid"))
            if (data.get("evidence_summary") or {}).get("sid")
            else None
        ),
        owner=data.get("owner"),
        evidence_summary=data.get("evidence_summary") or {},
        entitlements=[
            NormalizedEntitlement(
                kind=str(ent.get("kind") or "unknown"),
                name=str(ent.get("name") or ""),
                scope=ent.get("scope"),
                source=ent.get("source"),
                inherited=bool(ent.get("inherited") or False),
                via=ent.get("via"),
                attributes=ent.get("attributes") or {},
            )
            for ent in (data.get("entitlements") or [])
            if isinstance(ent, dict)
        ],
        win_interactive_confidence=int(data.get("win_interactive_confidence") or 0),
        win_interactive_detection_method=data.get("win_interactive_detection_method"),
        win_interactive_evidence=data.get("win_interactive_evidence"),
        win_allows_local_logon=data.get("win_allows_local_logon"),
        win_allows_remote_interactive=data.get("win_allows_remote_interactive"),
        win_allows_service_logon=data.get("win_allows_service_logon"),
        win_allows_batch_logon=data.get("win_allows_batch_logon"),
        win_allows_network_logon=data.get("win_allows_network_logon"),
        win_last_observed_logon_type=data.get("win_last_observed_logon_type"),
        win_review_required_reason=data.get("win_review_required_reason"),
        principal_source=str(data.get("principal_source"))
        if data.get("principal_source") is not None
        else None,
    )


def _upsert_accounts(
    db: Session,
    asset: Asset,
    normalized: list[NormalizedAccount],
    *,
    collection_mode: str,
    replace_entitlements: bool = True,
    observations=None,
    partial=False,
) -> list[Account]:
    rows: list[Account] = []
    now = datetime.now(UTC)
    for index, na in enumerate(normalized):
        if not na.account_name:
            continue
        existing = (
            db.query(Account)
            .filter(
                Account.asset_id == asset.id,
                Account.account_name == na.account_name,
                Account.auth_source == na.auth_source,
            )
            .first()
        )
        if existing is None:
            acc = Account(asset_id=asset.id, platform=asset.platform, discovered_at=now)
            db.add(acc)
        else:
            acc = existing
        preserve_live_lifecycle = bool(
            existing and collection_mode != "live" and existing.collection_mode in {None, "live"}
        )
        previous = {c.name: getattr(acc, c.name) for c in Account.__table__.columns} if partial else {}
        acc.platform = asset.platform
        acc.source_type = na.source_type
        acc.account_name = na.account_name
        acc.principal_type = na.principal_type
        acc.auth_source = na.auth_source
        acc.enabled_status = na.enabled_status
        acc.interactive_status = na.interactive_status
        for field in ("password_last_changed", "password_expires_at", "account_expires_at", "platform_created_at", "never_logged_in"):
            if getattr(na, field) is not None:
                setattr(acc, field, getattr(na, field))
        if na.last_login is not None:
            acc.last_login = na.last_login
        acc.last_login_source = na.last_login_source
        acc.is_shared = na.is_shared
        acc.password_never_expires = na.password_never_expires
        acc.owner = na.owner
        acc.evidence_summary = na.evidence_summary
        acc.principal_source = na.principal_source
        acc.interactive_confidence = na.win_interactive_confidence or None
        acc.interactive_detection_method = na.win_interactive_detection_method
        acc.interactive_evidence_summary = na.win_interactive_evidence
        acc.allows_local_logon = na.win_allows_local_logon
        acc.allows_remote_interactive_logon = na.win_allows_remote_interactive
        acc.allows_service_logon = na.win_allows_service_logon
        acc.allows_batch_logon = na.win_allows_batch_logon
        acc.allows_network_logon = na.win_allows_network_logon
        acc.interactive_last_observed_logon_type = (
            str(na.win_last_observed_logon_type)
            if na.win_last_observed_logon_type is not None
            else None
        )
        acc.review_required_reason = na.win_review_required_reason
        if partial:
            observed = observations[index] if observations else {}
            for field in ("principal_type", "enabled_status", "interactive_status", "last_login_source", "owner",
                          "password_never_expires", "is_shared", "principal_source"):
                if field not in observed or getattr(acc, field) in (None, "unknown"):
                    if previous.get(field) is not None:
                        setattr(acc, field, previous[field])
            acc.evidence_summary = {**(previous.get("evidence_summary") or {}), **(na.evidence_summary or {})}
        if not preserve_live_lifecycle:
            acc.native_id = na.native_id
            acc.collection_mode = collection_mode
        acc.updated_at = now
        db.flush()

        if replace_entitlements:
            db.query(AccountEntitlement).filter(AccountEntitlement.account_id == acc.id).delete()
        for ent in na.entitlements:
            if not replace_entitlements and db.query(AccountEntitlement).filter_by(account_id=acc.id, kind=ent.kind, name=ent.name, scope=ent.scope).first():
                continue
            db.add(AccountEntitlement(
                account_id=acc.id,
                kind=ent.kind,
                name=ent.name,
                scope=ent.scope,
                source=ent.source,
                inherited=ent.inherited,
                via=ent.via,
                attributes=ent.attributes or {},
            ))
        rows.append(acc)
    db.flush()
    return rows


def _classify_accounts(
    db: Session,
    connector_agent_job_id,
    accounts: list[Account],
    normalized: list[NormalizedAccount],
    *,
    partial: bool = False,
) -> None:
    """Classify agent accounts; partial entitlement coverage may only escalate.

    Mirrors the central path (``scan_persistence._evaluate_and_write_findings``):
    an incomplete grant set can raise a classification (so a newly privileged
    account is classified before lifecycle recording) but never lowers one.
    """
    rules_db = db.query(ClassificationRule).filter(ClassificationRule.enabled.is_(True)).all()
    engine = RulesEngine(
        [
            RuleSpec(
                id=str(r.id),
                rule_key=r.rule_key,
                name=r.name,
                platform=r.platform.value if r.platform else None,
                predicate=r.predicate,
                classify_as=r.classify_as,
                confidence=r.confidence,
                risk_modifier=r.risk_modifier,
                explanation_template=r.explanation_template,
                priority=r.priority,
                version=r.version,
            )
            for r in rules_db
        ]
    )
    for acc, na in zip(accounts, normalized, strict=False):
        evaluated = engine.evaluate(na)
        previous_severity = PRIVILEGE_SEVERITY.get(acc.privilege_classification, 0)
        previous_confidence = acc.privilege_confidence or 0
        previous_risk = acc.risk_score or 0
        if not partial or PRIVILEGE_SEVERITY.get(evaluated.winning_classification, 0) >= previous_severity:
            acc.privilege_classification = evaluated.winning_classification
        if not partial or evaluated.matches:
            acc.privilege_confidence = (
                max(previous_confidence, evaluated.winning_confidence)
                if partial
                else evaluated.winning_confidence
            )
            acc.risk_score = max(previous_risk, evaluated.risk_score) if partial else evaluated.risk_score

        if connector_agent_job_id:
            db.query(PrivilegeFinding).filter(
                PrivilegeFinding.connector_agent_job_id == connector_agent_job_id,
                PrivilegeFinding.account_id == acc.id,
            ).delete()

        winning_idx = -1
        if evaluated.matches:
            winning_idx = max(
                range(len(evaluated.matches)),
                key=lambda i: (
                    PRIVILEGE_SEVERITY.get(evaluated.matches[i].classification, 0),
                    evaluated.matches[i].confidence,
                ),
            )
            best = evaluated.matches[winning_idx]
            best_severity = PRIVILEGE_SEVERITY.get(best.classification, 0)
            # A partial result's winner only takes over when it does not lower
            # the established classification (same rule as the central path).
            best_applies = not partial or best_severity > previous_severity or (
                best_severity == previous_severity
                and best.confidence >= previous_confidence
                and best.risk_score >= previous_risk
            )
            for idx, match in enumerate(evaluated.matches):
                db.add(
                    PrivilegeFinding(
                        job_id=None,
                        connector_agent_job_id=connector_agent_job_id,
                        account_id=acc.id,
                        rule_id=uuid.UUID(match.rule.id),
                        rule_key=match.rule.rule_key,
                        rule_version=match.rule.version,
                        classification=match.classification,
                        confidence=match.confidence,
                        risk_score=match.risk_score,
                        is_winning=(idx == winning_idx and best_applies),
                        direct=match.direct,
                        inheritance_path=match.inheritance_path,
                        explanation=match.explanation,
                        matched_evidence=match.evidence,
                        evaluated_at=datetime.now(UTC),
                    )
                )
            if not best_applies:
                continue
            acc.evidence_summary = {
                **(acc.evidence_summary or {}),
                "connector_agent_rule_match": {
                    "rule_key": best.rule.rule_key,
                    "classification": best.classification.value,
                    "explanation": best.explanation,
                },
            }
    db.flush()


def _enum(enum_cls, value: Any, default):
    try:
        return enum_cls(value)
    except Exception:
        return default


def _parse_datetime(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    text = str(value)
    match = _WINDOWS_DATE_RE.match(text)
    if match:
        try:
            return datetime.fromtimestamp(int(match.group(1)) / 1000, tz=UTC)
        except Exception:
            return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except Exception:
        return None
