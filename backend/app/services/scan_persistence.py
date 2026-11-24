"""Scan orchestration service.

Handles building job/target rows, dispatching Celery tasks, retry logic, delta
computation, and writing normalized accounts + findings back to the DB.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

import structlog
from sqlalchemy.orm import Session

from app.collectors.base import CollectionResult, NormalizedAccount
from app.config import get_settings
from app.models.account import Account, AccountEntitlement, DiscoveryResultRaw
from app.models.asset import Asset
from app.models.enums import (
    EnabledStatus,
    PRIVILEGE_SEVERITY,
    PrivilegeClass,
)
from app.models.finding import PrivilegeFinding
from app.models.notification import Notification
from app.models.rule import ClassificationRule
from app.rules_engine.engine import RuleEvaluationResult, RulesEngine, RuleSpec
from app.services.activity import compute_activity_status

log = structlog.get_logger("adpct.scan")

def _persist_raw(db: Session, job_target_id: uuid.UUID, result: CollectionResult) -> list[str]:
    raw_refs: list[str] = []
    for probe in result.probes:
        raw = DiscoveryResultRaw(
            job_target_id=job_target_id,
            probe_key=probe.probe_key,
            command=probe.command,
            exit_code=probe.exit_code,
            stderr_excerpt=probe.stderr_excerpt,
            output=probe.output,
            output_hash=probe.output_hash,
            duration_ms=probe.duration_ms,
            collected_at=probe.collected_at,
        )
        db.add(raw)
        db.flush()
        raw_refs.append(str(raw.id))
    return raw_refs


# ---------------------------------------------------------------------------
# Upsert normalized accounts
# ---------------------------------------------------------------------------

def _upsert_accounts(
    db: Session,
    asset: Asset,
    result: CollectionResult,
    raw_evidence_refs: list[str] | None = None,
) -> tuple[list[Account], list[NormalizedAccount]]:
    """Upsert accounts and their entitlements.

    Returns a parallel pair of ORM Account rows and the original
    NormalizedAccount objects from the collector.  The NAs are threaded
    through so that ``_evaluate_and_write_findings`` can use their
    entitlements directly rather than reading the stale SQLAlchemy
    relationship cache (bulk DELETE does not invalidate the in-memory list).
    """
    _collector_mode = get_settings().collector_mode
    if _collector_mode == "live" and result.accounts and not raw_evidence_refs:
        raise RuntimeError(
            "Cannot persist live account results without raw scan evidence references."
        )

    rows: list[Account] = []
    nas: list[NormalizedAccount] = []
    now = datetime.now(UTC)

    for na in result.accounts:
        existing = (
            db.query(Account)
            .filter(
                Account.asset_id == asset.id,
                Account.account_name == na.account_name,
                Account.auth_source == na.auth_source,
            )
            .first()
        )
        if existing:
            acc = existing
            acc.updated_at = now
        else:
            acc = Account(
                asset_id=asset.id,
                platform=asset.platform,
                discovered_at=now,
            )
            db.add(acc)

        previous = {column.name: getattr(acc, column.name) for column in Account.__table__.columns} if existing and not result.entitlements_complete else {}
        acc.source_type = na.source_type
        acc.account_name = na.account_name
        acc.principal_type = na.principal_type
        acc.auth_source = na.auth_source
        acc.enabled_status = na.enabled_status
        acc.interactive_status = na.interactive_status
        acc.last_login = na.last_login
        acc.last_login_source = na.last_login_source
        acc.is_shared = na.is_shared
        acc.password_never_expires = na.password_never_expires
        acc.password_last_changed = na.password_last_changed
        acc.password_expires_at = na.password_expires_at
        acc.account_expires_at = na.account_expires_at
        acc.platform_created_at = na.platform_created_at
        acc.never_logged_in = na.never_logged_in
        acc.collection_mode = _collector_mode
        acc.activity_status = compute_activity_status(na.last_login, na.never_logged_in)
        acc.owner = na.owner
        acc.evidence_summary = na.evidence_summary
        acc.raw_evidence_refs = list(raw_evidence_refs or [])

        # Windows interactive classification fields (None for non-Windows accounts)
        if na.win_interactive_confidence:
            acc.interactive_confidence = na.win_interactive_confidence
        if na.win_interactive_detection_method is not None:
            acc.interactive_detection_method = na.win_interactive_detection_method
        if na.win_interactive_evidence is not None:
            acc.interactive_evidence_summary = na.win_interactive_evidence
        if na.win_allows_local_logon is not None:
            acc.allows_local_logon = na.win_allows_local_logon
        if na.win_allows_remote_interactive is not None:
            acc.allows_remote_interactive_logon = na.win_allows_remote_interactive
        if na.win_allows_service_logon is not None:
            acc.allows_service_logon = na.win_allows_service_logon
        if na.win_allows_batch_logon is not None:
            acc.allows_batch_logon = na.win_allows_batch_logon
        if na.win_allows_network_logon is not None:
            acc.allows_network_logon = na.win_allows_network_logon
        if na.win_last_observed_logon_type is not None:
            acc.interactive_last_observed_logon_type = str(na.win_last_observed_logon_type)
        if na.win_review_required_reason is not None:
            acc.review_required_reason = na.win_review_required_reason
        if na.principal_source is not None:
            acc.principal_source = na.principal_source

        if previous:
            # Dataclass defaults are not negative observations. Retain known values
            # when a partial collector could not supply a field.
            for field in ("principal_type", "enabled_status", "interactive_status", "last_login",
                          "last_login_source", "owner", "password_last_changed", "password_expires_at",
                          "account_expires_at", "platform_created_at", "never_logged_in"):
                if getattr(acc, field) in (None, "unknown", "") and previous[field] is not None:
                    setattr(acc, field, previous[field])
            for field in ("is_shared", "password_never_expires"):
                setattr(acc, field, getattr(acc, field) or previous[field])
            acc.evidence_summary = {**(previous["evidence_summary"] or {}), **{
                key: value for key, value in (na.evidence_summary or {}).items()
                if (value is not None and value is not False and value not in ("unknown", ""))
                or key not in (previous["evidence_summary"] or {})
            }}
            acc.raw_evidence_refs = list(dict.fromkeys((previous["raw_evidence_refs"] or []) + list(raw_evidence_refs or [])))
            acc.activity_status = compute_activity_status(acc.last_login, acc.never_logged_in)
        db.flush()

        # Replace entitlements for this scan.
        # NOTE: bulk DELETE does not invalidate the SQLAlchemy relationship
        # cache on `acc`, so we do NOT read back acc.entitlements later —
        # we use the original NormalizedAccount (na) instead.
        if result.entitlements_complete:
            db.query(AccountEntitlement).filter(AccountEntitlement.account_id == acc.id).delete()
        for ent in na.entitlements:
            if not result.entitlements_complete and db.query(AccountEntitlement).filter_by(
                account_id=acc.id, kind=ent.kind, name=ent.name, scope=ent.scope,
                source=ent.source, inherited=ent.inherited, via=ent.via,
            ).first():
                continue
            db.add(
                AccountEntitlement(
                    account_id=acc.id,
                    kind=ent.kind,
                    name=ent.name,
                    scope=ent.scope,
                    source=ent.source,
                    inherited=ent.inherited,
                    via=ent.via,
                    attributes=ent.attributes or {},
                )
            )
        db.flush()
        rows.append(acc)
        nas.append(na)
    return rows, nas


# ---------------------------------------------------------------------------
# Password policy upsert (runs when collect_password_policy=True in the job)
# ---------------------------------------------------------------------------




# ---------------------------------------------------------------------------
# Rules evaluation and finding persistence
# ---------------------------------------------------------------------------

def _evaluate_and_write_findings(
    db: Session,
    job_id: uuid.UUID,
    asset: Asset,
    accounts: list[Account],
    normalized: list[NormalizedAccount],
    *, partial: bool = False,
) -> None:
    """Evaluate classification rules for each account and persist findings.

    ``normalized`` is the parallel list of NormalizedAccount objects from the
    collector — used directly instead of re-reading ``acc.entitlements`` from
    the ORM, which would return a stale cache after the bulk DELETE/re-insert
    performed by ``_upsert_accounts``.
    """
    rules_db = db.query(ClassificationRule).filter(ClassificationRule.enabled.is_(True)).all()
    rule_specs = [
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
    engine = RulesEngine(rule_specs)
    now = datetime.now(UTC)
    new_privs = []
    high_classes = {PrivilegeClass.full_admin, PrivilegeClass.admin_equivalent, PrivilegeClass.dormant_privileged}

    for acc, na in zip(accounts, normalized):
        # Use the collector's NormalizedAccount directly — it carries the
        # freshly collected entitlements without the stale-cache problem.
        result: RuleEvaluationResult = engine.evaluate(na)

        # Update the canonical account classification.
        previous_class = acc.privilege_classification
        previous_severity = PRIVILEGE_SEVERITY.get(previous_class, 0)
        previous_confidence = acc.privilege_confidence or 0
        previous_risk = acc.risk_score or 0
        if not partial or PRIVILEGE_SEVERITY.get(result.winning_classification, 0) >= previous_severity:
            acc.privilege_classification = result.winning_classification
        if not partial or result.matches:
            acc.privilege_confidence = max(previous_confidence, result.winning_confidence) if partial else result.winning_confidence
            acc.risk_score = max(previous_risk, result.risk_score) if partial else result.risk_score
        if acc.privilege_classification in high_classes and (not partial or previous_class not in high_classes):
            new_privs.append(acc)
        db.flush()

        # Determine the single winning match by highest severity then confidence.
        # NOTE: result.winning_classification may be 'dormant_privileged' (an
        # account-level upgrade) which never appears in result.matches, so we
        # cannot compare match.classification against it directly.
        winning_idx = -1
        if result.matches:
            winning_idx = max(
                range(len(result.matches)),
                key=lambda i: (
                    PRIVILEGE_SEVERITY.get(result.matches[i].classification, 0),
                    result.matches[i].confidence,
                ),
            )

        # Write all matching findings; mark the winner.
        for i, match in enumerate(result.matches):
            rule_row = next((r for r in rules_db if r.rule_key == match.rule.rule_key), None)
            if rule_row is None:
                continue
            finding = PrivilegeFinding(
                job_id=job_id,
                account_id=acc.id,
                rule_id=rule_row.id,
                rule_key=match.rule.rule_key,
                rule_version=match.rule.version,
                classification=match.classification,
                confidence=match.confidence,
                risk_score=match.risk_score,
                is_winning=(i == winning_idx and (not partial or (
                    PRIVILEGE_SEVERITY.get(match.classification, 0) > previous_severity
                    or (PRIVILEGE_SEVERITY.get(match.classification, 0) == previous_severity
                        and match.confidence >= previous_confidence and match.risk_score >= previous_risk)
                ))),
                direct=match.direct,
                inheritance_path=match.inheritance_path,
                explanation=match.explanation,
                matched_evidence=match.evidence,
                evaluated_at=now,
            )
            db.add(finding)
        db.flush()

    # Notifications for newly discovered high-severity accounts.
    if new_privs:
        db.add(
            Notification(
                kind="new_privileged_accounts",
                severity="high",
                title=f"{len(new_privs)} privileged account(s) found on {asset.hostname}",
                body=f"Job {job_id}: accounts: {[a.account_name for a in new_privs[:10]]}",
                context={"job_id": str(job_id), "asset_id": str(asset.id)},
            )
        )
        db.flush()


# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Password-never-expires hygiene findings (always runs, no flag required)
# ---------------------------------------------------------------------------

def _generate_password_never_expires_findings(
    db: Session,
    asset: Asset,
    accounts: list[Account],
    normalized: list[NormalizedAccount],
    *, partial: bool = False,
) -> int:
    """Create PWPOL-019 / PWPOL-008 findings for any account with
    password_never_expires=True that is currently enabled.

    Runs unconditionally — no ``collect_password_policy`` flag needed.
    Uses ``policy_id=None`` so no PasswordPolicy row is required.

    Stale rows from the previous scan are deleted before writing new ones
    so re-scanning stays idempotent.

    Returns the count of new findings written.
    """
    from app.models.password_policy import AccountPolicyException, PasswordPolicyFinding
    from app.models.enums import PolicyFindingReviewState, PolicyFindingSeverity

    _PRIV_CLASSES = {
        PrivilegeClass.full_admin,
        PrivilegeClass.admin_equivalent,
        PrivilegeClass.operator_high_impact,
        PrivilegeClass.delegated_admin,
        PrivilegeClass.privileged_service,
        PrivilegeClass.dormant_privileged,
    }
    _NON_PRIV = {PrivilegeClass.non_privileged, PrivilegeClass.unknown_review_required, None}

    # ── 1. Delete stale standalone exceptions + their findings ────────────────
    stale_excs = (
        db.query(AccountPolicyException)
        .filter(
            AccountPolicyException.asset_id == asset.id,
            AccountPolicyException.exception_type == "password_never_expires",
            AccountPolicyException.policy_id.is_(None),
        )
        .all()
    )
    for exc in ([] if partial else stale_excs):
        db.query(PasswordPolicyFinding).filter(
            PasswordPolicyFinding.exception_id == exc.id
        ).delete(synchronize_session=False)
        db.delete(exc)
    db.flush()

    # ── 2. Create new exceptions + findings ───────────────────────────────────
    now = datetime.now(UTC)
    written = 0

    for acc, na in zip(accounts, normalized):
        if not na.password_never_expires:
            continue
        if acc.enabled_status != EnabledStatus.enabled:
            continue

        is_privileged = acc.privilege_classification not in _NON_PRIV
        rule_key = "PWPOL-019" if is_privileged else "PWPOL-008"
        if partial and db.query(PasswordPolicyFinding).filter_by(
            asset_id=asset.id, account_id=acc.id, policy_id=None, rule_key=rule_key,
        ).first():
            continue

        exc = AccountPolicyException(
            asset_id=asset.id,
            account_id=acc.id,
            policy_id=None,
            exception_type="password_never_expires",
            description=(
                f"Account '{acc.account_name}' has password_never_expires=True "
                "(shadow max_days is 99999 or empty)."
            ),
            evidence={
                "is_privileged": is_privileged,
                "privilege_classification": (
                    acc.privilege_classification.value
                    if acc.privilege_classification else None
                ),
                "shadow_max_days_never_expires": True,
                "source": "shadow_field5",
            },
            discovered_at=now,
        )
        db.add(exc)
        db.flush()

        sev = PolicyFindingSeverity.high if is_privileged else PolicyFindingSeverity.medium
        title = (
            "Privileged account has password set to never expire"
            if is_privileged
            else "Account has password set to never expire"
        )
        description = (
            f"Account '{acc.account_name}' has PASSWORD_NEVER_EXPIRES set "
            "(shadow max_days is 99999 or empty). "
            "Passwords that never expire remain valid indefinitely, increasing the exposure "
            "window if the credential is compromised."
            + (" This account has elevated privileges, increasing the risk." if is_privileged else "")
        )

        finding = PasswordPolicyFinding(
            asset_id=asset.id,
            account_id=acc.id,
            policy_id=None,
            exception_id=exc.id,
            rule_key=rule_key,
            severity=sev,
            title=title,
            description=description,
            recommendation=(
                "Remove the 'password never expires' override and enforce the host's "
                "max password age with: chage -M 90 <username> (or edit /etc/shadow field 5). "
                "For service accounts, consider a secrets manager or a group Managed Service "
                "Account (gMSA) with auto-rotating credentials."
            ),
            affected_scope=f"Account: {acc.account_name}",
            evidence={
                "account_name": acc.account_name,
                "is_privileged": is_privileged,
                "shadow_max_days_never_expires": True,
            },
            is_exception_finding=True,
            review_state=PolicyFindingReviewState.open,
            discovered_at=now,
        )
        db.add(finding)
        written += 1

    db.flush()
    log.info(
        "scan.password_never_expires.findings",
        asset_id=str(asset.id),
        written=written,
    )
    return written


# ---------------------------------------------------------------------------
# Job completion rollup
# ---------------------------------------------------------------------------
