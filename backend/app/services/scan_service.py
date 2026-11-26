"""Scan orchestration service.

Handles building job/target rows, dispatching Celery tasks, retry logic, delta
computation, and writing normalized accounts + findings back to the DB.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

import structlog
from sqlalchemy import select
from sqlalchemy.exc import ResourceClosedError
from sqlalchemy.orm import Session

from app.collectors import get_collector
from app.collectors.base import CollectionResult
from app.config import get_settings
from app.models.account import Account
from app.models.asset import Asset
from app.models.enums import (
    PRIVILEGE_SEVERITY,
    CredentialMode,
    JobStatus,
    Platform,
    PrivilegeClass,
    ScanType,
)
from app.models.finding import PrivilegeFinding
from app.models.job import DiscoveryJob, DiscoveryJobTarget, ScanProfile
from app.models.notification import Notification
from app.services.lifecycle import (
    collection_is_authoritative,
    load_prior_account_state,
    record_lifecycle_events,
    validated_probe_keys,
)

log = structlog.get_logger("adpct.scan")

# Maps platform → connector kind string used in the connectors table
_PLATFORM_KIND: dict[Platform, str] = {
    # Unix / Linux (SSH-based)
    Platform.rhel:       "ssh",
    Platform.centos:     "ssh",
    Platform.ubuntu:     "ssh",
    Platform.sles:       "ssh",
    Platform.solaris:    "ssh",
    Platform.aix:        "ssh",
    Platform.hpux:       "ssh",
    # Windows
    Platform.windows:    "winrm",
    # Databases
    Platform.mysql:      "mysql",
    Platform.mssql:      "mssql",
    Platform.mongodb:    "mongodb",
    Platform.oracle_db:  "oracle",
    Platform.postgresql: "postgresql",
    Platform.redis:      "redis",
}

_TERMINAL_TARGET_STATUSES = frozenset({
    JobStatus.success,
    JobStatus.partial_success,
    JobStatus.failed,
    JobStatus.timed_out,
    JobStatus.unreachable,
    JobStatus.auth_failed,
    JobStatus.cancelled,
})


def _target_claim_statement(job_target_id: uuid.UUID):
    """Build the row-locking target lookup used to claim one delivery."""
    return (
        select(DiscoveryJobTarget)
        .where(DiscoveryJobTarget.id == job_target_id)
        .with_for_update()
    )


def _asset_claim_statement(asset_id: uuid.UUID | str):
    """Serialize all lifecycle writers for one asset."""
    return select(Asset).where(Asset.id == asset_id).with_for_update()


def _rollback_savepoint(savepoint) -> None:
    """Close failed nested work without releasing the outer target claim."""
    if savepoint is None:
        return
    try:
        savepoint.rollback()
    except ResourceClosedError:
        pass


def _resolve_credential(db: Session, asset: Asset):
    """Return a CollectorCredential for the asset, or None in mock mode."""
    if get_settings().collector_mode == "mock":
        return None

    from app.collectors.base import Credential as CollectorCredential
    from app.models.connector import Connector
    from app.models.connector import Credential as CredModel
    from app.services.vault import resolve_credential_secret

    # Prefer connector explicitly assigned to asset via connector_id column, then tags fallback.
    connector_id = asset.connector_id or (asset.tags or {}).get("connector_id")
    kind = _PLATFORM_KIND.get(asset.platform)

    if connector_id:
        conn = db.query(Connector).filter(
            Connector.id == connector_id, Connector.is_active.is_(True)
        ).first()
        if not conn:
            raise RuntimeError(
                f"No active connector found with id={connector_id} (assigned via asset tags)."
            )
    else:
        conn = db.query(Connector).filter(
            Connector.kind == kind, Connector.is_active.is_(True)
        ).first() if kind else None
        if not conn:
            raise RuntimeError(
                f"No active connector configured for platform '{asset.platform.value}' "
                f"(kind='{kind}'). Create a connector of kind '{kind}' in the Connectors page "
                "and link a credential to it."
            )

    if not conn.credential_id:
        raise RuntimeError(
            f"Connector '{conn.name}' has no credential linked. "
            "Edit the connector and select a credential."
        )

    cred = db.query(CredModel).filter(CredModel.id == conn.credential_id).first()
    if not cred:
        raise RuntimeError(
            f"Credential referenced by connector '{conn.name}' no longer exists."
        )

    try:
        secret = resolve_credential_secret(cred)
    except LookupError:
        raise RuntimeError(
            f"Secret for credential '{cred.name}' (vault_ref={cred.vault_ref!r}) not found in vault. "
            "Re-save the credential on the Connectors page to re-store the secret."
        )
    except Exception as exc:
        raise RuntimeError(
            f"Vault resolution failed for credential '{cred.name}': {exc}"
        ) from exc

    return CollectorCredential(
        username=cred.username,
        secret=secret,
        auth_method=cred.auth_method,
    )


def _get_connector_options(db: Session, asset: Asset) -> dict:
    """Return the active connector's options dict for this asset (or {}).

    These are merged into target.options so collectors (especially DB ones)
    can read settings like sslmode, dbname, service_name, etc.
    """
    if get_settings().collector_mode == "mock":
        return {}

    from app.models.connector import Connector

    connector_id = asset.connector_id or (asset.tags or {}).get("connector_id")
    kind = _PLATFORM_KIND.get(asset.platform)

    if connector_id:
        conn = db.query(Connector).filter(
            Connector.id == connector_id, Connector.is_active.is_(True)
        ).first()
    else:
        conn = (
            db.query(Connector)
            .filter(Connector.kind == kind, Connector.is_active.is_(True))
            .first()
            if kind else None
        )
    return dict(conn.options) if conn and conn.options else {}


# ---------------------------------------------------------------------------
# Job creation
# ---------------------------------------------------------------------------

def create_job(
    db: Session,
    *,
    asset_ids: list[uuid.UUID],
    profile_id: uuid.UUID | None,
    triggered_by: str | None,
    triggered_kind: str,
    note: str | None,
    name: str | None = None,
    scan_type: ScanType = ScanType.full_discovery,
    selected_platforms: list[str] | None = None,
    credential_mode: CredentialMode = CredentialMode.asset,
    connector_id: uuid.UUID | None = None,
    collect_password_policy: bool = False,
) -> DiscoveryJob:
    assets = db.query(Asset).filter(Asset.id.in_(asset_ids)).all()

    # If profile has platform restrictions, filter assets to matching platforms only
    if profile_id:
        from app.models.job import ScanProfile as SP
        profile = db.query(SP).filter(SP.id == profile_id).first()
        if profile and profile.platforms:
            allowed = set(profile.platforms)
            assets = [a for a in assets if a.platform.value in allowed]
            scope_desc = f"{len(assets)} asset(s) [{', '.join(sorted(allowed))}]"
        else:
            scope_desc = f"{len(assets)} asset(s)"
    else:
        scope_desc = f"{len(assets)} asset(s)"
    job = DiscoveryJob(
        scope_description=scope_desc,
        # Store collect_password_policy in the scope JSONB so run_target can
        # read it without needing to look up the profile again.
        scope={
            "name": name,
            "asset_ids": [str(a.id) for a in assets],
            "selected_platforms": selected_platforms or [],
            "scan_type": scan_type.value,
            "credential_mode": credential_mode.value,
            "connector_id": str(connector_id) if connector_id else None,
            "collect_password_policy": collect_password_policy,
        },
        profile_id=profile_id,
        triggered_by=triggered_by,
        triggered_kind=triggered_kind,
        notes=note,
        status=JobStatus.pending,
    )
    db.add(job)
    db.flush()

    for asset in assets:
        target = DiscoveryJobTarget(
            job_id=job.id,
            asset_id=asset.id,
            platform=asset.platform,
            status=JobStatus.pending,
            stats={
                "scan_type": scan_type.value,
                "connector_id": str(connector_id) if connector_id else None,
            },
        )
        db.add(target)
    db.flush()
    return job


# ---------------------------------------------------------------------------
# Single-target execution (called from Celery task)
# ---------------------------------------------------------------------------

def run_target(db: Session, job_target_id: uuid.UUID) -> None:
    target_row = db.execute(_target_claim_statement(job_target_id)).scalar_one_or_none()
    if not target_row:
        return
    if target_row.status in _TERMINAL_TARGET_STATUSES or target_row.status == JobStatus.running:
        return

    target_row.status = JobStatus.running
    target_row.started_at = datetime.now(UTC)
    target_row.attempt += 1
    # Clear stale error fields from any previous attempt so a successful retry
    # doesn't display the prior failure's error message in the UI.
    target_row.error_detail = None
    target_row.error_bucket = None
    db.flush()

    savepoint = None
    try:
        savepoint = db.begin_nested()
        asset = db.query(Asset).filter(Asset.id == target_row.asset_id).first()
        if not asset:
            _rollback_savepoint(savepoint)
            _fail_target(db, target_row, "asset_missing", "Asset not found in DB")
            return

        # Read the collect_password_policy flag stored in the job scope at creation time.
        job_row = db.query(DiscoveryJob).filter(DiscoveryJob.id == target_row.job_id).first()
        collect_policy_flag: bool = bool(
            (job_row.scope or {}).get("collect_password_policy", False)
        ) if job_row else False
        scan_type_value = (job_row.scope or {}).get("scan_type") if job_row else None
        credential_mode = CredentialMode(
            (job_row.scope or {}).get("credential_mode", CredentialMode.asset.value)
        ) if job_row else CredentialMode.asset

        from app.collectors.base import Target as CollectorTarget
        # Start with asset tags, then layer in connector-level options (sslmode,
        # dbname, service_name, etc.) so collectors can read them via target.options.
        target_opts = dict(asset.tags or {})
        target_opts.update(_get_connector_options(db, asset))
        target_opts["scan_type"] = scan_type_value
        # SSH TOFU fingerprint always wins over any connector option of the same key.
        if asset.ssh_host_fingerprint:
            target_opts["ssh_host_fingerprint"] = asset.ssh_host_fingerprint
        # Signal collectors to also collect password policy data when enabled.
        if collect_policy_flag or scan_type_value == ScanType.password_policy.value:
            target_opts["collect_password_policy"] = True
        ct = CollectorTarget(
            asset_id=str(asset.id),
            hostname=asset.hostname,
            ip_address=asset.ip_address,
            instance=asset.instance,
            port=asset.port,
            platform=asset.platform,
            options=target_opts,
        )
        collector = get_collector(asset.platform)
        profile_row = (
            db.get(ScanProfile, job_row.profile_id)
            if job_row and job_row.profile_id
            else None
        )
        probe_selection = profile_row.probe_selection if profile_row else None
        selected_probe_keys = validated_probe_keys(probe_selection)
        ct.selected_probe_keys = selected_probe_keys
        cred_obj = None if credential_mode == CredentialMode.none else _resolve_credential(db, asset)
        result: CollectionResult = collector.collect(ct, credential=cred_obj)

        # TOFU: persist the observed SSH fingerprint on first-ever connection.
        if result.observed_ssh_fingerprint and not asset.ssh_host_fingerprint:
            asset.ssh_host_fingerprint = result.observed_ssh_fingerprint
            log.info(
                "ssh.tofu.stored",
                asset_id=str(asset.id),
                fingerprint=f"SHA256:{result.observed_ssh_fingerprint}",
            )

        raw_evidence_refs = _persist_raw(db, target_row.id, result)
        asset = db.execute(_asset_claim_statement(asset.id)).scalar_one()
        prior_state = load_prior_account_state(db, asset.id)
        is_first_scan = not prior_state.has_authoritative_baseline
        accounts, normalized = _upsert_accounts(
            db,
            asset,
            result,
            raw_evidence_refs=raw_evidence_refs,
        )
        partial = not result.entitlements_complete
        _evaluate_and_write_findings(db, target_row.job_id, asset, accounts, normalized, partial=partial)

        # Always run: generate PWPOL-019/PWPOL-008 findings for accounts where
        # password_never_expires=True (detected from shadow field 5).
        pne_count = _generate_password_never_expires_findings(db, asset, accounts, normalized, partial=partial)

        # Optional: full password policy collection (enabled per-job via collect_password_policy)
        policies_count = 0
        if collect_policy_flag and result.password_policies:
            policies_count = _upsert_password_policies(
                db, asset, accounts, result, job_id=target_row.job_id
            )

        target_row.status = JobStatus.partial_success if partial else JobStatus.success
        target_row.finished_at = datetime.now(UTC)
        if target_row.started_at:
            target_row.duration_ms = int(
                (target_row.finished_at - target_row.started_at).total_seconds() * 1000
            )
        db.flush()
        lifecycle_counts: dict[str, int] = {}
        lifecycle_status = "success"
        lifecycle_error = None
        lifecycle_savepoint = db.begin_nested()
        try:
            lifecycle_counts = record_lifecycle_events(
                db,
                asset=asset,
                accounts=accounts,
                prior=prior_state,
                job_id=target_row.job_id,
                job_target_id=target_row.id,
                collection_mode=get_settings().collector_mode,
                probe_selection_active=selected_probe_keys is not None,
                enumeration_authoritative=collection_is_authoritative(
                    probe_selection,
                    getattr(collector, "account_enumeration_probes", ()),
                    result.probes,
                    account_enumeration_complete=result.account_enumeration_complete,
                ),
                account_enumeration_complete=result.account_enumeration_complete,
                is_first_scan=is_first_scan,
                now=datetime.now(UTC),
            )
            db.flush()
            lifecycle_savepoint.commit()
        except Exception as exc:
            _rollback_savepoint(lifecycle_savepoint)
            lifecycle_status = "failed"
            lifecycle_error = str(exc)[:1024]
            log.exception(
                "scan.target.lifecycle_error", job_target_id=str(job_target_id)
            )
            db.add(Notification(
                kind="lifecycle.processing_failed",
                severity="warning",
                title=f"Lifecycle processing failed for {asset.hostname}"[:255],
                body="Inventory was saved, but lifecycle processing must be retried.",
                context={
                    "asset_id": str(asset.id),
                    "job_target_id": str(target_row.id),
                    "error": lifecycle_error,
                },
            ))
        target_row.stats = {
            "scan_type": scan_type_value,
            "credential_mode": credential_mode.value,
            "connector_id": (job_row.scope or {}).get("connector_id") if job_row else None,
            "accounts": len(accounts),
            "probes": len(result.probes),
            "entitlements_complete": result.entitlements_complete,
            "warnings": result.warnings,
            "lifecycle": lifecycle_counts,
            "lifecycle_status": lifecycle_status,
            "account_enumeration_complete": result.account_enumeration_complete,
            **({"lifecycle_error": lifecycle_error} if lifecycle_error else {}),
            **({"password_never_expires": pne_count} if pne_count else {}),
            **({"policies": policies_count} if collect_policy_flag else {}),
        }
        db.flush()
        savepoint.commit()
        log.info("scan.target.done", job_target_id=str(job_target_id), accounts=len(accounts))

    except Exception as exc:
        _rollback_savepoint(savepoint)
        log.exception("scan.target.error", job_target_id=str(job_target_id))
        _fail_target(db, target_row, "collector_error", str(exc)[:1024])


def _fail_target(db: Session, row: DiscoveryJobTarget, bucket: str, detail: str) -> None:
    """Persist failure in the outer transaction that owns the target claim."""
    row.status = JobStatus.failed
    row.finished_at = datetime.now(UTC)
    row.error_bucket = bucket
    row.error_detail = detail
    try:
        db.flush()
    except Exception:
        # Last resort: if even the status update fails, at least log it.
        log.error("scan.fail_target.flush_error", bucket=bucket, detail=detail[:200])


# ---------------------------------------------------------------------------
# Persist raw probe results
# ---------------------------------------------------------------------------

from app.services.password_policy_ingestion import _upsert_password_policies
from app.services.scan_persistence import (
    _persist_raw, _upsert_accounts, _evaluate_and_write_findings,
    _generate_password_never_expires_findings,
)


def finalize_job(db: Session, job_id: uuid.UUID) -> None:
    job = db.query(DiscoveryJob).filter(DiscoveryJob.id == job_id).first()
    if not job:
        return
    targets = db.query(DiscoveryJobTarget).filter(DiscoveryJobTarget.job_id == job_id).all()
    statuses = [t.status for t in targets]
    if all(s == JobStatus.success for s in statuses):
        job.status = JobStatus.success
    elif any(s in (JobStatus.success, JobStatus.partial_success) for s in statuses):
        job.status = JobStatus.partial_success
    else:
        job.status = JobStatus.failed
    job.finished_at = datetime.now(UTC)
    job.totals = {
        "total": len(targets),
        "success": sum(1 for s in statuses if s == JobStatus.success),
        "partial": sum(1 for s in statuses if s == JobStatus.partial_success),
        "failed": sum(1 for s in statuses if s in (JobStatus.failed, JobStatus.cancelled, JobStatus.timed_out)),
    }
    db.flush()


# ---------------------------------------------------------------------------
# Delta computation
# ---------------------------------------------------------------------------

def compute_delta(db: Session, baseline_job_id: uuid.UUID, current_job_id: uuid.UUID) -> list[dict]:
    """Compare privileged findings between two jobs. Returns list of delta dicts."""
    from app.models.finding import PrivilegeFinding

    def get_findings(job_id: uuid.UUID) -> dict[uuid.UUID, PrivilegeFinding]:
        rows = (
            db.query(PrivilegeFinding)
            .filter(PrivilegeFinding.job_id == job_id, PrivilegeFinding.is_winning.is_(True))
            .all()
        )
        return {r.account_id: r for r in rows}

    baseline = get_findings(baseline_job_id)
    current = get_findings(current_job_id)
    incomplete_assets = {
        target.asset_id for target in db.query(DiscoveryJobTarget).filter(
            DiscoveryJobTarget.job_id == current_job_id,
            DiscoveryJobTarget.status != JobStatus.success,
        ).all()
    }
    all_account_ids = set(baseline) | set(current)
    NON_PRIV = {PrivilegeClass.non_privileged, PrivilegeClass.unknown_review_required}

    deltas = []
    for aid in all_account_ids:
        b = baseline.get(aid)
        c = current.get(aid)
        bc = b.classification if b else None
        cc = c.classification if c else None
        acc_row = db.query(Account).filter(Account.id == aid).first()
        if acc_row and acc_row.asset_id in incomplete_assets:
            # Missing or weaker observations cannot demonstrate a revocation.
            if cc is None or (bc is not None and PRIVILEGE_SEVERITY.get(cc, 0) < PRIVILEGE_SEVERITY.get(bc, 0)):
                continue

        if bc in NON_PRIV and cc not in NON_PRIV:
            change = "new_privileged"
        elif bc not in NON_PRIV and cc in NON_PRIV:
            change = "removed_privileged"
        elif bc and cc and bc != cc:
            change = "upgraded" if PRIVILEGE_SEVERITY.get(cc, 0) > PRIVILEGE_SEVERITY.get(bc, 0) else "downgraded"
        elif cc == PrivilegeClass.dormant_privileged and bc != PrivilegeClass.dormant_privileged:
            change = "became_dormant"
        else:
            continue

        asset_row = db.query(Asset).filter(Asset.id == acc_row.asset_id).first() if acc_row else None
        deltas.append({
            "account_id": str(aid),
            "account_name": acc_row.account_name if acc_row else "unknown",
            "asset_hostname": asset_row.hostname if asset_row else "unknown",
            "platform": acc_row.platform.value if acc_row else "unknown",
            "change": change,
            "before": bc.value if bc else None,
            "after": cc.value if cc else None,
            "explanation": f"{change}: was {bc.value if bc else 'none'}, now {cc.value if cc else 'none'}",
        })
    return deltas
