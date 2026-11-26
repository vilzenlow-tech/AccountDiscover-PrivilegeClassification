"""Transient vault resolution with current job, target and agent binding."""
from datetime import UTC, datetime
import structlog
from fastapi import HTTPException
from app.models.asset import Asset
from app.models.connector_agent import ConnectorAgentJob
from app.models.enums import ConnectorAgentJobStatus
from app.services.connector_job_dispatch import asset_connector, enforce_scope, DB_PORTS

log = structlog.get_logger("adpct.connector_credentials")


def assigned_job(db, agent_id, job_id, *, lock=False):
    query = db.query(ConnectorAgentJob).filter_by(id=job_id, agent_id=agent_id)
    if lock:
        # The eager result relationship is a nullable outer join. PostgreSQL must
        # lock only the job row, never that nullable result side.
        query = query.with_for_update(of=ConnectorAgentJob)
    job = query.first()
    if not job:
        raise HTTPException(404, "Job not found")
    return job


def resolve_credentials(db, agent, job, asset_id):
    from app.services.vault import resolve_credential_secret
    if job.status not in {ConnectorAgentJobStatus.accepted, ConnectorAgentJobStatus.running} or job.cancel_requested_at:
        raise HTTPException(409, "Credentials require an active accepted job")
    if job.expires_at and job.expires_at.replace(tzinfo=UTC) <= datetime.now(UTC):
        raise HTTPException(409, "Job expired")
    if job.payload.get("schema_version") != 2:
        raise HTTPException(409, "Credentials require a version 2 job")
    target = next((t for t in job.payload.get("targets", []) if t["asset_id"] == str(asset_id)), None)
    if not target or not target.get("credential_id"):
        raise HTTPException(403, "Asset has no credential assigned to this job")
    asset = db.get(Asset, asset_id)
    if not asset or not asset.discovery_enabled:
        raise HTTPException(403, "Asset is no longer enabled")
    enforce_scope(agent, asset, job.payload)
    connector, credential = asset_connector(db, asset)
    if (asset.port or connector.default_port or DB_PORTS.get(asset.platform.value)) != target["port"]:
        raise HTTPException(409, "Asset port changed; dispatch a new job")
    if str(credential.id) != target["credential_id"] or asset.platform.value != target["platform"] or asset.instance != target["instance"] or asset.hostname != target["hostname"] or asset.ip_address != target["ip_address"]:
        raise HTTPException(409, "Asset credential or connection changed; dispatch a new job")
    try:
        secret = resolve_credential_secret(credential)
    except Exception as exc:
        # Server-side only: name the credential and the reason, never the secret.
        log.error(
            "agent_credential_resolution_failed",
            credential=credential.name,
            credential_id=str(credential.id),
            reason=str(exc),
            error_type=type(exc).__name__,
        )
        raise HTTPException(503, "Stored credential could not be resolved") from None
    return {"username": credential.username, "auth_method": credential.auth_method, "secret": secret, "extra": {}}
