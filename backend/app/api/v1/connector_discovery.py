"""Versioned discovery capabilities, scoped credentials and evidence reads."""
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.config import get_settings, PRODUCTION_LIKE_ENVS
from app.db import get_db
from app.models.connector_agent import ConnectorAgentResult
from app.security import Principal, get_current_principal
from app.services.connector_agent_capabilities import capabilities
from app.services.connector_job_credentials import assigned_job, resolve_credentials
from app.services.connector_result_validation import sanitized_result
from app.schemas.connector_agent import ConnectorAgentJobOut

router = APIRouter(tags=["connector-agents"])


@router.get("/connector-agents/{agent_id}/jobs/{job_id}/status", response_model=ConnectorAgentJobOut)
def read_agent_job_status(agent_id: uuid.UUID, job_id: uuid.UUID, db: Session = Depends(get_db),
                          authorization: str | None = Header(default=None), x_connector_id: str | None = Header(default=None)):
    from app.api.v1.connector_agents import _authenticate_agent
    agent = _authenticate_agent(x_connector_id, authorization, db)
    if agent.id != agent_id:
        raise HTTPException(403, "Connector ID mismatch")
    return ConnectorAgentJobOut.model_validate(assigned_job(db, agent_id, job_id))


class CredentialResolutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    asset_id: uuid.UUID


@router.get("/connector-agents/{agent_id}/capabilities")
def get_capabilities(agent_id: uuid.UUID, db: Session = Depends(get_db),
                     p: Principal = Depends(get_current_principal)):
    from app.api.v1.connector_agents import _get_agent_or_404
    return capabilities(db, _get_agent_or_404(agent_id, db))


@router.post("/connector-agents/{agent_id}/jobs/{job_id}/credentials/resolve")
def get_credentials(agent_id: uuid.UUID, job_id: uuid.UUID, body: CredentialResolutionRequest,
                    request: Request, response: Response, db: Session = Depends(get_db),
                    authorization: str | None = Header(default=None), x_connector_id: str | None = Header(default=None)):
    from app.api.v1.connector_agents import _authenticate_agent
    agent = _authenticate_agent(x_connector_id, authorization, db)
    if agent.id != agent_id:
        raise HTTPException(403, "Connector ID mismatch")
    if get_settings().env in PRODUCTION_LIKE_ENVS and request.url.scheme != "https":
        raise HTTPException(403, "Credential resolution requires HTTPS")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return resolve_credentials(db, agent, assigned_job(db, agent_id, job_id, lock=True), body.asset_id)


@router.get("/connector-agents/{agent_id}/jobs/{job_id}/result")
def get_result(agent_id: uuid.UUID, job_id: uuid.UUID, db: Session = Depends(get_db),
               p: Principal = Depends(get_current_principal)):
    job = assigned_job(db, agent_id, job_id)
    result = db.get(ConnectorAgentResult, job.result_id) if job.result_id else None
    if not result:
        raise HTTPException(404, "No result has been uploaded")
    return {"result_id": result.id, "job_id": job.id, "is_complete": result.is_complete,
            "processed_at": result.processed_at, "processing_error": result.processing_error,
            "accounts_discovered": result.accounts_discovered, "assets_scanned": result.assets_scanned,
            "payload": sanitized_result(result.payload)}
