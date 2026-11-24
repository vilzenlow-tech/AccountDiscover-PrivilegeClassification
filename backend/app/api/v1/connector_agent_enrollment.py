"""Connector Agent Framework API.

Two audiences:
  1. Console UI  — CRUD, approval, revocation, job dispatch, logs view
  2. Agent       — enrollment, heartbeat, config pull, job poll, result/log upload

Agent endpoints require:
  - Authorization: Bearer <agent_token>
  - X-Connector-ID: <uuid>

Console endpoints require normal user JWT.
"""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.connector_agent import (
    ConnectorAgent,
    ConnectorAgentSettings,
    ConnectorEnrollmentToken,
)
from app.models.enums import ConnectorAgentStatus
from app.schemas.connector_agent import (
    EnrollRequest,
    EnrollResponse,
    EnrollStatusResponse,
)


from app.api.v1.connector_agents import (
    _generate_token,
    _hash_token,
)

router = APIRouter(tags=["connector-agents"])

# ── Self-registration (no auth required — uses one-time token) ─────────────────

@router.post("/connector-agents/enroll",
             response_model=EnrollResponse,
             status_code=status.HTTP_201_CREATED)
def enroll_agent(
    body: EnrollRequest,
    db: Session = Depends(get_db),
):
    """Agent self-registers with a one-time enrollment token."""
    token_hash = _hash_token(body.registration_token)
    et = db.query(ConnectorEnrollmentToken).filter(
        ConnectorEnrollmentToken.token_hash == token_hash,
        ConnectorEnrollmentToken.is_used == False,     # noqa: E712
        ConnectorEnrollmentToken.is_revoked == False,  # noqa: E712
    ).first()
    if not et:
        raise HTTPException(status_code=401, detail="Invalid or expired enrollment token")
    if et.expires_at.replace(tzinfo=UTC) < datetime.now(UTC):
        raise HTTPException(status_code=401, detail="Enrollment token has expired")

    # Mark token as used
    et.is_used = True
    et.used_at = datetime.now(UTC)

    # Create the agent record
    agent_name = body.name or body.hostname
    # Ensure name uniqueness
    existing_count = db.query(func.count(ConnectorAgent.id)).filter(
        ConnectorAgent.name.like(f"{agent_name}%")
    ).scalar() or 0
    if existing_count > 0:
        agent_name = f"{agent_name}-{existing_count}"

    agent = ConnectorAgent(
        name=agent_name,
        hostname=body.hostname,
        ip_address=body.ip_address,
        os_platform=body.os_platform,
        os_version=body.os_version,
        agent_version=body.agent_version,
        site=body.site or et.expected_site,
        location=body.location,
        environment=body.environment or et.expected_environment,
        status=ConnectorAgentStatus.pending,
        is_enabled=True,
    )

    bearer_token = None
    if et.auto_approve:
        token, token_hash_new, token_prefix = _generate_token()
        agent.token_hash = token_hash_new
        agent.token_prefix = token_prefix
        agent.status = ConnectorAgentStatus.approved
        agent.approved_by = "auto-approve"
        agent.approved_at = datetime.now(UTC)
        bearer_token = token

    db.add(agent)
    db.flush()
    et.agent_id = agent.id

    # Create default settings
    db.add(ConnectorAgentSettings(agent_id=agent.id))
    db.commit()
    db.refresh(agent)

    return EnrollResponse(
        connector_id=agent.id,
        status=agent.status,
        token=bearer_token,
        token_prefix=agent.token_prefix,
        message=(
            "Enrollment complete. Connector is ready." if et.auto_approve
            else "Enrollment received. Awaiting admin approval."
        ),
    )


@router.get("/connector-agents/enroll/status",
            response_model=EnrollStatusResponse)
def check_enrollment_status(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Agent polls this to find out if it has been approved and get its bearer token."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = authorization[7:]
    token_hash = _hash_token(token)
    et = db.query(ConnectorEnrollmentToken).filter(
        ConnectorEnrollmentToken.token_hash == token_hash,
    ).first()
    if not et or not et.agent_id:
        raise HTTPException(status_code=404, detail="Enrollment not found")

    agent = db.query(ConnectorAgent).filter(ConnectorAgent.id == et.agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    if agent.status == ConnectorAgentStatus.pending:
        return EnrollStatusResponse(connector_id=agent.id, status=agent.status)

    # If approved, issue a fresh bearer token (agent picks it up here once)
    if agent.status == ConnectorAgentStatus.approved and not agent.token_hash:
        tkn, tkn_hash, tkn_prefix = _generate_token()
        agent.token_hash = tkn_hash
        agent.token_prefix = tkn_prefix
        db.commit()
        return EnrollStatusResponse(
            connector_id=agent.id, status=agent.status,
            token=tkn, token_prefix=tkn_prefix,
        )

    return EnrollStatusResponse(connector_id=agent.id, status=agent.status)


