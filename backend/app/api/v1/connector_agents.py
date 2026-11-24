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

import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException
from sqlalchemy.orm import Session

from app.models.connector_agent import (
    ConnectorAgent,
)
from app.models.enums import ConnectorAgentStatus
from app.security import require_roles

router = APIRouter(tags=["connector-agents"])

# ── RBAC helpers ───────────────────────────────────────────────────────────────
_CONNECTOR_ADMIN = require_roles("admin")
_CONNECTOR_MANAGER = require_roles("admin", "security_analyst")

# Stale threshold: if last heartbeat > this, status = stale / offline
_STALE_THRESHOLD_SECONDS = 120
_OFFLINE_THRESHOLD_SECONDS = 600


# ── Token helpers ──────────────────────────────────────────────────────────────

def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _generate_token() -> tuple[str, str, str]:
    """Returns (plaintext_token, token_hash, token_prefix)."""
    token = secrets.token_urlsafe(48)
    token_hash = _hash_token(token)
    token_prefix = token[:8]
    return token, token_hash, token_prefix


def _verify_token(token: str, stored_hash: str) -> bool:
    return hmac.compare_digest(_hash_token(token), stored_hash)


def _resolve_agent_status(agent: ConnectorAgent) -> ConnectorAgentStatus:
    """Compute effective status based on heartbeat recency."""
    if not agent.is_enabled:
        return ConnectorAgentStatus.disabled
    if agent.status == ConnectorAgentStatus.revoked:
        return ConnectorAgentStatus.revoked
    if agent.status == ConnectorAgentStatus.pending:
        return ConnectorAgentStatus.pending
    if not agent.last_heartbeat_at:
        return ConnectorAgentStatus.approved
    age = (datetime.now(UTC) - agent.last_heartbeat_at).total_seconds()
    if age <= _STALE_THRESHOLD_SECONDS:
        return ConnectorAgentStatus.online
    if age <= _OFFLINE_THRESHOLD_SECONDS:
        return ConnectorAgentStatus.stale
    return ConnectorAgentStatus.offline


def _get_agent_or_404(agent_id: uuid.UUID, db: Session) -> ConnectorAgent:
    agent = db.query(ConnectorAgent).filter(ConnectorAgent.id == agent_id).first()
    if not agent:
        raise HTTPException(status_code=404, detail="Connector agent not found")
    return agent


# ── Agent authentication middleware helper ─────────────────────────────────────

def _authenticate_agent(
    x_connector_id: str | None,
    authorization: str | None,
    db: Session,
) -> ConnectorAgent:
    if not x_connector_id or not authorization:
        raise HTTPException(status_code=401, detail="Missing connector credentials")
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization scheme")
    token = authorization[7:]
    try:
        agent_uuid = uuid.UUID(x_connector_id)
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid connector ID format")

    agent = db.query(ConnectorAgent).filter(ConnectorAgent.id == agent_uuid).first()
    if not agent:
        raise HTTPException(status_code=401, detail="Unknown connector")
    # Verify token FIRST to avoid leaking status to unauthenticated callers
    if not agent.token_hash or not _verify_token(token, agent.token_hash):
        raise HTTPException(status_code=401, detail="Invalid connector token")
    # Now that identity is confirmed, check administrative status
    if agent.status == ConnectorAgentStatus.revoked:
        raise HTTPException(status_code=403, detail="Connector has been revoked")
    if not agent.is_enabled:
        raise HTTPException(status_code=403, detail="Connector is disabled")
    if agent.status == ConnectorAgentStatus.pending:
        raise HTTPException(status_code=403, detail="Connector pending approval")
    return agent


# ═══════════════════════════════════════════════════════════════════════════════
# CONSOLE-FACING ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

# Focused route groups keep enrollment, management and execution independent.
from app.api.v1 import connector_agent_management
router.include_router(connector_agent_management.router)
from app.api.v1 import connector_agent_jobs
router.include_router(connector_agent_jobs.router)
from app.api.v1 import connector_agent_enrollment
router.include_router(connector_agent_enrollment.router)
from app.api.v1 import connector_agent_runtime
router.include_router(connector_agent_runtime.router)
