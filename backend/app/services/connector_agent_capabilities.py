"""Validate capability reports from the most recent agent heartbeat."""
from datetime import UTC, datetime

from app.models.connector_agent import ConnectorAgentHeartbeat
from app.models.enums import Platform

SCAN_TYPES = {"basic_discovery", "credentialed_discovery", "full_discovery", "privileged_accounts", "password_policy", "interactive_classification"}
MODES = {"database", "local", "ssh", "winrm"}


def capabilities(db, agent):
    heartbeat = db.query(ConnectorAgentHeartbeat).filter_by(agent_id=agent.id).order_by(
        ConnectorAgentHeartbeat.received_at.desc()).first()
    payload = heartbeat.payload or {} if heartbeat else {}
    result = {"schema_version": 1, "capabilities": [], "agent_version": agent.agent_version,
              "reported_at": heartbeat.received_at if heartbeat else None}
    if payload.get("discovery_schema_version") != 2:
        return result
    result["schema_version"] = 2
    entries = payload.get("discovery_capabilities")
    if not isinstance(entries, list) or len(entries) > 100:
        return result
    fresh = (datetime.now(UTC) - heartbeat.received_at.replace(tzinfo=UTC)).total_seconds() <= 600
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("platform") not in {p.value for p in Platform}:
            continue
        modes, scans = entry.get("modes"), entry.get("scan_types")
        if not isinstance(modes, list) or not isinstance(scans, list):
            continue
        if not all(isinstance(x, str) and x in MODES for x in modes):
            continue
        if not all(isinstance(x, str) and x in SCAN_TYPES for x in scans):
            continue
        result["capabilities"].append({"platform": entry["platform"], "modes": modes,
            "scan_types": scans, "available": entry.get("available") is True and fresh,
            "reason": str(entry.get("reason") or "")[:512] if fresh else "Agent heartbeat is stale"})
    return result
