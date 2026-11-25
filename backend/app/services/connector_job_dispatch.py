"""Build authoritative, reference-only enrolled-agent jobs."""
import uuid
import re

from fastapi import HTTPException

from app.models.asset import Asset
from app.models.connector import Connector, Credential
from app.models.enums import ConnectorAgentStatus
from app.services.connector_agent_capabilities import capabilities, SCAN_TYPES
from app.services.vault import assert_credential_backend_permitted

DB_PORTS = {"oracle_db": 1521, "mysql": 3306, "mongodb": 27017, "mssql": 1433, "postgresql": 5432, "redis": 6379}
KINDS = {"oracle_db": "oracle", "windows": "winrm", **{p: p for p in DB_PORTS if p != "oracle_db"}}
SAFE_OPTIONS = {
    "service_name": str, "dbname": str, "auth_database": str,
    "sslmode": str, "tls": bool,
    "winrm_transport": str, "winrm_scheme": str, "winrm_cert_validation": str,
    "ssh_host_fingerprint": str,
}
PLATFORM_OPTIONS = {
    "oracle_db": {"service_name", "tls"}, "mysql": {"tls"},
    "mongodb": {"auth_database", "tls"},
    "mssql": {"tls"}, "postgresql": {"dbname", "sslmode"}, "redis": {"tls"},
    "windows": {"winrm_transport", "winrm_scheme", "winrm_cert_validation"},
}
SECRET_KEYS = {"password", "secret", "token", "private_key", "credential", "credentials", "connection_string", "uri", "dsn", "password_hash", "authentication_string"}


def connection_options(platform, raw):
    """Match collector option names without moving server-local trust paths to agents."""
    aliases = {"ssl": "tls"} if platform in {"mysql", "redis"} else {}
    if platform == "mongodb":
        aliases = {"auth_source": "auth_database", "authSource": "auth_database"}
    options = {}
    for name, value in raw.items():
        key = aliases.get(name, name)
        if key not in PLATFORM_OPTIONS.get(platform, set()):
            if name.lower().startswith(("tls", "ssl", "wallet")) or "certificate" in name.lower():
                raise HTTPException(422, "Unsupported connector TLS/trust option; configure trust on the agent")
            continue
        if type(value) is not SAFE_OPTIONS[key] or len(str(value)) > 512:
            raise HTTPException(422, "Invalid connector transport option type or length")
        if key in options and options[key] != value:
            raise HTTPException(422, "Conflicting connector transport options")
        options[key] = value
    reject_secrets(options)
    return options


def reject_secrets(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key.lower() in SECRET_KEYS:
                raise HTTPException(422, "Inline credentials are not permitted")
            reject_secrets(item)
    elif isinstance(value, list):
        for item in value:
            reject_secrets(item)
    elif isinstance(value, str) and re.search(r"\$(?:[1256]|2[aby]|y)\$|SCRAM-SHA-256\$|://[^\s/:]+:[^\s/@]+@|BEGIN (?:RSA |OPENSSH )?PRIVATE KEY", value):
        raise HTTPException(422, "Secret material is not permitted in discovery evidence")


def asset_connector(db, asset):
    connector_id = asset.connector_id or (asset.tags or {}).get("connector_id")
    if connector_id:
        try:
            connector_id = uuid.UUID(str(connector_id))
        except ValueError:
            raise HTTPException(422, "Invalid asset connector reference") from None
        connector = db.get(Connector, connector_id)
    else:
        # Never choose arbitrarily when multiple platform connectors exist.
        matches = db.query(Connector).filter_by(kind=KINDS.get(asset.platform.value, "ssh"), is_active=True).all()
        connector = matches[0] if len(matches) == 1 else None
    if not connector or not connector.is_active:
        raise HTTPException(422, "Asset needs an explicit active connector")
    if connector.kind.value != KINDS.get(asset.platform.value, "ssh"):
        raise HTTPException(422, "Asset connector kind does not match platform")
    credential = db.get(Credential, connector.credential_id) if connector.credential_id else None
    if not credential or not credential.is_active:
        raise HTTPException(422, "Asset needs an active stored credential")
    return connector, credential


def enforce_scope(agent, asset, payload):
    settings = agent.settings
    if not settings:
        return
    for name, value in (("allowed_scan_profiles", payload.get("scan_profile", "standard")),
                        ("allowed_scan_modes", payload.get("scan_mode", "safe")),
                        ("allowed_environments", asset.environment)):
        allowed = getattr(settings, name)
        if allowed and value not in allowed:
            raise HTTPException(422, "Target or scan violates agent scope settings")
    tags = {str(row.tag_id) for row in asset.tag_assignments}
    if settings.allowed_tags and not tags.intersection(map(str, settings.allowed_tags)):
        raise HTTPException(422, "Asset lacks an allowed agent tag")
    if settings.denied_tags and tags.intersection(map(str, settings.denied_tags)):
        raise HTTPException(422, "Asset has a denied agent tag")


def prepare_payload(db, agent, payload):
    reject_secrets(payload)
    if payload.get("schema_version", 1) == 1:
        # Preserve existing local-agent protocol; never introduce DBs through v1.
        for target in payload.get("targets", []):
            if target.get("platform") in DB_PORTS or target.get("execution_mode") == "database":
                raise HTTPException(422, "Database discovery requires schema version 2")
        return payload
    allowed = {"schema_version", "scan_type", "scan_profile", "scan_mode", "collect_password_policy", "targets"}
    if payload.get("schema_version") != 2 or set(payload) - allowed:
        raise HTTPException(422, "Unsupported job payload fields or schema version")
    if agent.status == ConnectorAgentStatus.pending:
        raise HTTPException(409, "Agent approval is required")
    scan = payload.get("scan_type")
    if not isinstance(scan, str) or scan not in SCAN_TYPES or payload.get("scan_mode", "safe") != "safe":
        raise HTTPException(422, "Unsupported scan type or scan mode")
    profile = payload.get("scan_profile", "standard")
    if not isinstance(profile, str) or not 1 <= len(profile) <= 128:
        raise HTTPException(422, "Invalid scan profile")
    if not isinstance(payload.get("collect_password_policy", False), bool):
        raise HTTPException(422, "collect_password_policy must be boolean")
    targets = payload.get("targets")
    maximum = agent.settings.max_targets_per_job if agent.settings else 100
    if not isinstance(targets, list) or not 1 <= len(targets) <= maximum:
        raise HTTPException(422, "Invalid target count")
    caps = capabilities(db, agent)
    if caps["schema_version"] != 2:
        raise HTTPException(422, "Agent must report version 2 discovery capabilities")
    resolved, seen = [], set()
    for item in targets:
        if not isinstance(item, dict) or set(item) - {"asset_id", "execution_mode"}:
            raise HTTPException(422, "Targets accept only asset_id and execution_mode")
        try:
            asset_id = uuid.UUID(str(item.get("asset_id")))
        except ValueError:
            raise HTTPException(422, "Invalid asset_id") from None
        asset = db.get(Asset, asset_id)
        if not asset or not asset.discovery_enabled or asset_id in seen:
            raise HTTPException(422, "Unknown, disabled, or duplicate asset")
        seen.add(asset_id)
        mode, platform = item.get("execution_mode"), asset.platform.value
        if not any(c["available"] and c["platform"] == platform and mode in c["modes"] and scan in c["scan_types"] for c in caps["capabilities"]):
            raise HTTPException(422, "Agent does not support this platform, mode, and scan type")
        if (platform in DB_PORTS and mode != "database") or (platform not in DB_PORTS and mode == "database"):
            raise HTTPException(422, "Execution mode does not match platform")
        enforce_scope(agent, asset, payload)
        if mode == "local" and not ({asset.hostname, asset.ip_address} - {None}).intersection({agent.hostname, agent.ip_address}):
            raise HTTPException(422, "Local discovery target must match the agent host")
        options, credential_id, connector = {}, None, None
        if mode != "local":
            connector, credential = asset_connector(db, asset)
            try:
                assert_credential_backend_permitted(credential)
            except RuntimeError as exc:
                raise HTTPException(422, str(exc)) from None
            credential_id = str(credential.id)
            options = connection_options(platform, connector.options or {})
            if mode == "ssh":
                if not asset.ssh_host_fingerprint:
                    raise HTTPException(422, "SSH target needs a verified host-key fingerprint")
                options["ssh_host_fingerprint"] = asset.ssh_host_fingerprint
            reject_secrets(options)
        port = asset.port or (connector.default_port if connector else None) or DB_PORTS.get(platform)
        if port is not None and not 1 <= port <= 65535:
            raise HTTPException(422, "Invalid target port")
        resolved.append({"asset_id": str(asset.id), "hostname": asset.hostname, "ip_address": asset.ip_address,
            "platform": platform, "instance": asset.instance, "port": port, "execution_mode": mode,
            "environment": asset.environment, "tags": [str(t.tag_id) for t in asset.tag_assignments],
            "credential_id": credential_id, "options": options})
    return {**payload, "scan_profile": payload.get("scan_profile", "standard"), "scan_mode": "safe",
            "collect_password_policy": payload.get("collect_password_policy", False), "targets": resolved}
