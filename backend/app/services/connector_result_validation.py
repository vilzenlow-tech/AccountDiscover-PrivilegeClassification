"""Validate result identity and completeness before any canonical data is changed."""
from fastapi import HTTPException
from pydantic import TypeAdapter, ValidationError
from app.collectors.base import NormalizedAccount, NormalizedPasswordPolicy

from app.services.connector_job_dispatch import reject_secrets
from app.services.windows_result_dates import INVALID_DATE_WARNING, normalize_account_dates

MAX_RESULT_BYTES = 64 * 1024 * 1024
ACCOUNT_ADAPTER = TypeAdapter(NormalizedAccount)
POLICY_ADAPTER = TypeAdapter(NormalizedPasswordPolicy)


def validate_result(job, payload):
    if not isinstance(payload, dict):
        raise HTTPException(422, "Result must be an object")
    if job.payload.get("schema_version") != 2:
        return
    if payload.get("schema_version") != 2:
        raise HTTPException(422, "Result schema does not match job")
    if payload.get("job_id") and payload["job_id"] != str(job.id):
        raise HTTPException(422, "Result job identity mismatch")
    reject_secrets(payload)
    assigned = {t["asset_id"]: t for t in job.payload["targets"]}
    targets = payload.get("target_results")
    if not isinstance(targets, list) or len(targets) != len(assigned):
        raise HTTPException(422, "Result must include every assigned target")
    seen = set()
    for result in targets:
        if not isinstance(result, dict):
            raise HTTPException(422, "Malformed target result")
        asset_id = result.get("asset_id")
        if not isinstance(asset_id, str) or asset_id not in assigned or asset_id in seen:
            raise HTTPException(422, "Result asset is not uniquely assigned to this job")
        seen.add(asset_id)
        for field in ("platform", "instance", "port", "execution_mode", "hostname", "ip_address"):
            if result.get(field) != assigned[asset_id].get(field):
                raise HTTPException(422, f"Result target {field} mismatch")
        if result.get("status") not in {"success", "partial_success", "failed"}:
            raise HTTPException(422, "Invalid target status")
        coverage = result.get("coverage", {})
        if not isinstance(coverage, dict) or any(not isinstance(v, str) or v not in {"complete", "partial", "unavailable", "not_applicable"} for v in coverage.values()):
            raise HTTPException(422, "Invalid coverage")
        for field, maximum in (("accounts", 50000), ("probes", 500), ("password_policies", 1000), ("warnings", 1000)):
            values = result.get(field, [])
            if not isinstance(values, list) or len(values) > maximum:
                raise HTTPException(422, f"Invalid or oversized {field}")
        for account in result.get("accounts", []):
            if not isinstance(account, dict) or not isinstance(account.get("account_name"), str) or not 1 <= len(account["account_name"]) <= 255:
                raise HTTPException(422, "Invalid account identity")
            if not isinstance(account.get("evidence_summary", {}), dict):
                raise HTTPException(422, "Invalid account evidence")
            if result["platform"] == "windows" and normalize_account_dates(account):
                if result["status"] == "success":
                    result["status"] = "partial_success"
                warnings = result.setdefault("warnings", [])
                if INVALID_DATE_WARNING not in warnings:
                    warnings.append(INVALID_DATE_WARNING)
            try:
                ACCOUNT_ADAPTER.validate_python({"source_type": "connector_agent", **account})
            except ValidationError:
                raise HTTPException(422, "Invalid account fields") from None
            ents = account.get("entitlements", [])
            if not isinstance(ents, list) or len(ents) > 10000 or not all(isinstance(e, dict) and isinstance(e.get("name"), str) and isinstance(e.get("kind"), str) for e in ents):
                raise HTTPException(422, "Invalid entitlements")
        if not all(isinstance(p, dict) and isinstance(p.get("probe_key"), str) for p in result.get("probes", [])):
            raise HTTPException(422, "Invalid probes")
        for policy in result.get("password_policies", []):
            from app.models.enums import PolicySource, PolicyScope
            try:
                if not isinstance(policy, dict) or not isinstance(policy.get("policy_name"), str):
                    raise ValueError()
                PolicySource(policy.get("policy_source"))
                PolicyScope(policy.get("policy_scope"))
                POLICY_ADAPTER.validate_python(policy)
            except (ValueError, TypeError):
                raise HTTPException(422, "Invalid password policy identity") from None
        required = {"accounts"}
        if job.payload.get("scan_type") != "basic_discovery":
            required.add("entitlements")
        if job.payload.get("collect_password_policy") or job.payload.get("scan_type") == "password_policy":
            if "password_policy" in coverage and "password_policies" not in coverage:
                coverage["password_policies"] = coverage["password_policy"]
            required.add("password_policies")
        from adpct_discovery.runtime import REQUIRED, LINUX
        required_probes = REQUIRED.get(result["platform"], set())
        if result["platform"] in LINUX and job.payload.get("scan_type") == "basic_discovery":
            required_probes = {"getent_passwd", "getent_group"}
        successful_probes = {p["probe_key"] for p in result.get("probes", []) if p.get("exit_code") == 0}
        missing_probes = required_probes - successful_probes
        if missing_probes:
            coverage["entitlements"] = "partial"
            result["coverage"] = coverage
        incomplete = [section for section in required if coverage.get(section) != "complete"]
        if missing_probes:
            incomplete.append("probes: " + ", ".join(sorted(missing_probes)))
        if not result.get("probes"):
            incomplete.append("probes")
        if "password_policies" in required and coverage.get("password_policies") == "complete" and not result.get("password_policies"):
            incomplete.append("password_policies")
        if result.get("status") == "success" and incomplete:
            result["status"] = "partial_success"
            result["warnings"] = [*result.get("warnings", []), "Incomplete required evidence: " + ", ".join(sorted(incomplete))]
        result["accounts_discovered"] = len(result.get("accounts", []))
    statuses = [t["status"] for t in targets]
    payload["status"] = "success" if all(s == "success" for s in statuses) else (
        "failed" if all(s == "failed" for s in statuses) else "partial_success")
    payload["accounts_discovered"] = sum(t["accounts_discovered"] for t in targets)
    payload["assets_scanned"] = sum(t["status"] != "failed" for t in targets)
    payload["targets_total"] = len(targets)
    payload["targets_done"] = len(targets)
    payload["targets_failed"] = sum(t["status"] != "success" for t in targets)


def gate_completion(db, job, requested_status):
    from app.models.connector_agent import ConnectorAgentResult
    if job.payload.get("schema_version") != 2 or requested_status.value not in {"success", "partial_success"}:
        return
    result = db.get(ConnectorAgentResult, job.result_id) if job.result_id else None
    if not result or not result.is_complete or not result.processed_at or result.processing_error:
        raise HTTPException(409, "A complete, processed result is required")
    if (result.payload or {}).get("status") != requested_status.value:
        raise HTTPException(409, "Final status must match validated result coverage")


def sanitized_result(value):
    """Redact legacy stored evidence before exposing it through the console."""
    from app.services.connector_job_dispatch import SECRET_KEYS
    if isinstance(value, dict):
        return {k: sanitized_result(v) for k, v in value.items() if k.lower() not in SECRET_KEYS}
    if isinstance(value, list):
        return [sanitized_result(item) for item in value]
    try:
        reject_secrets(value)
    except HTTPException:
        return "[REDACTED]"
    return value
