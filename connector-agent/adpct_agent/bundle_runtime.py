"""Version-2 scan orchestration. Secrets live only inside a bounded child process."""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import logging
import time
from datetime import datetime, timezone

import requests

from .client import ConsoleClient
from .process_runner import run_bounded
from .result_spool import ResultSpool

log = logging.getLogger("adpct.bundle")


def _scan(cfg, job_id: str, target: dict, payload: dict) -> dict:
    from .scanners.registry import validate_target
    validate_target(target, payload["scan_type"])
    credential = None
    try:
        if target["execution_mode"] != "local":
            credential = ConsoleClient(cfg).resolve_job_credential(job_id, target["asset_id"])
        options = {**target.get("options", {}), "scan_type": payload["scan_type"],
                   "collect_password_policy": bool(payload.get("collect_password_policy"))}
        if target["platform"] == "windows":
            from .scanners.windows import WindowsScanner
            result = WindowsScanner().scan(target, {"credential": credential, "options": options})
            # Legacy Windows collection suppresses some group/rights probe errors.
            # Preserve observations without claiming completeness it cannot establish.
            result["coverage"] = {"accounts": "complete", "entitlements": "partial"}
            result["status"] = "partial_success"
            result["warnings"] = ["Windows scanner does not report complete privilege-probe coverage"]
            if options["collect_password_policy"] or payload["scan_type"] == "password_policy":
                result["coverage"]["password_policy"] = "unavailable"
                result["status"] = "partial_success"
                result["warnings"].append("Windows agent password-policy upload is not implemented")
            result["probes"] = [{"probe_key": "windows_scan", "exit_code": 0,
                                 "duration_ms": result.get("evidence", {}).get("duration_ms", 0)}]
            return result
        from adpct_discovery.runtime import collect_target
        return collect_target(target, credential, options)
    finally:
        if isinstance(credential, dict):
            credential.clear()


def upload(executor, payload: dict) -> None:
    size = payload.setdefault("_upload_chunk_size", executor.cfg.result_chunk_size_mb * 1024 * 1024)
    if type(size) is not int or size <= 0:
        raise ValueError("Invalid result upload chunk size")
    wire_payload = {key: value for key, value in payload.items() if key != "_upload_chunk_size"}
    compressed = gzip.compress(json.dumps(wire_payload, allow_nan=False).encode(), mtime=0)
    checksum = hashlib.sha256(compressed).hexdigest()
    chunks = [compressed[i:i + size] for i in range(0, len(compressed), size)]
    response = {}
    for index, chunk in enumerate(chunks):
        response = executor.client.upload_result_chunk(
            job_id=payload["job_id"], chunk_index=index, chunk_count=len(chunks),
            data_b64=base64.b64encode(chunk).decode(), checksum=hashlib.sha256(chunk).hexdigest(),
            total_checksum=checksum,
        )
    if not response.get("is_complete") or response.get("processing_error"):
        raise RuntimeError("Result upload was not completely processed")
    validated_status = response.get("validated_status")
    if validated_status not in {"success", "partial_success", "failed"}:
        raise RuntimeError("Result upload did not report validated completion status")
    executor.client.update_job_status(
        payload["job_id"], validated_status, progress_pct=100,
        progress_message=f"Completed: {payload['accounts_discovered']} observed accounts",
        targets_done=len(payload["target_results"]),
        targets_failed=sum(t["status"] != "success" for t in payload["target_results"]),
    )


def flush_pending(executor) -> None:
    spool = ResultSpool(executor.cfg)
    for payload in spool.pending():
        with executor._lock:
            if payload["job_id"] in executor._active_jobs:
                continue
        try:
            upload(executor, payload)
            spool.remove(payload["job_id"])
        except Exception as exc:
            log.warning("Queued result upload pending (%s)", type(exc).__name__)


def execute_v2(executor, job: dict) -> None:
    job_id = job["id"]
    targets = job["payload"]["targets"]
    started = datetime.now(timezone.utc).isoformat()
    deadline = time.monotonic() + executor.cfg.job_timeout_seconds
    try:
        state = executor.client.update_job_status(job_id, "accepted", progress_pct=0)
        if state.get("status") == "cancelled":
            return
        executor.client.update_job_status(job_id, "running", targets_total=len(targets), targets_done=0)
        results = []
        last_check = 0.0

        def cancelled():
            nonlocal last_check
            if time.monotonic() - last_check < 2:
                return False
            last_check = time.monotonic()
            try:
                response = executor.client.get_job_status(job_id)
            except requests.HTTPError as exc:
                # Revocation is authoritative; a transient console outage is not cancellation.
                if exc.response is not None and exc.response.status_code in {401, 403, 404, 409}:
                    return True
                log.warning("Progress check unavailable (%s)", type(exc).__name__)
                return False
            except (requests.RequestException, OSError) as exc:
                log.warning("Progress check unavailable (%s)", type(exc).__name__)
                return False
            return response.get("status") == "cancelled"

        for target in targets:
            result = run_bounded(_scan, (executor.cfg, job_id, target, job["payload"]),
                                 max(0, deadline - time.monotonic()), cancelled)
            if result.get("error_code") == "cancelled":
                return
            # Bind all results, including failures, to the original immutable job target.
            result.update({key: target.get(key) for key in
                           ("asset_id", "platform", "hostname", "ip_address", "port", "instance", "execution_mode")})
            result["schema_version"] = 2
            results.append(result)
        statuses = [r["status"] for r in results]
        status = "success" if all(s == "success" for s in statuses) else (
            "partial_success" if any(s in {"success", "partial_success"} for s in statuses) else "failed")
        payload = {"schema_version": 2, "job_id": job_id, "status": status,
                   "started_at": started, "completed_at": datetime.now(timezone.utc).isoformat(),
                   "accounts_discovered": sum(r.get("accounts_discovered", 0) for r in results),
                   "assets_scanned": sum(s in {"success", "partial_success"} for s in statuses),
                   "target_results": results}
        spool = ResultSpool(executor.cfg)
        spool.save(payload)
        try:
            upload(executor, payload)
            spool.remove(job_id)
        except Exception as exc:
            log.warning("Result saved for upload retry (%s)", type(exc).__name__)
    except Exception as exc:
        log.warning("Agent job failed (%s)", type(exc).__name__)
        try:
            executor.client.update_job_status(job_id, "failed", error_message=f"Agent execution failed ({type(exc).__name__})")
        except Exception:
            pass
    finally:
        with executor._lock:
            executor._active_jobs.pop(job_id, None)
