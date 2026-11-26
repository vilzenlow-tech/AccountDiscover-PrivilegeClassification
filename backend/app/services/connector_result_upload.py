"""Bounded, idempotent result upload and processing."""
import base64
import gzip
import hashlib
import io
import json
from datetime import UTC, datetime

from fastapi import HTTPException

from app.models.connector_agent import ConnectorAgentResult, ConnectorAgentResultChunk
from app.services.connector_job_credentials import assigned_job
from app.services.connector_result_ingestion import ingest_connector_result
from app.services.connector_result_validation import MAX_RESULT_BYTES, validate_result


def process_result(db, result, job):
    chunks = db.query(ConnectorAgentResultChunk).filter_by(result_id=result.id).order_by(
        ConnectorAgentResultChunk.chunk_index).all()
    compressed = b"".join(base64.b64decode(c.data, validate=True) for c in chunks)
    if result.checksum and hashlib.sha256(compressed).hexdigest() != result.checksum:
        raise HTTPException(400, "Total checksum mismatch")
    try:
        if result.content_encoding == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
                raw = stream.read(MAX_RESULT_BYTES + 1)
        else:
            raw = compressed
        if len(raw) > MAX_RESULT_BYTES:
            raise HTTPException(413, "Result exceeds maximum decoded size")
        payload = json.loads(raw)
    except (ValueError, OSError, EOFError):
        if job.payload.get("schema_version") == 2:
            raise HTTPException(422, "Invalid encoded result JSON") from None
        result.processing_error = "Result JSON decode failed"
        result.processed_at = datetime.now(UTC)
        return
    validate_result(job, payload)
    result.payload = payload
    targets = payload.get("target_results") or []
    result.accounts_discovered = int(payload.get("accounts_discovered") or sum(
        int(t.get("accounts_discovered") or 0) for t in targets if isinstance(t, dict)))
    result.assets_scanned = int(payload.get("assets_scanned") or sum(
        t.get("status") in {"success", "partial_success"} for t in targets if isinstance(t, dict)))
    result.size_bytes = len(compressed)
    ingest_connector_result(db, result)
    result.processing_error = None
    result.processed_at = datetime.now(UTC)


def upload_result(db, agent, body):
    job = assigned_job(db, agent.id, body.job_id, lock=True)
    v2 = job.payload.get("schema_version") == 2
    if body.chunk_index >= body.chunk_count:
        raise HTTPException(422, "Chunk index exceeds count")
    if v2 and (job.status.value in {"cancelled", "timed_out"} or job.cancel_requested_at):
        raise HTTPException(409, "Job is no longer active")
    if v2 and not body.total_checksum:
        raise HTTPException(422, "Version 2 uploads require a total checksum")
    try:
        chunk = base64.b64decode(body.data, validate=True)
    except ValueError:
        raise HTTPException(400, "Invalid base64 data") from None
    if hashlib.sha256(chunk).hexdigest() != body.checksum:
        raise HTTPException(400, "Chunk checksum mismatch")
    result = db.query(ConnectorAgentResult).filter_by(agent_id=agent.id, job_id=job.id).order_by(
        ConnectorAgentResult.created_at.desc()).first()
    if result and (result.chunk_count != body.chunk_count or result.content_encoding != body.content_encoding
                   or (result.checksum and body.total_checksum and result.checksum != body.total_checksum)):
        raise HTTPException(409, "Result upload metadata changed")
    if not result:
        result = ConnectorAgentResult(agent_id=agent.id, job_id=job.id, chunk_count=body.chunk_count,
            content_encoding=body.content_encoding, checksum=body.total_checksum)
        db.add(result)
        db.flush()
    existing = db.query(ConnectorAgentResultChunk).filter_by(result_id=result.id, chunk_index=body.chunk_index).first()
    if existing and existing.checksum != body.checksum:
        raise HTTPException(409, "Result chunk changed")
    if result.is_complete:
        return result
    if not existing:
        current_size = sum(len(c.data) for c in db.query(ConnectorAgentResultChunk).filter_by(result_id=result.id))
        if current_size + len(body.data) > MAX_RESULT_BYTES * 2:
            raise HTTPException(413, "Result upload exceeds size limit")
        db.add(ConnectorAgentResultChunk(result_id=result.id, chunk_index=body.chunk_index,
            data=body.data, checksum=body.checksum, received_at=datetime.now(UTC)))
        result.chunks_received += 1
        db.flush()
    if result.chunks_received == result.chunk_count:
        result.is_complete = True
        process_result(db, result, job)
        job.result_id = result.id
    db.commit()
    db.refresh(result)
    return result
