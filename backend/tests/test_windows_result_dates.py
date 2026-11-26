"""Windows wire dates normalize after chunk checksums, including old spool retries."""
import base64
import gzip
import hashlib
import json
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.main import app  # Register all models before creating the isolated schema.
from app.db import Base
from app.models.account import Account
from app.models.asset import Asset
from app.models.connector_agent import ConnectorAgentJob, ConnectorAgentResultChunk
from app.models.enums import Platform
from app.schemas.connector_agent import ResultUploadRequest
from app.services.connector_result_upload import upload_result
from app.services.connector_result_validation import validate_result
from adpct_agent.scanners.windows import build_accounts
from tests.test_connector_agents import _make_approved_agent


DATE_FIELDS = (
    "last_login", "password_last_changed", "password_expires_at",
    "account_expires_at", "platform_created_at",
)


def wire_result(value, field="last_login", platform="windows"):
    target = {"asset_id": str(uuid.uuid4()), "hostname": "HOST", "platform": platform,
              "execution_mode": "winrm", "instance": None, "port": 5985,
              "ip_address": "192.0.2.10"}
    account = build_accounts("HOST", [{"Name": "admin", "Enabled": True}], {}, [], [])[0]
    account[field] = value
    job = SimpleNamespace(id=uuid.uuid4(), payload={"schema_version": 2,
        "scan_type": "credentialed_discovery", "targets": [target]})
    payload = {"schema_version": 2, "target_results": [{**target, "status": "success",
        "coverage": {"accounts": "complete", "entitlements": "complete"},
        "accounts": [account], "probes": [{"probe_key": "windows_scan", "exit_code": 0}]}]}
    return job, payload


@pytest.mark.parametrize("field", DATE_FIELDS)
@pytest.mark.parametrize("wire, expected", [
    ("/Date(1750000000001)/", "2025-06-15T15:06:40.001000+00:00"),
    ("/Date(1750000000000+0800)/", "2025-06-15T15:06:40+00:00"),
    ("/Date(1750000000000-0430)/", "2025-06-15T15:06:40+00:00"),
    ("/Date(-1)/", "1969-12-31T23:59:59.999000+00:00"),
    ("2025-06-15T23:06:40+08:00", "2025-06-15T15:06:40+00:00"),
    ("2025-06-15T15:06:40Z", "2025-06-15T15:06:40+00:00"),
    (None, None),
])
def test_windows_datetime_fields_are_canonical_utc(field, wire, expected):
    job, payload = wire_result(wire, field)
    validate_result(job, payload)
    assert payload["target_results"][0]["accounts"][0][field] == expected
    assert payload["status"] == "success"


@pytest.mark.parametrize("wire", ["not-a-date", "/Date(9999999999999999999999)/", "/Date(1+9999)/", ""])
def test_invalid_windows_date_becomes_unknown_and_partial(wire):
    job, payload = wire_result(wire)
    validate_result(job, payload)
    result = payload["target_results"][0]
    assert result["accounts"][0]["last_login"] is None
    assert result["status"] == payload["status"] == "partial_success"
    assert result["warnings"] == ["Invalid Windows account datetime treated as unknown"]


def test_other_platform_dates_and_other_account_fields_stay_strict():
    job, payload = wire_result("not-a-date", platform="oracle_db")
    with pytest.raises(HTTPException, match="Invalid account fields"):
        validate_result(job, payload)
    job, payload = wire_result("/Date(1750000000000)/")
    payload["target_results"][0]["accounts"][0]["enabled_status"] = "invalid"
    with pytest.raises(HTTPException, match="Invalid account fields"):
        validate_result(job, payload)


def test_preexisting_chunk_retry_keeps_wire_checksums_and_ingests_windows_date():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        agent, _ = _make_approved_agent(db, "date-retry-agent")
        job, payload = wire_result("/Date(1750000000000+0800)/")
        target = job.payload["targets"][0]
        asset = Asset(id=uuid.UUID(target["asset_id"]), hostname=target["hostname"],
                      platform=Platform.windows)
        job = ConnectorAgentJob(id=job.id, agent_id=agent.id, payload=job.payload)
        db.add_all([asset, job])
        db.commit()
        wire = gzip.compress(json.dumps(payload).encode(), mtime=0)
        chunks = [wire[:len(wire) // 2], wire[len(wire) // 2:]]
        requests = [ResultUploadRequest(job_id=job.id, chunk_index=index, chunk_count=2,
            data=base64.b64encode(chunk).decode(), checksum=hashlib.sha256(chunk).hexdigest(),
            total_checksum=hashlib.sha256(wire).hexdigest()) for index, chunk in enumerate(chunks)]
        first = upload_result(db, agent, requests[0])
        assert not first.is_complete
        assert upload_result(db, agent, requests[0]).chunks_received == 1
        completed = upload_result(db, agent, requests[1])
        assert completed.is_complete and completed.processed_at
        assert upload_result(db, agent, requests[1]).id == completed.id
        account = db.query(Account).filter_by(asset_id=asset.id).one()
        assert account.last_login.replace(tzinfo=UTC) == datetime(2025, 6, 15, 15, 6, 40, tzinfo=UTC)
        persisted = db.query(ConnectorAgentResultChunk).filter_by(result_id=completed.id).order_by(
            ConnectorAgentResultChunk.chunk_index).all()
        assert [row.data for row in persisted] == [request.data for request in requests]
        assert completed.checksum == hashlib.sha256(wire).hexdigest()
    engine.dispose()
