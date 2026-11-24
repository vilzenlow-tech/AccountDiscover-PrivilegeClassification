import base64
import gzip
import importlib
import json

import pytest

from adpct_agent.config import AgentConfig
from adpct_agent.executor import JobExecutor


def load(name):
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError:
        pytest.fail(f"Missing module {name}")


class Client:
    def __init__(self):
        self.updates = []
        self.chunks = []
        self.offline = False
        self.validated_status = "success"

    def update_job_status(self, job_id, status, **kw):
        self.updates.append((status, kw))
        return {"status": status}

    def upload_result_chunk(self, **kw):
        if self.offline:
            raise OSError("console offline")
        self.chunks.append(kw)
        return {"is_complete": True, "processing_error": None, "validated_status": self.validated_status}


def job():
    return {"id": "job-1", "job_type": "discovery_credentialed", "payload": {
        "schema_version": 2, "scan_type": "credentialed_discovery",
        "targets": [{"asset_id": "asset-1", "platform": "oracle_db", "hostname": "db",
                     "port": 1521, "instance": "service", "execution_mode": "database"}],
    }}


def test_v2_policy_rejects_inline_credentials(monkeypatch):
    monkeypatch.setattr("adpct_agent.scanners.registry.validate_target", lambda *args: None)
    j = job()
    j["payload"]["targets"][0]["credential"] = {"secret": "never persist"}
    accepted, reason = JobExecutor(AgentConfig(), Client()).can_accept(j)
    assert not accepted
    assert "credential" in reason.lower()


def test_v2_checksum_is_required():
    assert JobExecutor(AgentConfig(), Client()).verify_payload_integrity(job()) is False


def test_v2_rechecks_target_scope(monkeypatch):
    monkeypatch.setattr("adpct_agent.scanners.registry.validate_target", lambda *args: None)
    cfg = AgentConfig()
    cfg.allowed_environments = ["lab"]
    cfg.allowed_tags = ["approved"]
    cfg.denied_tags = ["restricted"]
    executor = JobExecutor(cfg, Client())
    j = job()
    j["payload"]["targets"][0].update(environment="production", tags=["approved"])
    assert executor.can_accept(j)[0] is False
    j["payload"]["targets"][0].update(environment="lab", tags=["approved", "restricted"])
    assert executor.can_accept(j)[0] is False
    j["payload"]["targets"][0].update(tags=["approved"])
    assert executor.can_accept(j)[0] is True


def test_repeated_poll_does_not_fail_an_active_job():
    client = Client()
    executor = JobExecutor(AgentConfig(), client)
    executor._active_jobs["job-1"] = object()
    assert executor.submit(job()) is False
    assert client.updates == []


def test_health_survives_missing_metrics_and_reports_capabilities(monkeypatch):
    import sys
    from adpct_agent.main import _build_health
    monkeypatch.setitem(sys.modules, "psutil", None)
    result = _build_health(AgentConfig(), JobExecutor(AgentConfig(), Client()))
    assert result["payload"]["discovery_schema_version"] == 2
    assert any(c["platform"] == "oracle_db" for c in result["payload"]["discovery_capabilities"])


def test_spool_encrypts_results_and_does_not_rescan_on_upload_retry(tmp_path, monkeypatch):
    runtime = load("adpct_agent.bundle_runtime")
    spool = load("adpct_agent.result_spool")
    cfg = AgentConfig()
    cfg.result_queue_dir = str(tmp_path)
    client = Client()
    executor = JobExecutor(cfg, client)
    calls = []
    def scan(*args):
        calls.append(1)
        return {"status": "success", "accounts_discovered": 1,
                "accounts": [{"account_name": "private-account"}], "coverage": {"accounts": "complete"}}
    monkeypatch.setattr(runtime, "run_bounded", scan)
    client.offline = True
    runtime.execute_v2(executor, job())
    assert len(calls) == 1
    assert len(spool.ResultSpool(cfg).pending()) == 1
    assert all(b"private-account" not in p.read_bytes() for p in tmp_path.iterdir() if p.is_file())
    client.offline = False
    runtime.flush_pending(executor)
    assert len(calls) == 1
    assert spool.ResultSpool(cfg).pending() == []
    data = json.loads(gzip.decompress(base64.b64decode(client.chunks[0]["data_b64"])))
    assert data["schema_version"] == 2
    assert data["target_results"][0]["instance"] == "service"
    assert client.updates[-1][0] == "success"


def test_partial_target_keeps_observed_accounts(tmp_path, monkeypatch):
    runtime = load("adpct_agent.bundle_runtime")
    cfg = AgentConfig()
    cfg.result_queue_dir = str(tmp_path)
    client = Client()
    client.validated_status = "partial_success"
    monkeypatch.setattr(runtime, "run_bounded", lambda *args: {
        "status": "partial_success", "accounts_discovered": 2,
        "accounts": [{"account_name": "one"}, {"account_name": "two"}],
        "coverage": {"accounts": "complete", "grants": "unavailable"},
    })
    runtime.execute_v2(JobExecutor(cfg, client), job())
    data = json.loads(gzip.decompress(base64.b64decode(client.chunks[0]["data_b64"])))
    assert data["status"] == "partial_success"
    assert data["accounts_discovered"] == 2
    assert client.updates[-1][0] == "partial_success"
