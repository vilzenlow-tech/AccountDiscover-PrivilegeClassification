"""Console interruptions cannot corrupt retries, drop evidence, or defeat deadlines."""
import base64
import gzip
import time
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from adpct_agent import bundle_runtime as runtime
from adpct_agent.config import AgentConfig
from adpct_agent.executor import JobExecutor
from adpct_agent.process_runner import run_bounded
from adpct_agent.result_spool import ResultSpool


def slow_scan():
    time.sleep(10)
    return {"status": "success"}


def payload():
    return {"job_id": "retry-job", "status": "success", "accounts_discovered": 1,
            "target_results": [{"status": "success", "accounts": [{"account_name": "reader"}]}]}


class Console:
    def __init__(self):
        self.chunks = []
        self.updates = []
        self.fail_final_once = False
        self.validated_status = "success"

    def upload_result_chunk(self, **kwargs):
        self.chunks.append(kwargs)
        if self.chunks[0]["total_checksum"] != kwargs["total_checksum"]:
            raise ValueError("Result upload metadata changed")
        return {"is_complete": True, "validated_status": self.validated_status}

    def update_job_status(self, job_id, status, **kwargs):
        self.updates.append(status)
        if self.fail_final_once and status == "success":
            self.fail_final_once = False
            raise OSError("Lost final status response")
        return {"status": status}

    def get_job_status(self, job_id):
        return {"status": "running"}


def test_delayed_retry_after_uploaded_result_keeps_same_checksum(tmp_path):
    console = Console()
    console.fail_final_once = True
    executor = JobExecutor(AgentConfig(result_queue_dir=str(tmp_path)), console)
    result = payload()
    with pytest.raises(OSError):
        runtime.upload(executor, result)
    time.sleep(1.05)
    runtime.upload(executor, result)
    assert console.chunks[0]["data_b64"] == console.chunks[1]["data_b64"]
    assert gzip.decompress(base64.b64decode(console.chunks[1]["data_b64"]))


def test_final_status_uses_server_validated_coverage(tmp_path):
    console = Console()
    console.validated_status = "partial_success"
    runtime.upload(JobExecutor(AgentConfig(result_queue_dir=str(tmp_path)), console), payload())
    assert console.updates == ["partial_success"]


def test_console_progress_outage_keeps_observed_results(tmp_path, monkeypatch):
    console = Console()
    def disconnected(job_id):
        raise OSError("Console disconnected during collection")

    console.get_job_status = disconnected

    def scan(function, args, timeout, cancelled):
        assert cancelled() is False
        return {"status": "success", "accounts_discovered": 1, "accounts": [{"account_name": "reader"}]}

    monkeypatch.setattr(runtime, "run_bounded", scan)
    monkeypatch.setattr(runtime.time, "monotonic", lambda: 100.0)
    executor = JobExecutor(AgentConfig(result_queue_dir=str(tmp_path)), console)
    runtime.execute_v2(executor, {"id": "outage", "payload": {"targets": [{"asset_id": "asset-1"}]}})
    assert len(console.chunks) == 1
    assert console.updates[-1] == "success"


def test_slow_console_check_cannot_extend_worker_deadline():
    def delayed_cancel():
        time.sleep(1)
        return False

    started = time.monotonic()
    result = run_bounded(slow_scan, (), 0.05, delayed_cancel)
    assert result["error_code"] == "timeout"
    assert time.monotonic() - started < 0.7


def test_concurrent_spool_initialization_never_reads_unwritten_key(tmp_path, monkeypatch):
    from adpct_agent import result_spool
    original_fdopen = result_spool.os.fdopen
    first_writing = threading.Event()
    release_write = threading.Event()
    initial = True

    def pause_key_write(*args, **kwargs):
        nonlocal initial
        if initial:
            initial = False
            first_writing.set()
            release_write.wait(2)
        return original_fdopen(*args, **kwargs)

    monkeypatch.setattr(result_spool.os, "fdopen", pause_key_write)
    cfg = AgentConfig(result_queue_dir=str(tmp_path))
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(ResultSpool, cfg)
        assert first_writing.wait(1)
        second = pool.submit(ResultSpool, cfg)
        time.sleep(0.05)
        release_write.set()
        first.result().save(payload())
        assert second.result().pending()[0]["job_id"] == "retry-job"


def test_cancellation_checks_never_write_running_status(tmp_path, monkeypatch):
    console = Console()
    checks = []
    def read_status(job_id):
        checks.append(job_id)
        return {"status": "running"}
    console.get_job_status = read_status
    def scan(function, args, timeout, cancelled):
        assert cancelled() is False
        return {"status": "success", "accounts_discovered": 1}
    monkeypatch.setattr(runtime, "run_bounded", scan)
    monkeypatch.setattr(runtime.time, "monotonic", lambda: 100.0)
    runtime.execute_v2(JobExecutor(AgentConfig(result_queue_dir=str(tmp_path)), console),
                       {"id": "readonly", "payload": {"targets": [{"asset_id": "asset"}]}})
    assert checks == ["readonly"]
    assert console.updates == ["accepted", "running", "success"]


def test_windows_without_completeness_metadata_is_partial(monkeypatch):
    from adpct_agent.scanners import registry, windows
    monkeypatch.setattr(registry, "validate_target", lambda *args: None)
    monkeypatch.setattr(runtime.ConsoleClient, "resolve_job_credential", lambda *args: {"username": "reader", "secret": "transient"})
    monkeypatch.setattr(windows.WindowsScanner, "scan", lambda *args: {
        "status": "success", "accounts_discovered": 1, "accounts": [{"account_name": "observed"}],
        "evidence": {"probes": {"local_users": 1, "local_groups": 0, "user_rights": 0}},
    })
    result = runtime._scan(AgentConfig(), "windows-job", {"asset_id": "asset", "platform": "windows", "execution_mode": "winrm"}, {"scan_type": "full_discovery"})
    assert result["status"] == "partial_success"
    assert result["coverage"]["entitlements"] == "partial"
    assert result["accounts"][0]["account_name"] == "observed"
    assert result["warnings"]


def test_console_client_reads_assigned_job_status_without_mutation(monkeypatch):
    from adpct_agent.client import ConsoleClient
    client = ConsoleClient(AgentConfig(console_url="https://console.example", connector_id="agent-1", token="example"))
    calls = []
    class Response:
        def raise_for_status(self):
            pass
        def json(self):
            return {"status": "cancelled"}
    def get(url, **kwargs):
        calls.append((url, kwargs))
        return Response()
    monkeypatch.setattr(client._session, "get", get)
    assert hasattr(client, "get_job_status"), "Cancellation must use read-only job status"
    assert client.get_job_status("job-1")["status"] == "cancelled"
    assert calls[0][0] == "https://console.example/api/v1/connector-agents/agent-1/jobs/job-1/status"
    assert "json" not in calls[0][1]


def test_spooled_retry_preserves_chunk_boundaries_after_config_refresh(tmp_path):
    cfg = AgentConfig(result_queue_dir=str(tmp_path), result_chunk_size_mb=1)
    result = payload()
    # Incompressible evidence crosses the original 1 MiB chunk boundary.
    import random
    import json
    result["evidence"] = random.Random(42).randbytes(1_200_000).hex()
    spool = ResultSpool(cfg)
    spool.save(result)
    console = Console()
    runtime.upload(JobExecutor(cfg, console), result)
    first_chunks = list(console.chunks)
    cfg.result_chunk_size_mb = 2
    console.chunks = []
    runtime.upload(JobExecutor(cfg, console), spool.pending()[0])
    assert [(c["chunk_count"], c["checksum"]) for c in console.chunks] == [(c["chunk_count"], c["checksum"]) for c in first_chunks]
    wire = json.loads(gzip.decompress(b"".join(base64.b64decode(c["data_b64"]) for c in console.chunks)))
    assert set(wire) == {"job_id", "status", "accounts_discovered", "target_results", "evidence"}
