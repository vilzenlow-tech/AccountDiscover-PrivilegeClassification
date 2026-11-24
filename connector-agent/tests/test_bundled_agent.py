"""Agent capabilities and bounded execution are independent of backend imports."""
import importlib
import time

import pytest


def module(name):
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError:
        pytest.fail(f"Missing bundled agent module: {name}")


def return_value(value):
    return value


def slow_value():
    time.sleep(30)
    return {"status": "success"}


def leak_error():
    raise RuntimeError("password=do-not-publish")


def test_capabilities_disable_only_missing_driver(monkeypatch):
    registry = module("adpct_agent.scanners.registry")
    monkeypatch.setattr(registry, "available_module", lambda name: name not in {"oracledb"})
    monkeypatch.setattr(registry, "local_platform", lambda: "rhel")
    caps = {item["platform"]: item for item in registry.capabilities()}
    assert caps["oracle_db"]["available"] is False
    assert "oracledb" in caps["oracle_db"]["reason"]
    assert caps["mysql"]["available"] is True
    assert caps["mysql"]["modes"] == ["database"]
    assert caps["rhel"]["modes"] == ["local", "ssh"]
    assert caps["ubuntu"]["modes"] == ["ssh"]


def test_missing_core_keeps_windows_and_heartbeat_available(monkeypatch):
    registry = module("adpct_agent.scanners.registry")
    monkeypatch.setattr(registry, "available_module", lambda name: name == "winrm")
    caps = {item["platform"]: item for item in registry.capabilities()}
    assert caps["windows"]["available"] is True
    assert caps["oracle_db"]["available"] is False


@pytest.mark.parametrize("failure", [ImportError, OSError, RuntimeError])
def test_installed_driver_import_failure_disables_only_affected_capability(monkeypatch, caplog, failure):
    registry = module("adpct_agent.scanners.registry")
    def import_driver(name):
        if name == "pymssql":
            raise failure("native loader failed: password=never-publish")
        return object()
    # All modules are installed, but one driver's native dependency is unusable.
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: object())
    monkeypatch.setattr(importlib, "import_module", import_driver)
    monkeypatch.setattr(registry, "local_platform", lambda: "rhel")
    caps = {item["platform"]: item for item in registry.capabilities()}
    assert caps["mssql"]["available"] is False
    assert caps["oracle_db"]["available"] is True
    assert caps["windows"]["available"] is True
    assert caps["rhel"]["modes"] == ["local", "ssh"]
    assert "never-publish" not in str(caps)
    assert "never-publish" not in caplog.text


def test_worker_returns_large_result_without_pipe_deadlock():
    runner = module("adpct_agent.process_runner")
    data = {"status": "success", "accounts": ["a" * 1000] * 200}
    assert runner.run_bounded(return_value, (data,), 5, lambda: False) == data


def test_worker_timeout_is_bounded():
    runner = module("adpct_agent.process_runner")
    before = time.monotonic()
    result = runner.run_bounded(slow_value, (), 0.2, lambda: False)
    assert result["status"] == "failed"
    assert result["error_code"] == "timeout"
    assert time.monotonic() - before < 4


def test_worker_cancellation_and_errors_are_sanitized():
    runner = module("adpct_agent.process_runner")
    assert runner.run_bounded(slow_value, (), 5, lambda: True)["error_code"] == "cancelled"
    result = runner.run_bounded(leak_error, (), 5, lambda: False)
    assert result["status"] == "failed"
    assert "do-not-publish" not in str(result)


def test_credential_resolution_requires_verified_transport():
    from adpct_agent.client import ConsoleClient
    from adpct_agent.config import AgentConfig
    client = ConsoleClient(AgentConfig(console_url="http://192.0.2.1", connector_id="agent"))
    assert hasattr(client, "resolve_job_credential"), "Missing scoped credential resolution"
    with pytest.raises(ValueError, match="verified HTTPS"):
        client.resolve_job_credential("job", "asset")
    insecure = ConsoleClient(AgentConfig(console_url="https://console.example", verify_tls=False))
    with pytest.raises(ValueError, match="verified HTTPS"):
        insecure.resolve_job_credential("job", "asset")


def test_localhost_credential_request_sends_only_asset_reference(monkeypatch):
    from adpct_agent.client import ConsoleClient
    from adpct_agent.config import AgentConfig
    client = ConsoleClient(AgentConfig(console_url="http://127.0.0.1:8000", connector_id="agent"))
    assert hasattr(client, "resolve_job_credential"), "Missing scoped credential resolution"
    calls = []

    class Response:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {"username": "reader", "secret": "transient"}

    def post(url, **kwargs):
        calls.append((url, kwargs))
        return Response()

    monkeypatch.setattr(client._session, "post", post)
    assert client.resolve_job_credential("job", "asset")["username"] == "reader"
    assert calls[0][1]["json"] == {"asset_id": "asset"}
    assert calls[0][0].endswith("/agent/jobs/job/credentials/resolve")
