import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src/discovery-core/src"))


def test_standalone_package_exists():
    assert importlib.util.find_spec("adpct_discovery.runtime") is not None


@pytest.mark.parametrize("platform", ["oracle_db", "mysql", "mongodb", "mssql", "postgresql", "redis", "rhel", "centos", "ubuntu", "sles", "solaris", "aix", "hpux"])
def test_missing_credential_never_returns_mock_accounts(platform):
    from adpct_discovery.runtime import collect_target
    result = collect_target({"asset_id": "a", "hostname": "example.invalid", "platform": platform,
                             "execution_mode": "database" if platform in {"oracle_db", "mysql", "mongodb", "mssql", "postgresql", "redis"} else "ssh"}, None)
    assert result["status"] == "failed"
    assert result["accounts"] == []
    assert result["error_code"] == "credential_required"


def test_json_conversion_preserves_dates_and_redacts_secrets():
    from adpct_discovery.serialization import json_safe
    value = json_safe({"last_login": datetime(2026, 1, 1, tzinfo=timezone.utc),
                       "password": "hidden", "password_last_changed": datetime(2026, 1, 1),
                       "authentication_string": "hash"})
    assert value["last_login"].startswith("2026-01-01")
    assert value["password_last_changed"].startswith("2026-01-01")
    assert "hidden" not in json.dumps(value)
    assert "hash" not in json.dumps(value)


def test_missing_required_probe_is_partial(monkeypatch):
    from adpct_discovery import runtime
    from adpct_discovery.contracts import CollectionResult, NormalizedAccount
    from adpct_discovery.enums import Platform
    class Incomplete:
        def collect_live(self, target, credential):
            return CollectionResult(Platform.oracle_db, [], [NormalizedAccount("observed", "oracle_db")])
    monkeypatch.setattr(runtime, "collector_for", lambda platform: Incomplete())
    result = runtime.collect_target({"asset_id": "a", "hostname": "db", "platform": "oracle_db", "execution_mode": "database"}, {"username": "audit", "secret": "secret"})
    assert result["status"] == "partial_success"
    assert result["coverage"]["accounts"] != "complete"
    assert result["accounts_discovered"] == 1


def test_errors_are_sanitized(monkeypatch):
    from adpct_discovery import runtime
    class Broken:
        def collect_live(self, target, credential):
            raise RuntimeError("password=hunter2 postgres://audit:hunter2@db")
    monkeypatch.setattr(runtime, "collector_for", lambda platform: Broken())
    result = runtime.collect_target({"asset_id": "a", "hostname": "db", "platform": "mysql", "execution_mode": "database"}, {"username": "audit", "secret": "hunter2"})
    assert result["status"] == "failed"
    assert "hunter2" not in json.dumps(result)


@pytest.mark.parametrize("platform", ["solaris", "aix", "hpux"])
def test_uncertified_native_runtime_rejected(platform):
    from adpct_discovery.runtime import collect_target
    result = collect_target({"asset_id": "a", "hostname": "localhost", "platform": platform, "execution_mode": "local"}, None)
    assert result["error_code"] == "runtime_not_certified"


def test_clean_import_without_backend_or_drivers():
    import subprocess
    package = str(Path(__file__).resolve().parents[2] / "src/discovery-core/src")
    code = "import sys; sys.path.insert(0," + repr(package) + "); from adpct_discovery.runtime import collector_for; [collector_for(p) for p in ['oracle_db','mysql','mongodb','mssql','postgresql','redis','rhel','solaris','aix','hpux']]; assert not any(m == 'app' or m.startswith('app.') for m in sys.modules)"
    completed = subprocess.run([sys.executable,"-I","-S","-c",code],capture_output=True,text=True)
    assert completed.returncode==0,completed.stderr
