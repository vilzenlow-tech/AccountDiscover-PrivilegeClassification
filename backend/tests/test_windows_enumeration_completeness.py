"""Windows identity-probe failures must be explicit lifecycle evidence."""

import json
import sys
from types import SimpleNamespace

from app.collectors.base import Credential, Target
from app.collectors.windows import WindowsCollector
from app.models.enums import Platform


def _install_windows_session(monkeypatch, users):
    class Response:
        def __init__(self, payload):
            self.std_out = json.dumps(payload).encode()
            self.std_err = b""
            self.status_code = 0

    class Session:
        def run_ps(self, script):
            if "Get-LocalUser" in script:
                return Response(users)
            if "Win32_Service" in script:
                return Response([
                    {"Name": "Service", "StartName": "LocalSystem"},
                ])
            if "Get-ScheduledTask" in script:
                return Response([
                    {"TaskName": "Task", "UserId": "SYSTEM"},
                ])
            return Response({"hostname": "WIN01", "groups": {}, "errors": {}})

    monkeypatch.setitem(sys.modules, "winrm", SimpleNamespace(Session=lambda **kwargs: Session()))


def _target():
    return Target(
        asset_id="00000000-0000-0000-0000-000000000001",
        hostname="WIN01",
        ip_address=None,
        instance=None,
        port=None,
        platform=Platform.windows,
    )


def test_mixed_valid_and_malformed_windows_users_marks_enumeration_incomplete(monkeypatch):
    _install_windows_session(monkeypatch, [
        {"Name": "Administrator", "SID": "S-1-5-21-1-500", "Enabled": True},
        {"SID": "S-1-5-21-1-1001", "Enabled": True},
    ])

    result = WindowsCollector().collect_live(
        _target(),
        Credential(username="scanner", auth_method="password", secret="secret"),
    )

    assert [account.account_name for account in result.accounts] == ["Administrator"]
    assert result.account_enumeration_complete is False


def test_wholly_valid_windows_users_remain_complete(monkeypatch):
    _install_windows_session(monkeypatch, [
        {"Name": "Administrator", "SID": "S-1-5-21-1-500", "Enabled": True},
        {"Name": "alice", "SID": "S-1-5-21-1-1001", "Enabled": True},
    ])

    result = WindowsCollector().collect_live(
        _target(),
        Credential(username="scanner", auth_method="password", secret="secret"),
    )

    assert [account.account_name for account in result.accounts] == [
        "Administrator",
        "alice",
    ]
    assert result.account_enumeration_complete is True


def test_failed_essential_windows_probe_marks_enumeration_incomplete(monkeypatch):
    calls = 0

    class Response:
        def __init__(self, payload, *, status_code=0, stderr=b""):
            self.std_out = json.dumps(payload).encode()
            self.std_err = stderr
            self.status_code = status_code

    class Session:
        def run_ps(self, script):
            nonlocal calls
            calls += 1
            if calls == 1:
                return Response([], status_code=1, stderr=b"Get-LocalUser failed")
            if "groups" in script.lower():
                return Response({"hostname": "WIN01", "groups": {}, "errors": {}})
            return Response([])

    monkeypatch.setitem(sys.modules, "winrm", SimpleNamespace(Session=lambda **kwargs: Session()))
    target = Target(
        asset_id="00000000-0000-0000-0000-000000000001",
        hostname="WIN01",
        ip_address=None,
        instance=None,
        port=None,
        platform=Platform.windows,
    )

    result = WindowsCollector().collect_live(
        target, Credential(username="scanner", auth_method="password", secret="secret")
    )

    assert result.account_enumeration_complete is False
    assert any("Get-LocalUser" in warning for warning in result.warnings)
