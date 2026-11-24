from adpct_agent.config import AgentConfig
from adpct_agent.executor import JobExecutor


class RecordingClient:
    def __init__(self):
        self.status_updates = []

    def update_job_status(self, job_id, status, **kwargs):
        self.status_updates.append((job_id, status, kwargs))
        return {"status": status}


def test_policy_rejected_job_is_marked_failed():
    cfg = AgentConfig(allowed_scan_modes=["safe"])
    client = RecordingClient()
    executor = JobExecutor(cfg, client)

    accepted = executor.submit({
        "id": "da502952-b7cb-4d4e-b93f-aef4ad994809",
        "job_type": "discovery_credentialed",
        "payload": {
            "scan_mode": "deep",
            "scan_profile": "standard",
            "targets": [{"hostname": "192.168.7.131", "platform": "windows"}],
        },
    })

    assert accepted is False
    assert client.status_updates == [
        (
            "da502952-b7cb-4d4e-b93f-aef4ad994809",
            "failed",
            {
                "progress_pct": 0,
                "error_message": "Scan mode 'deep' not in allowed modes: ['safe']",
            },
        )
    ]


def test_local_rhel_agent_collects_real_account_shape(monkeypatch):
    executor = JobExecutor(AgentConfig(), RecordingClient())
    monkeypatch.setattr(executor, "_local_addresses", lambda: {"192.168.7.130"})
    samples = {
        ("getent", "passwd"): (
            "root:x:0:0:root:/root:/bin/bash\n"
            "admin:x:1000:1000:Admin:/home/admin:/bin/bash\n"
            "adpct:x:978:976::/opt/adpct-agent:/sbin/nologin\n"
        ),
        ("getent", "group"): "root:x:0:\nwheel:x:10:admin\nadmin:x:1000:\nadpct:x:976:\n",
        ("lastlog",): "Username Port From Latest\nadmin pts/1 192.168.7.1 Sat Sep 26 23:31:08 +0800 2026\n",
    }
    monkeypatch.setattr(executor, "_probe", lambda command, **_: samples[tuple(command)])

    result = executor._scan_target(
        {"asset_id": "asset-1", "hostname": "192.168.7.130", "ip_address": "192.168.7.130", "platform": "rhel"},
        {}, "discovery_full",
    )

    assert result["status"] == "success"
    assert result["accounts_discovered"] == 3
    assert result["evidence"]["probes"] == {
        "getent_passwd": 3, "getent_group": 4, "lastlog_observed": 1,
    }
    root = next(a for a in result["accounts"] if a["account_name"] == "root")
    admin = next(a for a in result["accounts"] if a["account_name"] == "admin")
    assert any(e["kind"] == "unix_uid0" for e in root["entitlements"])
    assert "wheel" in admin["evidence_summary"]["groups"]
    assert admin["last_login"] == "2026-09-26T23:31:08+08:00"
    assert result["ip_address"] == "192.168.7.130"


def test_linux_agent_rejects_nonlocal_target_and_unimplemented_platform(monkeypatch):
    executor = JobExecutor(AgentConfig(), RecordingClient())
    monkeypatch.setattr(executor, "_local_addresses", lambda: {"192.168.7.130"})
    monkeypatch.setattr(executor, "_probe", lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("probe must not run")))

    remote = executor._scan_target({"hostname": "192.168.7.132", "platform": "centos"}, {}, "discovery_full")
    unsupported = executor._scan_target({"hostname": "192.168.7.130", "platform": "oracle_db"}, {}, "discovery_full")

    assert remote["status"] == "failed"
    assert "not this agent host" in remote["error"]
    assert unsupported["status"] == "failed"
    assert "No standalone agent scanner" in unsupported["error"]
