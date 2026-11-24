import pytest
from adpct_discovery.contracts import Credential, Target
from adpct_discovery.enums import Platform


def test_local_host_and_distro_rejected(monkeypatch):
    from adpct_discovery.transports import local_unix
    monkeypatch.setattr(local_unix.platform, "system", lambda: "Linux")
    monkeypatch.setattr(local_unix.platform, "freedesktop_os_release", lambda: {"ID":"ubuntu"})
    monkeypatch.setattr(local_unix.socket, "gethostname", lambda: "agent")
    monkeypatch.setattr(local_unix.socket, "getfqdn", lambda: "agent.example")
    with pytest.raises(ValueError, match="nonlocal_target"):
        local_unix.validate_local_target(Target("a","other",None,None,None,Platform.ubuntu))
    with pytest.raises(ValueError, match="distro_mismatch"):
        local_unix.validate_local_target(Target("a","agent",None,None,None,Platform.rhel))


def test_local_runner_rejects_arbitrary_commands():
    from adpct_discovery.transports.local_unix import LocalRunner
    with LocalRunner() as runner:
        with pytest.raises(ValueError): runner.run("echo $(touch /tmp/unsafe)")


def test_linux_privilege_lifecycle_and_incomplete_evidence(monkeypatch):
    from adpct_discovery.collectors._linux_ssh import LinuxSSHCollector
    from adpct_discovery.transports import ssh
    class Runner:
        observed_fingerprint="verified"
        failures=[]
        def __init__(self, **kw): pass
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def run(self,cmd):
            if cmd=="getent passwd": return "root:x:0:0:root:/root:/bin/bash\nbroken:x:no:0:bad:/:/bin/sh"
            if cmd=="getent group": return "root:x:0:root"
            if "/etc/shadow" in cmd: return "root:!locked:20000:90:21000"
            if "lastlog" in cmd: return "root **Never logged in**"
            return ""
    monkeypatch.setattr(ssh,"SSHRunner",Runner)
    collector=LinuxSSHCollector(); collector.platform=Platform.rhel
    result=collector.collect_live(Target("a","host",None,None,None,Platform.rhel), Credential("audit","password","secret"))
    assert len(result.accounts)==1
    assert result.accounts[0].enabled_status=="locked"
    assert result.accounts[0].password_last_changed is not None
    assert result.warnings
    assert "!locked" not in repr(result)


def test_empty_linux_policy_is_unknown():
    from adpct_discovery.collectors.linux_policy import collect_policy
    policy=collect_policy({},Target("a","host",None,None,None,Platform.rhel))[0]
    assert policy.min_password_length is None
    assert policy.collection_error


@pytest.mark.parametrize("platform, module, cls, output, entitlement",[
    ("solaris","solaris","SolarisCollector", "root:x:0:0:root:/:/bin/sh", "solaris_rbac_role"),
    ("aix","aix","AIXCollector", "root id=0 account_locked=false groups=system roles=admin", "aix_rbac_role"),
    ("hpux","hpux","HPUXCollector", "root:x:0:0:root:/:/bin/sh", "unix_uid0"),
])
def test_legacy_unix_native_identity(monkeypatch,platform,module,cls,output,entitlement):
    from importlib import import_module
    from adpct_discovery.transports import ssh
    class Runner:
        observed_fingerprint="verified"
        failures=[]
        def __init__(self, **kw): pass
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def run(self,cmd):
            if "passwd" in cmd or cmd.startswith("lsuser"): return output
            if "/etc/user_attr" in cmd: return "root::::roles=admin;profiles=All"
            return ""
    monkeypatch.setattr(ssh,"SSHRunner",Runner)
    result=getattr(import_module("adpct_discovery.collectors."+module),cls)().collect_live(Target("a","host",None,None,None,Platform(platform)),Credential("audit","password","secret"))
    assert result.accounts[0].account_name=="root"
    assert any(e.kind==entitlement for e in result.accounts[0].entitlements)


def test_shadow_catalog_strips_hashes_at_source():
    from adpct_discovery.transports.catalog import checked_command
    command = checked_command("awk -F: 'BEGIN{OFS=\":\"}{print $1,$2,$3,$5,$8}' /etc/shadow 2>/dev/null || true")
    assert "print $1,status,$3,$5,$8" in command
    assert "print $1,$2" not in command


def test_ssh_mismatch_rejects_before_auth(monkeypatch):
    import sys
    from types import SimpleNamespace
    from adpct_discovery.transports.ssh import SSHRunner, SSHHostKeyMismatch
    state={"authenticated":False,"closed":False}
    class Client:
        def set_missing_host_key_policy(self, policy): self.policy=policy
        def connect(self,**kwargs):
            self.policy.missing_host_key(self,"server",SimpleNamespace(asbytes=lambda:b"changed"))
            state["authenticated"]=True
        def close(self): state["closed"]=True
    monkeypatch.setitem(sys.modules,"paramiko",SimpleNamespace(SSHClient=Client,MissingHostKeyPolicy=object))
    with pytest.raises(SSHHostKeyMismatch):
        SSHRunner("server",22,"audit",password="secret",expected_fingerprint="expected")
    assert not state["authenticated"]
    assert state["closed"]


def test_local_full_uses_shared_collector_and_reports_missing_policy(monkeypatch):
    from adpct_discovery import runtime
    from adpct_discovery.transports import local_unix
    monkeypatch.setattr(local_unix,"validate_local_target",lambda spec:None)
    class Runner:
        observed_fingerprint=None
        failures=[]
        def __init__(self,**kwargs): pass
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def run(self,command):
            if command=="getent passwd": return "root:x:0:0:root:/root:/bin/bash"
            if command=="getent group": return "root:x:0:root"
            return ""
    monkeypatch.setattr(local_unix,"LocalRunner",Runner)
    result=runtime.collect_target({"asset_id":"a","hostname":"localhost","platform":"rhel","execution_mode":"local"},None,{"collect_password_policy":True,"scan_type":"full_discovery"})
    assert result["accounts_discovered"]==1
    assert result["status"]=="partial_success"
    assert result["coverage"]["password_policies"]=="unavailable"


def test_linux_basic_never_reads_shadow(monkeypatch):
    from adpct_discovery import runtime
    from adpct_discovery.transports import local_unix
    monkeypatch.setattr(local_unix,"validate_local_target",lambda spec:None)
    class Runner:
        observed_fingerprint=None
        failures=[]
        def __init__(self,**kwargs): pass
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def run(self,command):
            assert command in {"getent passwd","getent group"}
            return "root:x:0:0:root:/root:/bin/bash" if command=="getent passwd" else "root:x:0:root"
    monkeypatch.setattr(local_unix,"LocalRunner",Runner)
    result=runtime.collect_target({"asset_id":"a","hostname":"localhost","platform":"rhel","execution_mode":"local"},None,{"scan_type":"basic_discovery"})
    assert result["status"]=="success"
    assert result["accounts_discovered"]==1
    assert result["coverage"]["entitlements"]=="not_applicable"


def test_linux_primary_group_confers_sudo(monkeypatch):
    from adpct_discovery.collectors._linux_ssh import LinuxSSHCollector
    from adpct_discovery.transports import ssh
    class Runner:
        observed_fingerprint="verified"
        failures=[]
        def __init__(self,**kwargs): pass
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def run(self,cmd):
            if cmd=="getent passwd": return "operator:x:1000:10:operator:/home/operator:/bin/bash"
            if cmd=="getent group": return "wheel:x:10:"
            if cmd=="cat /etc/sudoers 2>/dev/null || true": return "%wheel ALL=(ALL) ALL"
            return ""
    monkeypatch.setattr(ssh,"SSHRunner",Runner)
    collector=LinuxSSHCollector();collector.platform=Platform.rhel
    result=collector.collect_live(Target("a","host",None,None,None,Platform.rhel),Credential("audit","password","secret"))
    assert any(e.kind=="unix_group" and e.name=="wheel" for e in result.accounts[0].entitlements)
    assert any(e.kind=="sudo_rule" for e in result.accounts[0].entitlements)
