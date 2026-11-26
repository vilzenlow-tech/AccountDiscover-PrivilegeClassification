"""Every collector must declare which probes make its account list complete.

Without this, the only safe assumption is that any narrowed profile might have
missed accounts — which is what forces full scans to be the only ones that can
detect disappearance.
"""
import sys
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.collectors import COLLECTOR_REGISTRY, get_collector
from app.collectors.base import CollectionResult, Credential, Target
from app.models.account import Account
from app.models.asset import Asset
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    Platform,
    PrincipalType,
    PrivilegeClass,
)
from app.services.lifecycle import (
    PriorState,
    collection_is_authoritative,
    record_lifecycle_events,
)

EXPECTED_PROBES = {
    Platform.rhel: ("getent_passwd",),
    Platform.centos: ("getent_passwd",),
    Platform.ubuntu: ("getent_passwd",),
    Platform.sles: ("getent_passwd",),
    Platform.solaris: ("getent_passwd",),
    Platform.aix: ("lsuser",),
    Platform.hpux: ("passwd",),
    Platform.windows: (
        "get_localusers",
        "get_localgroups_members",
        "services_runas",
        "scheduled_tasks_runas",
    ),
    Platform.oracle_db: ("dba_users",),
    # One vocabulary with the shared live collectors (adpct_discovery).
    Platform.mssql: ("server_principals", "databases", "db_users_roles"),
    Platform.mysql: ("mysql_users",),
    Platform.postgresql: ("pg_roles",),
    Platform.mongodb: ("usersInfo",),
    Platform.redis: ("acl_list",),
}
PLATFORMS = list(EXPECTED_PROBES)


def test_exact_account_enumeration_mapping_covers_every_registered_collector():
    assert set(EXPECTED_PROBES) == set(COLLECTOR_REGISTRY)
    assert {
        platform: get_collector(platform).account_enumeration_probes
        for platform in COLLECTOR_REGISTRY
    } == EXPECTED_PROBES


@pytest.mark.parametrize("platform", PLATFORMS, ids=[p.value for p in PLATFORMS])
def test_collector_declares_account_enumeration_probes(platform):
    collector = get_collector(platform)
    probes = collector.account_enumeration_probes
    assert isinstance(probes, tuple)
    assert probes, f"{platform.value} declares no account enumeration probes"


@pytest.mark.parametrize("platform", PLATFORMS, ids=[p.value for p in PLATFORMS])
def test_declared_probes_are_a_subset_of_the_collectors_probes(platform):
    collector = get_collector(platform)
    assert set(collector.account_enumeration_probes).issubset(set(collector.probes)), (
        f"{platform.value} declares enumeration probes it does not define"
    )


def test_base_default_is_empty_so_unknown_collectors_are_never_authoritative():
    from app.collectors.base import BaseCollector

    assert BaseCollector.account_enumeration_probes == ()


def test_collection_result_completeness_defaults_fail_closed():
    result = CollectionResult(platform=Platform.rhel, probes=[], accounts=[])

    assert result.account_enumeration_complete is False


@pytest.mark.parametrize("platform", PLATFORMS, ids=[p.value for p in PLATFORMS])
def test_account_only_plan_emits_only_required_probe_results(platform):
    collector = get_collector(platform)
    required = collector.account_enumeration_probes
    result = collector.collect(
        Target(
            asset_id="asset",
            hostname="host",
            ip_address=None,
            instance=None,
            port=None,
            platform=platform,
            selected_probe_keys=frozenset(required),
        ),
        credential=None,
    )

    assert tuple(probe.probe_key for probe in result.probes) == required
    assert result.account_enumeration_complete is True


@pytest.mark.parametrize("platform", PLATFORMS, ids=[p.value for p in PLATFORMS])
def test_skipping_a_required_probe_marks_collection_incomplete(platform):
    collector = get_collector(platform)
    result = collector.collect(
        Target(
            asset_id="asset",
            hostname="host",
            ip_address=None,
            instance=None,
            port=None,
            platform=platform,
            selected_probe_keys=frozenset(),
        ),
        credential=None,
    )

    assert result.probes == []
    assert result.account_enumeration_complete is False


@pytest.mark.usefixtures("offline_delegated_live_path")
def test_linux_live_account_plan_does_not_invoke_non_account_commands(monkeypatch):
    # Backend collect_live delegates to discovery-core, whose runner is faked
    # offline here (the guard fixture refuses every socket).
    from adpct_discovery.transports import ssh as _ssh

    commands: list[str] = []

    class FakeSSHRunner:
        observed_fingerprint = "fingerprint"

        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def run(self, command):
            commands.append(command)
            if command == "getent passwd":
                return "root:x:0:0:root:/root:/bin/bash\n"
            raise AssertionError(f"non-account command invoked: {command}")

        def run_result(self, command):
            return SimpleNamespace(
                stdout=self.run(command),
                stderr="",
                exit_code=0,
            )

    monkeypatch.setattr(_ssh, "SSHRunner", FakeSSHRunner)
    collector = get_collector(Platform.ubuntu)
    target = Target(
        asset_id="asset",
        hostname="host",
        ip_address=None,
        instance=None,
        port=None,
        platform=Platform.ubuntu,
        selected_probe_keys=frozenset({"getent_passwd"}),
    )

    result = collector.collect_live(
        target,
        Credential(username="reader", auth_method="password", secret="secret"),
    )

    assert commands == ["getent passwd"]
    assert [probe.probe_key for probe in result.probes] == ["getent_passwd"]
    assert result.account_enumeration_complete is True


def test_ssh_runner_captures_remote_exit_status_and_stderr():
    from app.collectors._ssh import SSHRunner

    class Channel:
        def recv_exit_status(self):
            return 23

    class Stream:
        channel = Channel()

        def __init__(self, payload):
            self.payload = payload

        def read(self):
            return self.payload

    class Client:
        def exec_command(self, command, timeout):
            return None, Stream(b"partial output\n"), Stream(b"permission denied\n")

    runner = object.__new__(SSHRunner)
    runner._client = Client()

    result = runner.run_result("getent passwd")

    assert result.stdout == "partial output\n"
    assert result.stderr == "permission denied\n"
    assert result.exit_code == 23


def test_offline_guard_stops_delegated_live_path_before_any_network(offline_delegated_live_path):
    """The Task 3 xfails below fail on this sentinel, never on a real SSH login."""
    import socket

    guard = offline_delegated_live_path
    with pytest.raises(guard.blocked):
        get_collector(Platform.ubuntu).collect_live(
            _live_account_target(Platform.ubuntu),
            Credential(username="reader", auth_method="password", secret="secret"),
        )
    assert guard.runner.constructed == 1
    assert guard.attempts == []

    with pytest.raises(OSError, match="network access is blocked"):
        socket.getaddrinfo("host", 22)
    assert guard.attempts == ["getaddrinfo"]
    guard.attempts.clear()


SSH_LIVE_ACCOUNT_CASES = [
    (Platform.rhel, "root:x:0:0:root:/root:/bin/bash\n"),
    (Platform.centos, "root:x:0:0:root:/root:/bin/bash\n"),
    (Platform.ubuntu, "root:x:0:0:root:/root:/bin/bash\n"),
    (Platform.sles, "root:x:0:0:root:/root:/bin/bash\n"),
    (Platform.solaris, "root:x:0:0:root:/root:/bin/bash\n"),
    (Platform.aix, "root: id=0 account_locked=false groups=system roles=SecAdmin\n"),
    (Platform.hpux, "root:*:0:3:Super-User:/:/usr/bin/sh\n"),
]

def _live_account_target(platform, *, selected=True):
    collector = get_collector(platform)
    return Target(
        asset_id="asset",
        hostname="host",
        ip_address=None,
        instance=None,
        port=None,
        platform=platform,
        selected_probe_keys=(
            frozenset(collector.account_enumeration_probes) if selected else None
        ),
    )


def _install_ssh_result(monkeypatch, *, stdout, exit_code, stderr=""):
    # Offline stand-in for the discovery-core runner that backend collect_live
    # reaches through app.collectors._portable (CentralSSHRunner subclasses it).
    from adpct_discovery.transports import ssh as _ssh

    class FakeSSHRunner:
        observed_fingerprint = "fingerprint"

        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, traceback):
            return False

        def _is_account_command(self, command):
            return (
                command == "getent passwd"
                or command.startswith("lsuser ")
                or command.startswith("cat /etc/passwd")
            )

        def run(self, command):
            return stdout if self._is_account_command(command) else ""

        def run_result(self, command):
            if self._is_account_command(command):
                return SimpleNamespace(
                    stdout=stdout,
                    stderr=stderr,
                    exit_code=exit_code,
                )
            return SimpleNamespace(stdout="", stderr="", exit_code=0)

    monkeypatch.setattr(_ssh, "SSHRunner", FakeSSHRunner)


@pytest.mark.usefixtures("offline_delegated_live_path")
@pytest.mark.parametrize(
    ("platform", "valid_output"),
    SSH_LIVE_ACCOUNT_CASES,
    ids=[platform.value for platform, _ in SSH_LIVE_ACCOUNT_CASES],
)
def test_live_ssh_account_probe_success_is_authoritative(monkeypatch, platform, valid_output):
    """Positive control: the same offline fake yields an authoritative result."""
    _install_ssh_result(monkeypatch, stdout=valid_output, exit_code=0)
    collector = get_collector(platform)

    result = collector.collect_live(
        _live_account_target(platform),
        Credential(username="reader", auth_method="password", secret="secret"),
    )

    assert [account.account_name for account in result.accounts] == ["root"]
    assert result.account_enumeration_complete is True
    assert collection_is_authoritative(
        {"probes": list(collector.account_enumeration_probes)},
        collector.account_enumeration_probes,
        result.probes,
        account_enumeration_complete=result.account_enumeration_complete,
    ) is True


@pytest.mark.usefixtures("offline_delegated_live_path")
@pytest.mark.parametrize(
    ("platform", "valid_output"),
    SSH_LIVE_ACCOUNT_CASES,
    ids=[platform.value for platform, _ in SSH_LIVE_ACCOUNT_CASES],
)
@pytest.mark.parametrize(
    ("failure_kind", "exit_code", "output"),
    [
        ("failed", 23, None),
        ("empty", 0, ""),
        ("unparseable", 0, "not-an-account-record\n"),
    ],
)
def test_live_ssh_account_probe_failure_is_never_authoritative(
    monkeypatch,
    platform,
    valid_output,
    failure_kind,
    exit_code,
    output,
):
    raw_output = valid_output if output is None else output
    _install_ssh_result(
        monkeypatch,
        stdout=raw_output,
        exit_code=exit_code,
        stderr="permission denied" if failure_kind == "failed" else "",
    )
    collector = get_collector(platform)
    target = _live_account_target(platform)

    result = collector.collect_live(
        target,
        Credential(username="reader", auth_method="password", secret="secret"),
    )

    required_probe = next(
        probe
        for probe in result.probes
        if probe.probe_key == collector.account_enumeration_probes[0]
    )
    # A failed remote status is kept as reported. discovery-core reports an
    # empty account list as a failed read (exit 1) even when the remote said 0.
    assert required_probe.exit_code == (1 if failure_kind == "empty" else exit_code)
    assert result.account_enumeration_complete is False
    assert collection_is_authoritative(
        {"probes": list(collector.account_enumeration_probes)},
        collector.account_enumeration_probes,
        result.probes,
        account_enumeration_complete=result.account_enumeration_complete,
    ) is False


@pytest.mark.usefixtures("offline_delegated_live_path")
def test_failed_live_required_probe_cannot_emit_destructive_lifecycle_event(
    db_session,
    monkeypatch,
):
    _install_ssh_result(
        monkeypatch,
        stdout="root:x:0:0:root:/root:/bin/bash\n",
        exit_code=23,
        stderr="permission denied",
    )
    collector = get_collector(Platform.ubuntu)
    result = collector.collect_live(
        _live_account_target(Platform.ubuntu),
        Credential(username="reader", auth_method="password", secret="secret"),
    )
    authoritative = collection_is_authoritative(
        {"probes": ["getent_passwd"]},
        collector.account_enumeration_probes,
        result.probes,
        account_enumeration_complete=result.account_enumeration_complete,
    )

    asset = Asset(hostname="failed-live-probe", platform=Platform.ubuntu)
    gone = Account(
        asset=asset,
        platform=Platform.ubuntu,
        source_type="linux_local",
        account_name="gone",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        lifecycle_state="present",
        discovered_at=datetime.now(UTC),
    )
    db_session.add_all([asset, gone])
    db_session.flush()

    counts = record_lifecycle_events(
        db_session,
        asset=asset,
        accounts=[],
        prior=PriorState(
            known={("gone", AuthSource.local): None},
            previously_gone=set(),
        ),
        job_id=None,
        job_target_id=None,
        collection_mode="live",
        probe_selection_active=True,
        enumeration_authoritative=authoritative,
        account_enumeration_complete=result.account_enumeration_complete,
        is_first_scan=False,
        now=datetime.now(UTC),
    )

    assert authoritative is False
    assert counts.get("disappeared", 0) == 0
    assert gone.lifecycle_state == "present"


@pytest.mark.usefixtures("offline_delegated_live_path")
@pytest.mark.parametrize(
    ("failure_kind", "exit_code", "stdout"),
    [
        ("failed", 23, "root:x:0:0:root:/root:/bin/bash\n"),
        ("empty", 0, ""),
        ("unparseable", 0, "not-an-account-record\n"),
    ],
)
def test_rhel_full_live_required_probe_failure_is_incomplete(
    monkeypatch,
    failure_kind,
    exit_code,
    stdout,
):
    _install_ssh_result(
        monkeypatch,
        stdout=stdout,
        exit_code=exit_code,
        stderr="permission denied" if failure_kind == "failed" else "",
    )
    collector = get_collector(Platform.rhel)

    result = collector.collect_live(
        _live_account_target(Platform.rhel, selected=False),
        Credential(username="reader", auth_method="password", secret="secret"),
    )

    required_probe = next(
        probe for probe in result.probes if probe.probe_key == "getent_passwd"
    )
    # An empty account list is a failed read in discovery-core (exit 1).
    assert required_probe.exit_code == (1 if failure_kind == "empty" else exit_code)
    assert result.account_enumeration_complete is False
    assert collection_is_authoritative(
        None,
        collector.account_enumeration_probes,
        result.probes,
        account_enumeration_complete=result.account_enumeration_complete,
    ) is False


@pytest.mark.usefixtures("offline_delegated_live_path")
@pytest.mark.parametrize(
    ("redis_version", "expected_account", "expected_calls"),
    [
        # Redis < 6 has no ACL LIST to enumerate. The shared collector refuses
        # it rather than inventing a 'default' user with guessed grants.
        ("5.0.14", None, ["info"]),
        ("7.2.4", "modern", ["info", "acl_list"]),
        (None, None, ["info"]),
        ("-1.0", None, ["info"]),
    ],
)
def test_redis_account_only_live_collection_uses_only_version_prerequisite_and_account_branch(
    monkeypatch,
    redis_version,
    expected_account,
    expected_calls,
):
    calls: list[str] = []

    class FakeRedis:
        def __init__(self, **kwargs):
            pass

        def info(self, section):
            calls.append("info")
            assert section == "server"
            return {} if redis_version is None else {"redis_version": redis_version}

        def acl_list(self):
            calls.append("acl_list")
            return ["user modern on #hash ~app:* +@read"]

        def acl_whoami(self):
            raise AssertionError("non-account ACL WHOAMI probe invoked")

        def config_get(self, key):
            raise AssertionError(f"non-account CONFIG GET probe invoked: {key}")

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "redis", SimpleNamespace(Redis=FakeRedis))
    collector = get_collector(Platform.redis)
    if expected_account is None:
        message = "Redis 6 or newer" if redis_version == "5.0.14" else "valid redis_version"
        with pytest.raises(RuntimeError, match=message):
            collector.collect_live(_live_account_target(Platform.redis), credential=None)
        assert calls == expected_calls
        return
    result = collector.collect_live(
        _live_account_target(Platform.redis),
        credential=None,
    )

    assert calls == expected_calls
    assert [probe.probe_key for probe in result.probes] == ["acl_list"]
    assert [account.account_name for account in result.accounts] == [expected_account]
    assert result.account_enumeration_complete is True
    assert collection_is_authoritative(
        {"probes": ["acl_list"]},
        collector.account_enumeration_probes,
        result.probes,
        account_enumeration_complete=result.account_enumeration_complete,
    ) is True


class _Rows:
    """Offline DB-API stand-in: returns rows for the first matching SQL fragment."""

    def __init__(self, rows):
        self.rows, self.current = rows, []

    def execute(self, sql, *params):
        self.current = next((rows for fragment, rows in self.rows.items() if fragment in sql), [])

    def fetchall(self):
        return self.current

    def cursor(self, *args, **kwargs):
        return self

    def close(self):
        pass

    def rollback(self):
        pass


def _mssql_driver():
    rows = _Rows({
        "FROM sys.server_principals sp": [{"name": "sa", "type_desc": "SQL_LOGIN", "sid_hex": "0x01"}],
        "FROM sys.databases": [{"name": "AppDB", "state_desc": "ONLINE", "has_access": 1}],
        "FROM sys.database_principals": [{"user_name": "app", "user_type": "SQL_USER",
                                          "authentication_type": "INSTANCE", "login_name": "sa"}],
    })
    return "pymssql", SimpleNamespace(connect=lambda **kwargs: rows)


def _mongo_driver():
    class Client:
        def __init__(self, *args, **kwargs):
            self.admin = self

        def command(self, spec):
            assert "usersInfo" in spec, f"non-account MongoDB command invoked: {spec}"
            return {"users": [{"user": "app", "db": "admin", "roles": []}]}

        def __getitem__(self, name):
            raise KeyError(name)

        def close(self):
            pass

    return "pymongo", SimpleNamespace(MongoClient=Client)


@pytest.mark.parametrize(
    ("platform", "driver"),
    [(Platform.mssql, _mssql_driver), (Platform.mongodb, _mongo_driver)],
    ids=["mssql", "mongodb"],
)
def test_central_live_account_inventory_scan_is_authoritative_for_shared_vocabulary(
    monkeypatch, platform, driver
):
    """R6: the backend gate and the shared live collector agree on probe keys."""
    from app.collectors import base
    from app.services.scan_profile_defaults import ACCOUNT_INVENTORY_PROFILE

    name, module = driver()
    monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr(
        base, "get_settings", lambda: SimpleNamespace(collector_mode="live", env="development")
    )
    selection = ACCOUNT_INVENTORY_PROFILE["probe_selection"]
    collector = get_collector(platform)
    target = Target(
        asset_id="asset", hostname="db", ip_address=None, instance=None, port=None,
        platform=platform, selected_probe_keys=frozenset(selection["probes"]),
    )

    result = collector.collect(
        target, Credential(username="audit", auth_method="password", secret="test-only-secret")
    )

    assert [probe.probe_key for probe in result.probes] == list(collector.account_enumeration_probes)
    assert result.account_enumeration_complete is True
    assert collection_is_authoritative(
        selection,
        collector.account_enumeration_probes,
        result.probes,
        account_enumeration_complete=result.account_enumeration_complete,
    ) is True


@pytest.mark.parametrize(
    ("platform", "driver", "legacy_key"),
    [(Platform.mssql, _mssql_driver, "server_logins"), (Platform.mongodb, _mongo_driver, "list_users")],
    ids=["mssql", "mongodb"],
)
def test_saved_profile_with_legacy_probe_keys_still_narrows_and_is_authoritative(
    monkeypatch, platform, driver, legacy_key
):
    """R9: selections saved before the R6 rename are aliased at read time."""
    from app.collectors import base
    from app.models.job import ScanProfile
    from app.services.lifecycle import enumeration_is_authoritative, validated_probe_keys
    from app.services.schedule_coverage import _profile_supports_asset

    name, module = driver()
    monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr(
        base, "get_settings", lambda: SimpleNamespace(collector_mode="live", env="development")
    )
    # Persisted before the rename; no data migration rewrites it (plan 3 owns 0022).
    profile = ScanProfile(
        name="Account Inventory", platforms=[],
        probe_selection={"probes": ["getent_passwd", legacy_key, "acl_list"]},
    )
    collector = get_collector(platform)

    # The same read path scan_service.run_target uses: validate, then collect.
    selected = validated_probe_keys(profile.probe_selection)
    assert set(collector.account_enumeration_probes) <= selected
    assert legacy_key not in selected
    assert enumeration_is_authoritative(profile.probe_selection, collector.account_enumeration_probes)
    assert _profile_supports_asset(profile, SimpleNamespace(platform=platform))
    target = Target(
        asset_id="asset", hostname="db", ip_address=None, instance=None, port=None,
        platform=platform, selected_probe_keys=selected,
    )

    result = collector.collect(
        target, Credential(username="audit", auth_method="password", secret="test-only-secret")
    )

    assert [probe.probe_key for probe in result.probes] == list(collector.account_enumeration_probes)
    assert result.account_enumeration_complete is True
    assert collection_is_authoritative(
        profile.probe_selection,
        collector.account_enumeration_probes,
        result.probes,
        account_enumeration_complete=result.account_enumeration_complete,
    ) is True
