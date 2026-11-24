"""The shared live path reports account enumeration completeness to lifecycle.

``account_enumeration_complete`` may be True only when every account-producing
probe ran, exited 0 and parsed fully. Anything else (non-zero exit, timeout,
empty or malformed output, a narrowed plan that skipped the probe) is False,
so lifecycle can never mark accounts removed from a partial view.
"""
import sys
from types import SimpleNamespace

import pytest

from adpct_discovery.contracts import CollectionResult, Credential, NormalizedAccount, Target
from adpct_discovery.enums import Platform

PASSWD = "root:x:0:0:root:/root:/bin/bash\nsvc_app:x:1001:1001::/home/svc_app:/sbin/nologin\n"
CRED = Credential("audit", "password", "secret")


def _ssh_runner(*, passwd=PASSWD, passwd_exit=0, commands=None, legacy=False):
    """An offline stand-in for the discovery-core SSH runner (no sockets)."""

    class Runner:
        observed_fingerprint = "verified"

        def __init__(self, **kwargs):
            self.failures = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def _respond(self, command):
            if commands is not None:
                commands.append(command)
            if command == "getent passwd":
                return passwd, passwd_exit
            if command == "getent group":
                return "root:x:0:root\n", 0
            if "/etc/shadow" in command:
                return "root:active:20000:90:\n", 0
            if command.startswith("cat /etc/sudoers"):
                return "root ALL=(ALL) ALL\n", 0
            if command.startswith("lastlog"):
                return "root pts/0 1.2.3.4 Mon Jan  1 00:00:00 +0000 2026\n", 0
            return "", 0

        def run(self, command):
            stdout, code = self._respond(command)
            if code != 0:
                self.failures.append(command)
            return stdout

        def run_result(self, command):
            stdout, code = self._respond(command)
            return SimpleNamespace(stdout=stdout, stderr="", exit_code=code)

    if legacy:
        del Runner.run_result
    return Runner


def collect_rhel(runner, *, selected=None):
    """R2: RHEL-family hosts use the discovery-core Linux SSH collector."""
    from adpct_discovery.collectors._linux_ssh import LinuxSSHCollector

    collector = LinuxSSHCollector()
    collector.platform = Platform.rhel
    collector.runner_class = runner
    target = Target("a", "host", None, None, None, Platform.rhel,
                    {"ssh_host_fingerprint": "verified"}, selected_probe_keys=selected)
    return collector.collect_live(target, CRED)


@pytest.fixture
def fake_ssh_ok():
    return _ssh_runner()


@pytest.fixture
def fake_ssh_getent_exit_2():
    return _ssh_runner(passwd_exit=2)


def test_collection_result_defaults_fail_closed():
    result = CollectionResult(Platform.rhel, [], [])
    assert result.account_enumeration_complete is False


def test_normalized_account_carries_native_id():
    assert NormalizedAccount("a", "x").native_id is None
    assert NormalizedAccount("a", "x", native_id="42").native_id == "42"


def test_unix_full_enumeration_sets_flag(fake_ssh_ok):
    assert collect_rhel(fake_ssh_ok).account_enumeration_complete is True


def test_unix_enumeration_failure_clears_flag(fake_ssh_getent_exit_2):
    result = collect_rhel(fake_ssh_getent_exit_2)
    assert result.account_enumeration_complete is False
    passwd = next(p for p in result.probes if p.probe_key == "getent_passwd")
    assert passwd.exit_code == 2
    # Remote stderr can carry file content; it is never serialized.
    assert passwd.stderr_excerpt == "Required evidence unavailable"


@pytest.mark.parametrize("exit_code", [None, 124, 255])
def test_unix_enumeration_timeout_or_transport_failure_clears_flag(exit_code):
    result = collect_rhel(_ssh_runner(passwd_exit=exit_code))
    assert result.account_enumeration_complete is False
    assert next(p for p in result.probes if p.probe_key == "getent_passwd").exit_code != 0


@pytest.mark.parametrize("passwd", ["", "not-an-account-record\n", PASSWD + "alice:x:nope:1000::/home/alice:/bin/bash\n",
                                    PASSWD + ":x:1002:1002::/home/x:/bin/bash\n"])
def test_unix_empty_or_malformed_enumeration_clears_flag(passwd):
    assert collect_rhel(_ssh_runner(passwd=passwd)).account_enumeration_complete is False


def test_legacy_runner_without_run_result_still_reports_exit_failure():
    assert collect_rhel(_ssh_runner(legacy=True)).account_enumeration_complete is True
    assert collect_rhel(_ssh_runner(legacy=True, passwd_exit=1)).account_enumeration_complete is False


def test_narrowed_plan_runs_only_the_account_command():
    commands = []
    result = collect_rhel(_ssh_runner(commands=commands), selected=frozenset({"getent_passwd"}))
    assert commands == ["getent passwd"]
    assert [p.probe_key for p in result.probes] == ["getent_passwd"]
    assert result.account_enumeration_complete is True


def test_narrowed_plan_without_account_probe_is_incomplete():
    commands = []
    result = collect_rhel(_ssh_runner(commands=commands), selected=frozenset({"sudoers"}))
    assert "getent passwd" not in commands
    assert result.accounts == []
    assert result.account_enumeration_complete is False


def test_ssh_runner_run_result_reports_exit_status_and_timeout():
    from adpct_discovery.transports.ssh import SSHRunner

    class Channel:
        def __init__(self, code):
            self.code = code

        def recv_exit_status(self):
            return self.code

    class Stream:
        def __init__(self, payload, code=0, error=None):
            self.payload, self.channel, self.error = payload, Channel(code), error

        def read(self, *args):
            if self.error:
                raise self.error
            return self.payload

    class Client:
        def __init__(self, stdout):
            self.stdout = stdout

        def exec_command(self, command, timeout):
            return None, self.stdout, Stream(b"secret file content")

    runner = object.__new__(SSHRunner)
    runner.failures = []
    runner._client = Client(Stream(b"root:x:0:0:root:/root:/bin/bash\n", code=23))
    failed = runner.run_result("getent passwd")
    assert (failed.exit_code, failed.stdout) == (23, "root:x:0:0:root:/root:/bin/bash")
    assert "secret" not in repr(failed)
    runner._client = Client(Stream(b"", error=TimeoutError("timed out")))
    assert runner.run_result("getent passwd").exit_code == 124
    assert runner.failures == ["getent passwd", "getent passwd"]


def test_local_runner_run_result_reports_exit_status(monkeypatch):
    import subprocess
    from adpct_discovery.transports.local_unix import LocalRunner

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=2, stdout="root:x:0:0::/:/bin/sh\n"))
    with LocalRunner() as runner:
        assert runner.run_result("getent passwd").exit_code == 2

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("getent", 1)

    monkeypatch.setattr(subprocess, "run", timeout)
    with LocalRunner() as runner:
        assert runner.run_result("getent passwd").exit_code == 124


# ── Output limit: bytes on the wire, not decoded characters ───────────────

PASSWD_MULTIBYTE = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "alice:x:1001:1001:Élodie Martin:/home/alice:/bin/bash\n"
)


class _SizedStream:
    """A paramiko-like channel file that honours read(size) in bytes."""

    def __init__(self, payload, code=0):
        self.payload = payload
        self.channel = SimpleNamespace(recv_exit_status=lambda: code)

    def read(self, size=-1):
        return self.payload if size is None or size < 0 else self.payload[:size]


def _ssh_runner_class(payloads):
    """A real SSHRunner whose paramiko client is replaced offline (no sockets)."""
    from adpct_discovery.transports.ssh import SSHRunner

    class Client:
        def exec_command(self, command, timeout):
            body = next((value for key, value in payloads.items() if command.endswith(key)), b"")
            return None, _SizedStream(body), _SizedStream(b"")

        def close(self):
            pass

    class OfflineSSHRunner(SSHRunner):
        def __init__(self, **kwargs):
            self.failures = []
            self.observed_fingerprint = "verified"
            self._client = Client()

    return OfflineSSHRunner


def test_ssh_runner_detects_truncation_of_multibyte_output(monkeypatch):
    from adpct_discovery.transports import ssh as ssh_module

    monkeypatch.setattr(ssh_module, "OUTPUT_LIMIT", 16)
    runner = _ssh_runner_class({"getent passwd": ("é" * 12).encode()})()  # 12 characters, 24 bytes
    result = runner.run_result("getent passwd")
    assert result.exit_code != 0
    assert result.stdout == "é" * 8  # only the first 16 bytes are kept
    assert runner.failures == ["getent passwd"]

    within = _ssh_runner_class({"getent passwd": ("é" * 8).encode()})()  # exactly 16 bytes
    assert within.run_result("getent passwd").exit_code == 0


def test_linux_enumeration_truncated_inside_last_field_is_incomplete(monkeypatch):
    """A cut inside the shell field still parses; only the byte count reveals it."""
    from adpct_discovery.transports import ssh as ssh_module

    payload = PASSWD_MULTIBYTE.encode()
    complete = collect_rhel(_ssh_runner_class({"getent passwd": payload}), selected=frozenset({"getent_passwd"}))
    assert [a.account_name for a in complete.accounts] == ["root", "alice"]
    assert complete.account_enumeration_complete is True

    # Leaves "...:/bin/bas": still 7 fields, so the record looks valid.
    monkeypatch.setattr(ssh_module, "OUTPUT_LIMIT", len(payload) - 3)
    result = collect_rhel(_ssh_runner_class({"getent passwd": payload}), selected=frozenset({"getent_passwd"}))
    assert result.account_enumeration_complete is False
    assert next(p for p in result.probes if p.probe_key == "getent_passwd").exit_code != 0


def test_local_runner_never_drops_multibyte_output_silently(monkeypatch):
    """LocalRunner captures the whole output, then limits it by characters."""
    import subprocess
    from adpct_discovery.transports import local_unix

    monkeypatch.setattr(local_unix, "OUTPUT_LIMIT", 16)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout="é" * 12))
    with local_unix.LocalRunner() as runner:
        kept = runner.run_result("getent passwd")  # 24 bytes, but all 12 characters kept
    assert (kept.exit_code, kept.stdout) == (0, "é" * 12)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout="é" * 17))
    with local_unix.LocalRunner() as runner:
        assert runner.run_result("getent passwd").exit_code != 0


def test_serialized_target_carries_flag():
    from adpct_discovery.serialization import serialize_result

    def result_with_flag(flag):
        return CollectionResult(Platform.rhel, [], [NormalizedAccount("root", "linux_local", native_id="0")],
                                account_enumeration_complete=flag)

    assert serialize_result(result_with_flag(True))["account_enumeration_complete"] is True
    assert serialize_result(result_with_flag(False))["account_enumeration_complete"] is False
    # Only a literal True is complete; anything else serializes as False.
    assert serialize_result(result_with_flag("true"))["account_enumeration_complete"] is False
    assert serialize_result(result_with_flag(True))["accounts"][0]["native_id"] == "0"


def _local_collect(monkeypatch, runner, **options):
    from adpct_discovery import runtime
    from adpct_discovery.transports import local_unix

    monkeypatch.setattr(local_unix, "validate_local_target", lambda spec: None)
    monkeypatch.setattr(local_unix, "LocalRunner", runner)
    return runtime.collect_target({"asset_id": "a", "hostname": "localhost", "platform": "rhel",
                                   "execution_mode": "local"}, None, options)


def test_agent_target_result_carries_flag_and_full_plan(monkeypatch):
    result = _local_collect(monkeypatch, _ssh_runner())
    assert result["account_enumeration_complete"] is True
    assert result["full_enumeration"] is True
    assert result["accounts_discovered"] == 2


def test_agent_target_result_with_failed_enumeration_is_incomplete(monkeypatch):
    result = _local_collect(monkeypatch, _ssh_runner(passwd_exit=2))
    assert result["account_enumeration_complete"] is False


def test_agent_target_result_failure_never_claims_completeness():
    from adpct_discovery.runtime import collect_target

    result = collect_target({"asset_id": "a", "hostname": "h", "platform": "rhel", "execution_mode": "ssh"}, None)
    assert result["status"] == "failed"
    assert result["account_enumeration_complete"] is False
    assert result["full_enumeration"] is False


# ── Legacy Unix ────────────────────────────────────────────────────────────

LEGACY = [
    ("solaris", "solaris", "SolarisCollector", "getent passwd", "root:x:0:0:root:/:/bin/sh\n",
     "alice:x:nope:1:a:/:/bin/sh\n"),
    ("aix", "aix", "AIXCollector", "lsuser", "root id=0 account_locked=false groups=system roles=admin\n",
     "alice account_locked=false groups=staff\n"),
    ("hpux", "hpux", "HPUXCollector", "cat /etc/passwd", "root:x:0:3:root:/:/usr/bin/sh\n",
     "alice:x:nope:1:a:/:/bin/sh\n"),
]


def _legacy_runner(account_prefix, stdout, code, commands):
    class Runner:
        observed_fingerprint = "verified"
        failures = []

        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def run_result(self, command):
            commands.append(command)
            if command.startswith(account_prefix):
                return SimpleNamespace(stdout=stdout, stderr="", exit_code=code)
            return SimpleNamespace(stdout="", stderr="", exit_code=0)

        def run(self, command):
            return self.run_result(command).stdout

    return Runner


@pytest.mark.parametrize("platform,module,cls,prefix,valid,malformed", LEGACY)
@pytest.mark.parametrize("variant,code,complete", [("valid", 0, True), ("failed", 3, False),
                                                   ("malformed", 0, False), ("empty", 0, False)])
def test_legacy_unix_enumeration_flag(platform, module, cls, prefix, valid, malformed, variant, code, complete):
    from importlib import import_module

    commands = []
    stdout = {"valid": valid, "failed": valid, "malformed": valid + malformed, "empty": ""}[variant]
    collector = getattr(import_module("adpct_discovery.collectors." + module), cls)()
    collector.runner_class = _legacy_runner(prefix, stdout, code, commands)
    probe_key = collector.account_enumeration_probes[0]
    result = collector.collect_live(
        Target("a", "host", None, None, None, Platform(platform), selected_probe_keys=frozenset({probe_key})),
        CRED,
    )
    assert result.account_enumeration_complete is complete
    assert [p.probe_key for p in result.probes] == [probe_key]
    assert all(command.startswith(prefix) for command in commands)
    if variant in {"valid", "malformed"}:
        assert [a.account_name for a in result.accounts] == ["root"]


# ── Databases ──────────────────────────────────────────────────────────────

class Cursor:
    def __init__(self, rows):
        self.rows, self.current, self.statements = rows, [], []

    def execute(self, sql, *params):
        self.statements.append(sql)
        for fragment, rows in self.rows.items():
            if fragment in sql:
                if isinstance(rows, Exception):
                    raise rows
                self.current = rows
                return
        self.current = []

    def fetchall(self):
        return self.current

    def fetchone(self):
        return self.current[0] if self.current else None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class Connection:
    def __init__(self, rows):
        self.cur = Cursor(rows)

    def cursor(self, *args, **kwargs):
        return self.cur

    def close(self):
        pass

    def rollback(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def _db_target(platform, selected=None):
    return Target("a", "db", None, "service", None, Platform(platform), selected_probe_keys=selected)


def test_oracle_complete_and_native_id(monkeypatch):
    from adpct_discovery.collectors.oracle_db import OracleDBCollector

    conn = Connection({"FROM dba_users": [("APP", "OPEN", None, None, "DEFAULT", "N", "N", None, None, 107)]})
    monkeypatch.setitem(sys.modules, "oracledb", SimpleNamespace(connect=lambda **kw: conn, DatabaseError=RuntimeError))
    full = OracleDBCollector().collect_live(_db_target("oracle_db"), CRED)
    assert full.account_enumeration_complete is True
    assert full.accounts[0].native_id == "107"
    conn.cur.statements.clear()
    narrowed = OracleDBCollector().collect_live(_db_target("oracle_db", frozenset({"dba_users"})), CRED)
    assert [p.probe_key for p in narrowed.probes] == ["dba_users"]
    assert len(conn.cur.statements) == 1 and "dba_users" in conn.cur.statements[0]
    assert narrowed.account_enumeration_complete is True


def test_postgres_complete_and_native_id(monkeypatch):
    from adpct_discovery.collectors.postgresql import PostgreSQLCollector

    conn = Connection({"FROM pg_roles": [("app", False, True, False, False, True, False, False, -1, None, 16384)]})
    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=lambda *a, **kw: conn))
    result = PostgreSQLCollector().collect_live(_db_target("postgresql"), CRED)
    assert result.account_enumeration_complete is True
    assert result.accounts[0].native_id == "16384"
    narrowed = PostgreSQLCollector().collect_live(_db_target("postgresql", frozenset({"pg_auth_members"})), CRED)
    assert narrowed.accounts == [] and narrowed.account_enumeration_complete is False


def test_mysql_complete_only_when_users_enumerated(monkeypatch):
    from adpct_discovery.collectors.mysql import MySQLCollector

    conn = Connection({"FROM mysql.user": [{"User": "app", "Host": "%"}]})
    monkeypatch.setitem(sys.modules, "pymysql", SimpleNamespace(connect=lambda **kw: conn, cursors=SimpleNamespace(DictCursor=object)))
    assert MySQLCollector().collect_live(_db_target("mysql"), CRED).account_enumeration_complete is True
    conn.cur.statements.clear()
    narrowed = MySQLCollector().collect_live(_db_target("mysql", frozenset({"mysql_users"})), CRED)
    assert narrowed.account_enumeration_complete is True
    assert not any("SHOW GRANTS" in sql for sql in conn.cur.statements)
    assert [p.probe_key for p in narrowed.probes] == ["mysql_users"]


MSSQL_ROWS = {
    "FROM sys.server_principals sp": [{"name": "audit", "type_desc": "SQL_LOGIN", "sid_hex": "0x0A"}],
    "FROM sys.server_role_members": [],
    "FROM sys.databases": [{"name": "app", "state_desc": "ONLINE", "has_access": 1}],
    "FROM sys.database_principals": [{"user_name": "audit", "user_type": "SQL_USER",
                                      "authentication_type": "INSTANCE", "login_name": "audit"}],
}


def test_mssql_complete_covers_logins_and_database_users(monkeypatch):
    from adpct_discovery.collectors.mssql import MSSQLCollector

    monkeypatch.setitem(sys.modules, "pymssql", SimpleNamespace(connect=lambda **kw: Connection(MSSQL_ROWS)))
    result = MSSQLCollector().collect_live(_db_target("mssql"), CRED)
    assert result.account_enumeration_complete is True
    assert result.accounts[0].native_id == "0x0A"
    inaccessible = {**MSSQL_ROWS, "FROM sys.databases": [{"name": "app", "state_desc": "ONLINE", "has_access": 0}]}
    monkeypatch.setitem(sys.modules, "pymssql", SimpleNamespace(connect=lambda **kw: Connection(inaccessible)))
    assert MSSQLCollector().collect_live(_db_target("mssql"), CRED).account_enumeration_complete is False


class _StateFilteringCursor(Cursor):
    """Applies a sys.databases state predicate the way SQL Server would."""

    def execute(self, sql, *params):
        super().execute(sql, *params)
        if "FROM sys.databases" in sql and "state_desc = 'ONLINE'" in sql:
            self.current = [row for row in self.current if row.get("state_desc") == "ONLINE"]


@pytest.mark.parametrize("state", ["OFFLINE", "RESTORING", "RECOVERING", "RECOVERY_PENDING", "SUSPECT", "EMERGENCY"])
def test_mssql_database_that_is_not_online_is_incomplete(monkeypatch, state):
    """Users in an unreadable database are unknown, never 'disappeared'."""
    from adpct_discovery.collectors.mssql import MSSQLCollector

    rows = {**MSSQL_ROWS, "FROM sys.databases": [
        {"name": "app", "state_desc": "ONLINE", "has_access": 1},
        {"name": "archive", "state_desc": state, "has_access": 1},
    ]}
    conn = Connection(rows)
    conn.cur = _StateFilteringCursor(rows)
    monkeypatch.setitem(sys.modules, "pymssql", SimpleNamespace(connect=lambda **kw: conn))

    result = MSSQLCollector().collect_live(_db_target("mssql"), CRED)

    assert result.account_enumeration_complete is False
    assert next(p for p in result.probes if p.probe_key == "db_users_roles").exit_code == 1
    assert any("archive" in warning and state in warning for warning in result.warnings)
    # The ONLINE database is still read, and the offline one is never opened.
    assert "app/audit" in [a.account_name for a in result.accounts]
    assert not any("USE [archive]" in sql for sql in conn.cur.statements)


def test_mssql_account_plan_skips_role_members(monkeypatch):
    from adpct_discovery.collectors.mssql import MSSQLCollector

    conn = Connection(MSSQL_ROWS)
    monkeypatch.setitem(sys.modules, "pymssql", SimpleNamespace(connect=lambda **kw: conn))
    plan = frozenset(MSSQLCollector.account_enumeration_probes)
    result = MSSQLCollector().collect_live(_db_target("mssql", plan), CRED)
    assert result.account_enumeration_complete is True
    assert not any("FROM sys.server_role_members" in sql for sql in conn.cur.statements)
    assert [p.probe_key for p in result.probes] == list(MSSQLCollector.account_enumeration_probes)
    logins_only = MSSQLCollector().collect_live(_db_target("mssql", frozenset({"server_principals"})), CRED)
    # Database users were not enumerated, so their absence proves nothing.
    assert logins_only.account_enumeration_complete is False


@pytest.mark.parametrize("response,complete", [
    ({"users": [{"user": "app", "db": "admin", "roles": []}]}, True),
    ({"ok": 1}, False),
    ({"users": [{"user": "", "db": "admin"}]}, False),
])
def test_mongo_complete_only_when_users_listed(monkeypatch, response, complete):
    from adpct_discovery.collectors.mongodb import MongoCollector

    class Client:
        def __init__(self, *args, **kw):
            self.admin = self

        def command(self, spec):
            return response

        def __getitem__(self, name):
            raise KeyError(name)

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "pymongo", SimpleNamespace(MongoClient=Client))
    result = MongoCollector().collect_live(_db_target("mongodb"), CRED)
    assert result.account_enumeration_complete is complete
    assert [p.probe_key for p in result.probes] == ["usersInfo"]


@pytest.mark.parametrize("version,calls,accounts", [
    ("7.2.4", ["info", "acl_list"], ["modern"]),
    ("5.0.14", ["info"], None),
    (None, ["info"], None),
    ("-1.0", ["info"], None),
])
def test_redis_account_plan_uses_only_version_and_acl_list(monkeypatch, version, calls, accounts):
    from adpct_discovery.collectors.redis_db import RedisCollector

    seen = []

    class Client:
        def __init__(self, **kwargs):
            pass

        def info(self, section):
            seen.append("info")
            return {} if version is None else {"redis_version": version}

        def acl_list(self):
            seen.append("acl_list")
            return ["user modern on #hash ~app:* +@read"]

        def acl_whoami(self):
            raise AssertionError("non-account ACL WHOAMI probe invoked")

        def close(self):
            pass

    monkeypatch.setitem(sys.modules, "redis", SimpleNamespace(Redis=Client))
    target = _db_target("redis", frozenset({"acl_list"}))
    if accounts is None:
        with pytest.raises(RuntimeError, match="redis_version|Redis 6 or newer"):
            RedisCollector().collect_live(target, None)
        assert seen == calls
        return
    result = RedisCollector().collect_live(target, None)
    assert seen == calls
    assert [p.probe_key for p in result.probes] == ["acl_list"]
    assert [a.account_name for a in result.accounts] == accounts
    assert result.account_enumeration_complete is True


# ── One vocabulary ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("platform", ["oracle_db", "mysql", "mongodb", "mssql", "postgresql", "redis",
                                      "rhel", "centos", "ubuntu", "sles", "solaris", "aix", "hpux"])
def test_account_enumeration_probes_are_required_and_shared_with_backend(platform):
    from adpct_discovery import runtime

    from app.collectors import get_collector
    from app.models.enums import Platform as BackendPlatform

    shared = runtime.collector_for(platform).account_enumeration_probes
    assert shared, f"{platform} declares no account enumeration probes"
    assert set(shared) <= runtime.REQUIRED[platform]
    assert get_collector(BackendPlatform(platform)).account_enumeration_probes == shared
