"""Drivers are faked only at the network boundary; collectors normalize real-shaped rows."""
import sys
from datetime import datetime
from types import SimpleNamespace
import pytest
from adpct_discovery.contracts import Credential, Target
from adpct_discovery.enums import Platform


class Cursor:
    def __init__(self, rows): self.rows, self.current = rows, []
    def execute(self, sql, *params):
        for fragment, rows in self.rows.items():
            if fragment in sql:
                if isinstance(rows, Exception): raise rows
                self.current = rows
                return
        self.current = []
    def fetchall(self): return self.current
    def fetchone(self): return self.current[0] if self.current else None
    def __enter__(self): return self
    def __exit__(self, *args): pass


class Connection:
    def __init__(self, rows): self.cur = Cursor(rows)
    def cursor(self, *args, **kw): return self.cur
    def close(self): pass
    def rollback(self): pass
    def __enter__(self): return self
    def __exit__(self, *args): pass


def target(platform):
    return Target("a", "db", None, "service", None, Platform(platform))


def test_oracle_lifecycle_object_grants_and_policy(monkeypatch):
    from adpct_discovery.collectors.oracle_db import OracleDBCollector
    rows = {"FROM dba_users": [("APP", "EXPIRED", datetime(2020, 1, 1), None, "DEFAULT", "N", "N", datetime(2026, 1, 1), None)],
            "FROM dba_sys_privs": [("APP", "CREATE SESSION", "NO")],
            "FROM dba_role_privs": [("APP", "CONNECT", "NO", "YES")],
            "FROM dba_tab_privs": [("APP", "OWNER", "T", "SELECT", "NO")],
            "FROM dba_profiles": [("DEFAULT", "PASSWORD_LIFE_TIME", "90"), ("DEFAULT", "FAILED_LOGIN_ATTEMPTS", "5"), ("DEFAULT", "PASSWORD_VERIFY_FUNCTION", "VERIFY_FUNCTION_12C")]}
    conn = Connection(rows)
    monkeypatch.setitem(sys.modules, "oracledb", SimpleNamespace(connect=lambda **kw: conn, DatabaseError=RuntimeError))
    t = target("oracle_db"); t.options["collect_password_policy"] = True
    result = OracleDBCollector().collect_live(t, Credential("audit", "password", "secret"))
    assert result.accounts[0].enabled_status == "expired"
    assert any(e.kind == "oracle_object_priv" and e.scope == "OWNER.T" for e in result.accounts[0].entitlements)
    assert result.password_policies[0].max_password_age_days == 90
    assert conn.call_timeout > 0
    assert result.password_policies[0].lockout_threshold == 5
    assert result.password_policies[0].collection_error is None
    from adpct_discovery.runtime import collect_target
    public = collect_target({"asset_id":"a", "hostname":"db", "platform":"oracle_db", "execution_mode":"database", "instance":"service"}, {"username":"audit", "secret":"secret"}, {"collect_password_policy":True})
    assert public["status"] == "success"
    assert set(public["coverage"].values()) == {"complete"}
    assert {probe["probe_key"] for probe in public["probes"]} == {"dba_users","dba_sys_privs","dba_role_privs","dba_tab_privs","dba_profiles"}


def test_mysql_identity_and_missing_grants_warn(monkeypatch):
    from adpct_discovery.collectors.mysql import MySQLCollector
    conn = Connection({"FROM mysql.user": [{"User": "user", "Host": "%", "password_expired": "Y"}], "SHOW GRANTS": PermissionError("denied")})
    monkeypatch.setitem(sys.modules, "pymysql", SimpleNamespace(connect=lambda **kw: conn, cursors=SimpleNamespace(DictCursor=object)))
    result = MySQLCollector().collect_live(target("mysql"), Credential("audit", "password", "secret"))
    assert result.accounts[0].account_name == "user@%"
    assert result.accounts[0].enabled_status == "expired"
    assert result.warnings


@pytest.mark.parametrize("value,expected", [("UNLIMITED", 0), (" unlimited ", 0), ("90", 90), ("UNKNOWN", None), (None, None)])
@pytest.mark.parametrize("inherited", [False, True])
def test_oracle_effective_limits_and_disabled_findings(monkeypatch, value, expected, inherited):
    from adpct_discovery.collectors.oracle_db import OracleDBCollector
    from app.models.enums import Platform as DatabasePlatform, PolicyScope, PolicySource
    from app.models.password_policy import PasswordPolicy
    from app.services.password_policy_rules import evaluate_policy

    resources = {key: value for key in ("PASSWORD_LIFE_TIME", "FAILED_LOGIN_ATTEMPTS")}
    resources.update(PASSWORD_REUSE_MAX="UNLIMITED", PASSWORD_LOCK_TIME="UNLIMITED")
    profile_rows = [("DEFAULT", key, limit) for key, limit in resources.items()]
    profile = "APP_PROFILE" if inherited else "DEFAULT"
    if inherited:
        profile_rows += [(profile, key, " default ") for key in resources]
    rows = {"FROM dba_users": [("APP", "OPEN", None, None, profile, "N", "N", None, None)],
            "FROM dba_profiles": profile_rows}
    monkeypatch.setitem(sys.modules, "oracledb", SimpleNamespace(
        connect=lambda **kw: Connection(rows), DatabaseError=RuntimeError))
    spec = target("oracle_db")
    collector = OracleDBCollector()
    account_only = collector.collect_live(spec, Credential("audit", "password", "secret"))
    assert account_only.password_policies == []
    assert account_only.accounts[0].password_never_expires is (expected == 0)
    spec.options["collect_password_policy"] = True
    result = collector.collect_live(spec, Credential("audit", "password", "secret"))
    policy = next(item for item in result.password_policies if item.policy_name == profile)
    assert policy.max_password_age_days == expected
    assert policy.lockout_threshold == expected
    assert policy.password_history_count is None
    assert policy.lockout_duration_minutes is None
    assert policy.evidence_summary["resources"]["PASSWORD_LIFE_TIME"] == (" default " if inherited else value)
    persisted = PasswordPolicy(platform=DatabasePlatform.oracle_db,
        policy_source=PolicySource.database_native, policy_scope=PolicyScope.database,
        max_password_age_days=policy.max_password_age_days, lockout_threshold=policy.lockout_threshold)
    rules = {finding.rule_key for finding in evaluate_policy(persisted)}
    assert ("PWPOL-008" in rules) is (expected == 0)
    assert ("PWPOL-006" in rules) is (expected == 0)


def test_postgres_valid_until_and_scope(monkeypatch):
    from adpct_discovery.collectors.postgresql import PostgreSQLCollector
    conn = Connection({"FROM pg_roles": [("user", False, True, False, False, True, False, False, -1, datetime(2020,1,1))], "FROM pg_auth_members": [("user", "reader", False)]})
    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=lambda *args, **kw: conn))
    result = PostgreSQLCollector().collect_live(target("postgresql"), Credential("audit", "password", "secret"))
    assert result.accounts[0].account_expires_at is not None
    assert result.accounts[0].enabled_status == "expired"
    assert result.accounts[0].entitlements[0].scope == "service"


def test_redis_never_emits_authentication_material(monkeypatch):
    from adpct_discovery.collectors.redis_db import RedisCollector
    client=SimpleNamespace(info=lambda key: {"redis_version": "7.0"}, acl_list=lambda: ["user default on #abc123 ~* +@all"], acl_whoami=lambda: "audit", config_get=lambda key: {"requirepass":"secret"}, close=lambda:None)
    monkeypatch.setitem(sys.modules, "redis", SimpleNamespace(Redis=lambda **kw:client))
    result=RedisCollector().collect_live(target("redis"), Credential("audit", "password", "secret"))
    assert "abc123" not in repr(result)
    assert "'secret'" not in repr(result)
    assert result.accounts[0].evidence_summary["has_hash"] is True


def test_mongo_auth_database_and_inherited_scope(monkeypatch):
    from adpct_discovery.collectors.mongodb import MongoCollector
    used={}
    class Client:
        admin=None
        def __init__(self, *args, **kw): used.update(kw); self.admin=self
        def command(self, spec): return {"users":[{"user":"same","db":"one","roles":[],"inheritedRoles":[{"role":"reader","db":"two"}]}]}
        def __getitem__(self, name): raise KeyError(name)
        def close(self): pass
    monkeypatch.setitem(sys.modules,"pymongo",SimpleNamespace(MongoClient=Client))
    t=target("mongodb"); t.options["auth_database"]="one"
    result=MongoCollector().collect_live(t,Credential("audit","password","secret"))
    assert used["authSource"]=="one"
    assert result.accounts[0].account_name=="same@one"
    assert result.accounts[0].entitlements[0].inherited


def test_mssql_scoped_roles_survive(monkeypatch):
    from adpct_discovery.collectors.mssql import MSSQLCollector
    rows={"FROM sys.server_principals sp":[{"name":"audit","type_desc":"SQL_LOGIN","password_last_set":datetime(2020,1,1)}], "FROM sys.server_role_members":[{"role_name":"sysadmin","member_name":"audit"}], "FROM sys.databases":[{"name":"app","state_desc":"ONLINE"}], "FROM sys.database_principals":[{"user_name":"audit","user_type":"SQL_USER","authentication_type":"INSTANCE","login_name":"audit","role_name":"db_owner"}]}
    monkeypatch.setitem(sys.modules,"pymssql",SimpleNamespace(connect=lambda **kw:Connection(rows)))
    result=MSSQLCollector().collect_live(target("mssql"),Credential("audit","password","secret"))
    assert any(e.scope=="app" for e in result.accounts[0].entitlements)
    assert result.accounts[1].account_name=="app/audit"


@pytest.mark.parametrize("platform",["mysql","mssql"])
def test_policy_read_failure_is_not_complete(monkeypatch,platform):
    from adpct_discovery.runtime import collect_target
    rows={"FROM mysql.user":[{"User":"user","Host":"%"}],"SHOW VARIABLES":PermissionError("denied"),
          "FROM sys.server_principals sp":[{"name":"audit","type_desc":"SQL_LOGIN"}],"FROM sys.sql_logins":PermissionError("denied")}
    driver="pymysql" if platform=="mysql" else "pymssql"
    monkeypatch.setitem(sys.modules,driver,SimpleNamespace(connect=lambda **kw:Connection(rows),cursors=SimpleNamespace(DictCursor=object)))
    result=collect_target({"asset_id":"a","hostname":"db","platform":platform,"execution_mode":"database"},{"username":"audit","secret":"secret"},{"collect_password_policy":True})
    assert result["status"]=="partial_success"
    assert result["coverage"]["password_policies"]=="unavailable"


def test_mssql_inaccessible_database_is_partial():
    from adpct_discovery.collectors.mssql_database_roles import collect_database_roles
    conn=Connection({"FROM sys.databases":[{"name":"private","state_desc":"ONLINE","has_access":0}]})
    probes,accounts,roles,warnings=collect_database_roles(conn,conn.cur)
    assert warnings
    assert probes[-1].exit_code==1
    assert accounts==[]


@pytest.mark.parametrize("grants,expected",[(PermissionError("denied"),"partial"),([],"complete")])
def test_mysql_public_grant_coverage(monkeypatch,grants,expected):
    from adpct_discovery.runtime import collect_target
    conn=Connection({"FROM mysql.user":[{"User":"user","Host":"%"}],"SHOW GRANTS":grants})
    monkeypatch.setitem(sys.modules,"pymysql",SimpleNamespace(connect=lambda **kw:conn,cursors=SimpleNamespace(DictCursor=object)))
    result=collect_target({"asset_id":"a","hostname":"db","platform":"mysql","execution_mode":"database"},{"username":"audit","secret":"secret"})
    assert result["coverage"]["entitlements"]==expected
    assert next(p for p in result["probes"] if p["probe_key"]=="mysql_grants")["exit_code"]==(1 if expected=="partial" else 0)


@pytest.mark.parametrize("platform,driver,rows,failed",[
    ("oracle_db","oracledb",{"FROM dba_users":[("APP","OPEN",None,None,"DEFAULT","N","N",None,None)],"FROM dba_role_privs":PermissionError("denied")},"dba_role_privs"),
    ("postgresql","psycopg",{"FROM pg_roles":[("APP",False,True,False,False,True,False,False,-1,None)],"FROM pg_auth_members":PermissionError("denied")},"pg_auth_members"),
    ("mssql","pymssql",{"FROM sys.server_principals sp":[{"name":"APP","type_desc":"SQL_LOGIN"}],"FROM sys.server_role_members":PermissionError("denied")},"server_role_members"),
])
def test_secondary_query_failure_preserves_accounts(monkeypatch,platform,driver,rows,failed):
    from adpct_discovery.runtime import collect_target
    monkeypatch.setitem(sys.modules,driver,SimpleNamespace(connect=lambda **kw:Connection(rows),DatabaseError=RuntimeError))
    result=collect_target({"asset_id":"a","hostname":"db","platform":platform,"execution_mode":"database"},{"username":"audit","secret":"secret"})
    assert result["status"]=="partial_success"
    assert result["accounts"][0]["account_name"]=="APP"
    assert result["coverage"]["entitlements"]=="partial"
    assert next(p for p in result["probes"] if p["probe_key"]==failed)["exit_code"]==1
