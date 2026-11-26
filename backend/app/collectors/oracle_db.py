"""Oracle Database collector.

Connects via oracledb (python-oracledb, thin mode — no Oracle client needed).
Queries:
  - DBA_USERS           — all database users with status, profile, last login
  - DBA_SYS_PRIVS       — system-level privilege grants per user
  - DBA_ROLE_PRIVS      — role grants per user
  - DBA_TAB_PRIVS       — object-level privilege grants
  - DBA_PROFILES        — password / resource policy per profile
  - SESSION_PRIVS       — effective privileges for the discovery account

Least-privilege discovery account needs:
  CREATE SESSION + SELECT on DBA_USERS, DBA_SYS_PRIVS, DBA_ROLE_PRIVS,
  DBA_TAB_PRIVS, DBA_PROFILES — typically granted via the predefined role
  SELECT_CATALOG_ROLE.

Connection string:
  target.hostname:target.port/service_name
  (service_name comes from target.instance or target.options['service_name'])
"""
from __future__ import annotations

from app.collectors._mockutil import last_login_days_ago, probe
from app.collectors.base import (
    BaseCollector,
    CollectionResult,
    Credential,
    NormalizedAccount,
    NormalizedEntitlement,
    Target,
)
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    InteractiveStatus,
    Platform,
    PrincipalType,
)

# Oracle user accounts that ship with every database install
_ORACLE_BUILTIN = {
    "SYS", "SYSTEM", "DBSNMP", "SYSMAN", "OUTLN", "MDSYS", "ORDSYS",
    "EXFSYS", "DMSYS", "WMSYS", "CTXSYS", "ANONYMOUS", "XDB", "ORDPLUGINS",
    "ORDDATA", "SI_INFORMTN_SCHEMA", "OLAPSYS", "SCOTT", "AURORA$ORB$UNAUTHENTICATED",
    "APPQOSSYS", "OJVMSYS", "GSMADMIN_INTERNAL", "GSMUSER", "SYSBACKUP",
    "SYSDG", "SYSKM", "SYSRAC", "REMOTE_SCHEDULER_AGENT", "SYS$UMF",
    "SPATIAL_CSW_ADMIN_USR", "SPATIAL_WFS_ADMIN_USR", "LBACSYS", "APEX_PUBLIC_USER",
    "FLOWS_FILES", "APEX_040200", "DVSYS", "DVF", "AUDSYS", "DBSFWUSER",
    "GGSYS", "DGPDB_INT", "SYSUMF",
}

_DBA_PRIVS = {"DBA", "SYSDBA", "SYSOPER", "SYSBACKUP", "SYSDG", "SYSKM"}


class OracleDBCollector(BaseCollector):
    """Collects from Oracle Database instances."""

    platform = Platform.oracle_db

    probes = ("dba_users", "dba_sys_privs", "dba_role_privs", "dba_profiles")
    account_enumeration_probes = ("dba_users",)

    def collect_mock(self, target: Target) -> CollectionResult:
        host = target.hostname
        instance = target.instance or "ORCL"

        users = [
            {"username": "SYS", "user_id": 0, "status": "OPEN", "profile": "DEFAULT", "created": "2020-01-15", "last_login": None},
            {"username": "SYSTEM", "user_id": 5, "status": "OPEN", "profile": "DEFAULT", "created": "2020-01-15", "last_login": None},
            {"username": "DBSNMP", "user_id": 23, "status": "OPEN", "profile": "DEFAULT", "created": "2020-01-15", "last_login": None},
            {"username": "APP_OWNER", "user_id": 100, "status": "OPEN", "profile": "APP_PROFILE", "created": "2021-06-01", "last_login": "2026-04-24"},
            {"username": "APP_RO", "user_id": 101, "status": "OPEN", "profile": "APP_PROFILE", "created": "2021-06-01", "last_login": "2026-04-25"},
            {"username": "APP_BATCH", "user_id": 102, "status": "OPEN", "profile": "APP_PROFILE", "created": "2022-03-10", "last_login": "2026-04-25"},
            {"username": "DBA_TEAM", "user_id": 103, "status": "OPEN", "profile": "DBA_PROFILE", "created": "2020-02-01", "last_login": "2026-04-23"},
            {"username": "AUDIT_USER", "user_id": 104, "status": "OPEN", "profile": "DEFAULT", "created": "2023-01-01", "last_login": "2026-04-20"},
            {"username": "LEGACY_OWNER", "user_id": 105, "status": "LOCKED", "profile": "DEFAULT", "created": "2019-05-10", "last_login": "2024-11-01"},
            {"username": "DEV_READONLY", "user_id": 106, "status": "OPEN", "profile": "DEFAULT", "created": "2023-09-01", "last_login": "2026-03-15"},
        ]
        sys_privs = {
            "SYS":         ["SYSDBA", "UNLIMITED TABLESPACE", "CREATE ANY TABLE"],
            "SYSTEM":      ["DBA", "UNLIMITED TABLESPACE"],
            "APP_OWNER":   ["CREATE SESSION", "CREATE TABLE", "CREATE PROCEDURE", "CREATE SEQUENCE"],
            "DBA_TEAM":    ["DBA", "CREATE SESSION"],
            "APP_BATCH":   ["CREATE SESSION", "CREATE TABLE"],
            "AUDIT_USER":  ["CREATE SESSION", "AUDIT ANY"],
            "DEV_READONLY": ["CREATE SESSION"],
        }
        role_privs = {
            "APP_OWNER":    ["CONNECT", "RESOURCE"],
            "APP_RO":       ["CONNECT"],
            "APP_BATCH":    ["CONNECT"],
            "DBA_TEAM":     ["DBA", "SELECT_CATALOG_ROLE"],
            "AUDIT_USER":   ["CONNECT", "SELECT_CATALOG_ROLE"],
            "DEV_READONLY": ["CONNECT"],
        }

        probes_out = [
            probe("dba_users",     "SELECT * FROM dba_users",     users),
            probe("dba_sys_privs", "SELECT * FROM dba_sys_privs", sys_privs),
            probe("dba_role_privs","SELECT * FROM dba_role_privs",role_privs),
        ]

        accounts: list[NormalizedAccount] = []
        for u in users:
            name = u["username"]
            status = u.get("status", "OPEN")
            enabled = EnabledStatus.enabled if status == "OPEN" else EnabledStatus.locked
            principal_type = PrincipalType.built_in if name in _ORACLE_BUILTIN else PrincipalType.human
            if name.endswith(("_BATCH", "_JOB", "_SVC", "_SERVICE", "_OWNER")):
                principal_type = PrincipalType.service

            ents: list[NormalizedEntitlement] = []
            for priv in sys_privs.get(name, []):
                ents.append(NormalizedEntitlement(
                    kind="oracle_sys_priv", name=priv,
                    source="DBA_SYS_PRIVS", inherited=False,
                    attributes={"admin_option": False, "broad": priv in _DBA_PRIVS},
                ))
            for role in role_privs.get(name, []):
                ents.append(NormalizedEntitlement(
                    kind="oracle_role", name=role,
                    source="DBA_ROLE_PRIVS", inherited=False,
                    attributes={"broad": role in _DBA_PRIVS},
                ))

            last_login = None
            if u.get("last_login"):
                last_login = last_login_days_ago(seed=f"{host}:{name}", min_days=1, max_days=90)

            accounts.append(NormalizedAccount(
                account_name=name,
                source_type="oracle_db",
                principal_type=principal_type,
                auth_source=AuthSource.db_native,
                enabled_status=enabled,
                interactive_status=InteractiveStatus.non_interactive,
                last_login=last_login,
                last_login_source="DBA_USERS.LAST_LOGIN",
                native_id=str(u["user_id"]),
                is_shared=False,
                password_never_expires=u.get("profile") == "DEFAULT",
                evidence_summary={"status": status, "profile": u.get("profile"), "instance": instance},
                entitlements=ents,
            ))

        return CollectionResult(platform=self.platform, probes=probes_out, accounts=accounts, account_enumeration_complete=True)

    def collect_live(self, target: Target, credential: Credential | None) -> CollectionResult:
        from app.collectors._portable import collect_live
        return collect_live(target, credential, source_type=getattr(self, "_source_type", None))
