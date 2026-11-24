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

from adpct_discovery.probes import probe
from .oracle_policy import effective_resource
from .query_evidence import optional_rows
from adpct_discovery.contracts import (
    BaseCollector,
    CollectionResult,
    Credential,
    NormalizedAccount,
    NormalizedEntitlement,
    Target,
)
from adpct_discovery.enums import (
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


    def collect_live(self, target: Target, credential: Credential | None) -> CollectionResult:
        if not credential:
            raise RuntimeError(f"Live scan of Oracle DB at {target.hostname} requires a credential.")
        try:
            import oracledb
        except ImportError:
            raise ModuleNotFoundError(
                "oracledb package is not installed. "
                "Add 'oracledb>=2.0' to pyproject.toml and rebuild the image."
            ) from None

        host = target.ip_address or target.hostname
        port = target.port or 1521
        service = target.instance or target.options.get("service_name") or ""

        # Build DSN: include service name only when explicitly configured.
        # Without one, oracledb uses the listener's default service.
        dsn = f"{host}:{port}/{service}" if service else f"{host}:{port}"
        if target.options.get("tls"): dsn = "tcps://" + dsn
        try:
            conn = oracledb.connect(
                user=credential.username,
                password=credential.secret or "",
                dsn=dsn,
                tcp_connect_timeout=20,
                ssl_server_dn_match=True,
            )
        except oracledb.DatabaseError as exc:
            msg = str(exc)
            if "DPY-6001" in msg or "ORA-12514" in msg or "ORA-12505" in msg:
                raise RuntimeError(
                    f"Oracle listener at {host}:{port} does not recognise service "
                    f'"{service or "(default)"}". '
                    "Set the correct service name in the asset's Instance field "
                    "(e.g. XEPDB1, ORCLPDB1, FREE) or add service_name to the "
                    "connector options."
                ) from exc
            raise
        try:
            failures = set()
            conn.call_timeout = 20000
            cur = conn.cursor()

            cur.execute("""
                SELECT username, account_status, created, last_login, profile,
                       oracle_maintained, common, expiry_date, lock_date
                FROM dba_users
                ORDER BY username
            """)
            users = []
            for row in cur.fetchall():
                users.append({
                    "username": row[0], "status": row[1],
                    "created": row[2],            # datetime | None (kept raw)
                    "last_login": row[3],         # datetime | None (kept raw)
                    "profile": row[4],
                    "oracle_maintained": row[5],
                    "common": row[6],
                    "expiry_date": row[7],        # password expiry datetime | None
                    "lock_date": row[8],
                })

            rows = optional_rows(cur,"""
                SELECT grantee, privilege, admin_option
                FROM dba_sys_privs
                ORDER BY grantee, privilege
            """, failures, 'dba_sys_privs')
            sys_privs: dict[str, list] = {}
            for grantee, priv, admin in rows:
                sys_privs.setdefault(grantee, []).append({"privilege": priv, "admin_option": admin == "YES"})

            rows = optional_rows(cur,"""
                SELECT grantee, granted_role, admin_option, default_role
                FROM dba_role_privs
                ORDER BY grantee, granted_role
            """, failures, 'dba_role_privs')
            role_privs: dict[str, list] = {}
            for grantee, role, admin, default in rows:
                role_privs.setdefault(grantee, []).append({"role": role, "admin_option": admin == "YES"})

            rows = optional_rows(cur,"""
                SELECT profile, resource_name, limit
                FROM dba_profiles
                WHERE resource_type = 'PASSWORD'
            """, failures, 'dba_profiles')
            profiles = {}
            for profile, resource, limit in rows:
                profiles.setdefault(profile, {})[resource] = limit
            rows = optional_rows(cur,"SELECT grantee, owner, table_name, privilege, grantable FROM dba_tab_privs", failures, 'dba_tab_privs')
            object_privs = list(rows)

        finally:
            conn.close()

        probes_out = [
            probe("dba_profiles", "SELECT password resources FROM dba_profiles", profiles),
            probe("dba_tab_privs", "SELECT grants FROM dba_tab_privs", object_privs),
            probe("dba_users", "SELECT * FROM dba_users",
                  [{**u, "created": str(u["created"]) if u["created"] else None,
                    "last_login": str(u["last_login"]) if u["last_login"] else None,
                    "expiry_date": str(u["expiry_date"]) if u["expiry_date"] else None,
                    "lock_date": str(u["lock_date"]) if u["lock_date"] else None}
                   for u in users]),
            probe("dba_sys_privs",  "SELECT * FROM dba_sys_privs",  sys_privs),
            probe("dba_role_privs", "SELECT * FROM dba_role_privs", role_privs),
        ]

        for item in probes_out:
            if item.probe_key in failures:
                item.exit_code = 1
                item.stderr_excerpt = "Metadata query unavailable"
        accounts: list[NormalizedAccount] = []
        for u in users:
            name = u["username"]
            raw_status = (u.get("status") or "").upper()
            if "LOCKED" in raw_status:
                enabled = EnabledStatus.locked          # LOCKED, LOCKED(TIMED), EXPIRED & LOCKED
            elif "EXPIRED" in raw_status:
                enabled = EnabledStatus.expired         # EXPIRED, EXPIRED(GRACE)
            elif raw_status == "OPEN":
                enabled = EnabledStatus.enabled
            else:
                enabled = EnabledStatus.unknown
            is_oracle_maintained = u.get("oracle_maintained") == "Y"
            principal_type = (
                PrincipalType.built_in if (is_oracle_maintained or name in _ORACLE_BUILTIN)
                else PrincipalType.human
            )
            if name.endswith(("_BATCH", "_JOB", "_SVC", "_SERVICE", "_OWNER")):
                principal_type = PrincipalType.service

            ents: list[NormalizedEntitlement] = []
            for entry in sys_privs.get(name, []):
                ents.append(NormalizedEntitlement(
                    kind="oracle_sys_priv", name=entry["privilege"],
                    source="DBA_SYS_PRIVS", inherited=False,
                    attributes={"admin_option": entry["admin_option"], "broad": entry["privilege"] in _DBA_PRIVS},
                ))
            for entry in role_privs.get(name, []):
                ents.append(NormalizedEntitlement(
                    kind="oracle_role", name=entry["role"],
                    source="DBA_ROLE_PRIVS", inherited=False,
                    attributes={"admin_option": entry["admin_option"], "broad": entry["role"] in _DBA_PRIVS},
                ))

            for grantee, owner, table, privilege, grantable in object_privs:
                if grantee == name:
                    ents.append(NormalizedEntitlement(kind="oracle_object_priv", name=privilege,
                        scope=f"{owner}.{table}", source="DBA_TAB_PRIVS", attributes={"grantable": grantable == "YES"}))

            from datetime import UTC as _UTC

            def _aware(dt):
                return dt.replace(tzinfo=_UTC) if dt is not None and dt.tzinfo is None else dt

            lifetime = effective_resource(profiles, u.get("profile"), "PASSWORD_LIFE_TIME")
            accounts.append(NormalizedAccount(
                account_name=name, source_type="oracle_db",
                principal_type=principal_type, auth_source=AuthSource.db_native,
                enabled_status=enabled, interactive_status=InteractiveStatus.non_interactive,
                last_login=_aware(u.get("last_login")),
                last_login_source="DBA_USERS.LAST_LOGIN",
                never_logged_in=(u.get("last_login") is None),
                password_expires_at=_aware(u.get("expiry_date")),
                platform_created_at=_aware(u.get("created")),
                is_shared=False,
                password_never_expires=(str(lifetime).strip().upper() == "UNLIMITED"),
                evidence_summary={
                    "status": u.get("status"), "profile": u.get("profile"),
                    "common": u.get("common"), "oracle_maintained": u.get("oracle_maintained"),
                    "profile_password_life_time": str(lifetime) if lifetime else None,
                },
                entitlements=ents,
            ))

        policies = []
        if target.options.get("collect_password_policy"):
            from .oracle_policy import password_policies
            policies = password_policies(profiles, target)
        return CollectionResult(platform=self.platform, probes=probes_out, accounts=accounts, password_policies=policies,
                                warnings=["Metadata query unavailable: " + key for key in sorted(failures)])
