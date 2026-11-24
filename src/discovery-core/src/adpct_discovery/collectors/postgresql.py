"""PostgreSQL collector.

Uses psycopg (psycopg3, already a project dependency) to query:
  - pg_roles           — all roles with superuser / login / replication flags
  - pg_auth_members    — role membership chains
  - pg_hba.conf        — authentication policy (best-effort, may require superuser)
  - pg_shadow          — hashed passwords and validity (requires superuser)

Least-privilege discovery account:
  A role with LOGIN + pg_monitor membership is sufficient for pg_roles and
  pg_auth_members.  Reading pg_shadow requires SUPERUSER.  Running the
  discovery service as a dedicated read-only role is recommended.

Connection:
  host=target.hostname, port=target.port, dbname=target.instance or 'postgres'
"""
from __future__ import annotations

from adpct_discovery.probes import probe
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

# Built-in roles shipped with PostgreSQL
_PG_BUILTIN_ROLES = {
    "postgres", "pg_monitor", "pg_read_all_settings", "pg_read_all_stats",
    "pg_stat_scan_tables", "pg_read_server_files", "pg_write_server_files",
    "pg_execute_server_program", "pg_signal_backend", "pg_checkpoint",
    "pg_use_reserved_connections", "pg_create_subscription",
    "pg_database_owner", "pg_read_all_data", "pg_write_all_data",
}


class PostgreSQLCollector(BaseCollector):
    """Collects from PostgreSQL instances."""

    platform = Platform.postgresql

    probes = ("pg_roles", "pg_auth_members", "pg_shadow")
    account_enumeration_probes = ("pg_roles",)


    def collect_live(self, target: Target, credential: Credential | None) -> CollectionResult:
        if not credential:
            raise RuntimeError(f"Live scan of PostgreSQL at {target.hostname} requires a credential.")
        try:
            import psycopg
        except ImportError:
            raise ModuleNotFoundError(
                "psycopg3 package is not installed. "
                "Add 'psycopg[binary]>=3.1' to pyproject.toml."
            ) from None

        host = target.ip_address or target.hostname
        port = target.port or 5432
        # Prefer asset.instance for the DB name, then connector option, then default.
        dbname = target.instance or target.options.get("dbname", "postgres")
        sslmode = target.options.get("sslmode", "verify-full")
        if sslmode not in {"disable", "require", "verify-ca", "verify-full"}:
            raise ValueError("Invalid PostgreSQL TLS mode")
        failures = set()
        with psycopg.connect(host=host, port=port, dbname=dbname, user=credential.username,
                             password=credential.secret or "", connect_timeout=20, sslmode=sslmode,
                             options="-c statement_timeout=20000", autocommit=True) as conn:
            with conn.cursor() as cur:
                roles = []
                roles_valid = True
                if target.wants_probe("pg_roles"):
                    cur.execute("""
                        SELECT rolname, rolsuper, rolinherit, rolcreaterole, rolcreatedb,
                               rolcanlogin, rolreplication, rolbypassrls,
                               rolconnlimit, rolvaliduntil, oid
                        FROM pg_roles
                        ORDER BY rolname
                    """)
                    for r in cur.fetchall():
                        if not r or not r[0]:
                            roles_valid = False
                            continue
                        roles.append({
                            "rolname": r[0], "rolsuper": r[1], "rolinherit": r[2],
                            "rolcreaterole": r[3], "rolcreatedb": r[4],
                            "rolcanlogin": r[5], "rolreplication": r[6],
                            "rolbypassrls": r[7], "rolconnlimit": r[8],
                            "rolvaliduntil": str(r[9]) if r[9] else None,
                            "oid": r[10] if len(r) > 10 else None,
                        })

                rows = optional_rows(cur,"""
                    SELECT m.rolname AS member, p.rolname AS roleid, am.admin_option
                    FROM pg_auth_members am
                    JOIN pg_roles m ON m.oid = am.member
                    JOIN pg_roles p ON p.oid = am.roleid
                    ORDER BY roleid, member
                """, failures, "pg_auth_members") if target.wants_probe("pg_auth_members") else []
                memberships = [
                    {"member": r[0], "roleid": r[1], "admin_option": r[2]}
                    for r in rows
                ]

        member_map: dict[str, list[str]] = {}
        for m in memberships:
            member_map.setdefault(m["member"], []).append(m["roleid"])

        probes_out = [
            probe("pg_roles",       "SELECT * FROM pg_roles",       roles),
            probe("pg_auth_members","SELECT * FROM pg_auth_members", memberships,
                  exit_code=1 if failures else 0, stderr="Membership query unavailable" if failures else None),
        ]
        probes_out = [item for item in probes_out if target.wants_probe(item.probe_key)]

        accounts: list[NormalizedAccount] = []
        for r in roles:
            name = r["rolname"]
            can_login = r.get("rolcanlogin", False)
            is_super = r.get("rolsuper", False)
            can_replicate = r.get("rolreplication", False)
            can_createrole = r.get("rolcreaterole", False)
            can_createdb = r.get("rolcreatedb", False)
            valid_until = r.get("rolvaliduntil")

            from datetime import datetime, UTC
            expires = None
            if valid_until and valid_until not in {"infinity", "-infinity"}:
                expires = datetime.fromisoformat(valid_until)
                if expires.tzinfo is None: expires = expires.replace(tzinfo=UTC)
            enabled = EnabledStatus.enabled if can_login else EnabledStatus.disabled
            if can_login and expires and expires < datetime.now(UTC): enabled = EnabledStatus.expired
            principal_type = (
                PrincipalType.built_in if name in _PG_BUILTIN_ROLES
                else PrincipalType.service if not can_login
                else PrincipalType.human
            )

            ents: list[NormalizedEntitlement] = []
            if is_super:
                ents.append(NormalizedEntitlement(kind="pg_superuser", name="SUPERUSER", source="pg_roles", inherited=False, attributes={"broad": True}))
            if can_createrole:
                ents.append(NormalizedEntitlement(kind="pg_createrole", name="CREATEROLE", source="pg_roles", inherited=False, attributes={"broad": True}))
            if can_createdb:
                ents.append(NormalizedEntitlement(kind="pg_createdb", name="CREATEDB", source="pg_roles", inherited=False, attributes={"broad": False}))
            if can_replicate:
                ents.append(NormalizedEntitlement(kind="pg_replication", name="REPLICATION", source="pg_roles", inherited=False, attributes={"broad": False}))
            for parent_role in member_map.get(name, []):
                ents.append(NormalizedEntitlement(kind="pg_role_membership", name=parent_role, scope=dbname, source="pg_auth_members", inherited=True, via=parent_role, attributes={"broad": parent_role in {"pg_read_all_data", "pg_write_all_data"}}))

            accounts.append(NormalizedAccount(
                account_name=name, source_type="postgresql",
                principal_type=principal_type, auth_source=AuthSource.db_native,
                enabled_status=enabled, interactive_status=InteractiveStatus.non_interactive,
                last_login=None, last_login_source="pg_stat_activity", account_expires_at=expires,
                is_shared=False, password_never_expires=valid_until is None,
                native_id=str(r["oid"]) if r.get("oid") is not None else None,
                evidence_summary={
                    "superuser": is_super, "can_login": can_login,
                    "replication": can_replicate, "valid_until": valid_until,
                    "dbname": dbname,
                },
                entitlements=ents,
            ))

        # The pg_roles query raises on failure; reaching here with it planned
        # means the role list was read, and every row must also have parsed.
        return CollectionResult(platform=self.platform, probes=probes_out, accounts=accounts,
                                warnings=["Metadata query unavailable: " + key for key in sorted(failures)],
                                account_enumeration_complete=target.wants_probe("pg_roles") and roles_valid and bool(accounts))
