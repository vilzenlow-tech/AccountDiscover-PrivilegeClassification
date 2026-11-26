"""Live SQL Server database principals and role memberships."""
from __future__ import annotations

import hashlib

from adpct_discovery.probes import probe
from adpct_discovery.contracts import NormalizedAccount, NormalizedEntitlement, ProbeResult
from adpct_discovery.enums import AuthSource, EnabledStatus, InteractiveStatus, PrincipalType

HIGH_RISK_DB_ROLES = {
    "db_owner", "db_securityadmin", "db_ddladmin", "db_backupoperator",
    "db_datareader", "db_datawriter",
}


# Every database is listed. One that is not ONLINE (OFFLINE, RESTORING,
# RECOVERING, SUSPECT, ...) cannot be read, so it must make the scan partial
# rather than silently drop out of it together with its users.
DATABASES_SQL = (
    "SELECT name, state_desc, HAS_DBACCESS(name) AS has_access FROM sys.databases"
)
USERS_AND_ROLES_SQL = (
    "SELECT dp.name AS user_name, dp.type_desc AS user_type, "
    "dp.authentication_type_desc AS authentication_type, "
    "sp.name AS login_name, role.name AS role_name "
    "FROM sys.database_principals dp "
    "LEFT JOIN sys.server_principals sp ON dp.sid = sp.sid "
    "LEFT JOIN sys.database_role_members drm ON dp.principal_id = drm.member_principal_id "
    "LEFT JOIN sys.database_principals role ON drm.role_principal_id = role.principal_id "
    "WHERE dp.type IN ('S','U','G','E','X') "
    "AND dp.name NOT IN ('guest','INFORMATION_SCHEMA','sys')"
)


def _scoped_name(database: str, user: str) -> str:
    identity = f"{database}/{user}"
    if len(identity) <= 255:
        return identity
    return f"{identity[:238]}#{hashlib.sha256(identity.encode()).hexdigest()[:16]}"


def collect_database_roles(
    conn: object, cur: object
) -> tuple[list[ProbeResult], list[NormalizedAccount], dict[str, list[NormalizedEntitlement]], list[str]]:
    """Read accessible online databases; any database left unread is a warning."""
    probes: list[ProbeResult] = []
    accounts: list[NormalizedAccount] = []
    login_roles: dict[str, list[NormalizedEntitlement]] = {}
    warnings: list[str] = []

    try:
        cur.execute(DATABASES_SQL)
        rows = list(cur.fetchall())
        # Only a row that says ONLINE is readable; anything else fails closed.
        online = [row for row in rows if row.get("state_desc") == "ONLINE"]
        not_online = [row for row in rows if row.get("state_desc") != "ONLINE"]
        databases = [row["name"] for row in online if row.get("has_access", 1) == 1]
        if any(row.get("has_access", 1) != 1 for row in online):
            warnings.append("One or more visible SQL Server databases are inaccessible.")
        if not_online:
            warnings.append(
                "SQL Server databases are not ONLINE, so their users were not read: "
                + ", ".join(f"{row.get('name')} ({row.get('state_desc') or 'unknown'})" for row in not_online)
            )
        probes.append(probe("databases", DATABASES_SQL, databases))
    except Exception as exc:
        probes.append(probe("databases", DATABASES_SQL, None, exit_code=1, stderr=str(exc)))
        warnings.append(f"Could not list accessible SQL Server databases: {exc}")
        return probes, accounts, login_roles, warnings

    raw_by_database: dict[str, list[dict] | dict] = {}
    for database in databases:
        # Database names come from sys.databases, but must still be quoted safely.
        quoted = database.replace("]", "]]")
        try:
            cur.execute(f"USE [{quoted}]")
            cur.execute(USERS_AND_ROLES_SQL)
            rows = list(cur.fetchall())
            raw_by_database[database] = rows
        except Exception as exc:
            raw_by_database[database] = {"error": str(exc)}
            warnings.append(f"Could not read SQL Server database {database!r} users/roles: {exc}")
            try:
                conn.rollback()
            except Exception:
                pass
            continue

        users: dict[str, dict] = {}
        for row in rows:
            user = row["user_name"]
            entry = users.setdefault(user, {**row, "roles": set()})
            role = row.get("role_name")
            if role:
                entry["roles"].add(role)

        for user, entry in users.items():
            roles = sorted(entry["roles"])
            entitlements = [
                NormalizedEntitlement(
                    kind="mssql_db_role",
                    name=role,
                    scope=database,
                    source="sys.database_role_members",
                    attributes={"high_risk": role in HIGH_RISK_DB_ROLES},
                )
                for role in roles
            ]
            login = entry.get("login_name")
            if login:
                login_roles.setdefault(login, []).extend(entitlements)
            auth_type = entry.get("authentication_type") or ""
            user_type = entry.get("user_type") or ""
            auth = (
                AuthSource.ad if user_type.startswith("WINDOWS")
                else AuthSource.db_native if auth_type in {"INSTANCE", "DATABASE"}
                else AuthSource.unknown
            )
            accounts.append(NormalizedAccount(
                account_name=_scoped_name(database, user),
                source_type="mssql_database_user",
                principal_type=PrincipalType.built_in if user == "dbo" else PrincipalType.unknown,
                auth_source=auth,
                enabled_status=EnabledStatus.unknown,
                interactive_status=InteractiveStatus.unknown,
                evidence_summary={
                    "database": database,
                    "database_user": user,
                    "user_type": user_type,
                    "authentication_type": auth_type,
                    "mapped_login": login,
                },
                entitlements=entitlements,
            ))

    probes.append(probe(
        "db_users_roles",
        "USE [<database>]; " + USERS_AND_ROLES_SQL,
        raw_by_database,
        exit_code=1 if warnings else 0,
        stderr="; ".join(warnings) if warnings else None,
    ))
    return probes, accounts, login_roles, warnings
