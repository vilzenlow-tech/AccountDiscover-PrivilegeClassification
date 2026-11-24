"""MongoDB collector.

Issues `db.getUsers()` per database and resolves role inheritance one level
deep. Admin-critical roles (root, userAdminAnyDatabase, clusterAdmin,
dbAdminAnyDatabase, dbOwner, backup, restore) are surfaced explicitly.
"""
from __future__ import annotations

from datetime import datetime, timezone

from adpct_discovery.probes import probe
from adpct_discovery.contracts import (
    BaseCollector,
    CollectionResult,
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

ADMIN_CRITICAL_ROLES = {
    "root",
    "userAdminAnyDatabase",
    "clusterAdmin",
    "dbAdminAnyDatabase",
    "dbOwner",
    "backup",
    "restore",
    "readWriteAnyDatabase",
    "hostManager",
    "clusterManager",
    "clusterMonitor",
}


def _classify_mongo_principal(username: str) -> PrincipalType:
    name = username.lower()
    if name in {"admin", "root"}:
        return PrincipalType.built_in
    if "svc" in name or "monitor" in name:
        return PrincipalType.service
    if "generic" in name or name in {"shared"}:
        return PrincipalType.shared
    if "app" in name:
        return PrincipalType.application
    return PrincipalType.human


class MongoCollector(BaseCollector):
    platform = Platform.mongodb
    probes = ("usersInfo",)
    account_enumeration_probes = ("usersInfo",)

    @staticmethod
    def _interactive_status_for_principal(principal_type: PrincipalType) -> InteractiveStatus:
        if principal_type in {PrincipalType.human, PrincipalType.shared}:
            return InteractiveStatus.interactive
        return InteractiveStatus.non_interactive

    @staticmethod
    def _coerce_lab_login_event(value: object) -> datetime | None:
        if value is None:
            return None
        if isinstance(value, datetime):
            return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed


    def collect_live(self, target: Target, credential: "Credential | None") -> CollectionResult:
        if not credential:
            raise RuntimeError(f"Live MongoDB scan of {target.hostname} requires a credential.")
        from pymongo import MongoClient
        from urllib.parse import quote_plus
        port = target.port or 27017
        host = target.ip_address or target.hostname
        client = MongoClient(host=host, port=port, username=credential.username,
                             password=credential.secret or "", authSource=target.options.get("auth_database", "admin"),
                             connectTimeoutMS=20000, serverSelectionTimeoutMS=20000, socketTimeoutMS=20000,
                             tls=target.options.get("tls", False))
        raw_auth_mechs: list[str] = []
        raw_ldap_enabled: bool = False
        raw_policy_error: str | None = None
        lab_login_events: dict[str, datetime] = {}
        users: list = []
        users_valid = False
        try:
            if target.wants_probe("usersInfo"):
                users_info = client.admin.command({"usersInfo": {"forAllDBs": True}, "showCredentials": False, "showPrivileges": True})
                listed = users_info.get("users") if isinstance(users_info, dict) else None
                # A reply without a users list is not an enumeration.
                users_valid = isinstance(listed, list)
                for user in listed if users_valid else ():
                    if isinstance(user, dict) and isinstance(user.get("user"), str) and user["user"]:
                        users.append(user)
                    else:
                        users_valid = False

            try:
                for event in client["adpct_lab_app"]["adpct_lab_account_login_events"].find(
                    {}, {"_id": 0, "account_name": 1, "last_login_at": 1}
                ):
                    login_at = MongoCollector._coerce_lab_login_event(event.get("last_login_at"))
                    if login_at:
                        lab_login_events[str(event.get("account_name"))] = login_at
            except Exception:
                lab_login_events = {}

            if target.options.get("collect_password_policy"):
                # Auth mechanisms (available on all editions)
                try:
                    result = client.admin.command({"getParameter": 1, "authenticationMechanisms": 1})
                    raw_auth_mechs = result.get("authenticationMechanisms", [])
                except Exception as exc:
                    raw_policy_error = f"getParameter authenticationMechanisms: {exc}"

                # LDAP (enterprise only; silently absent on Community)
                try:
                    ldap_result = client.admin.command({"getParameter": 1, "ldapTransportSecurity": 1})
                    raw_ldap_enabled = "ldapTransportSecurity" in ldap_result
                except Exception:
                    pass
        finally:
            client.close()

        probes_out = []
        if target.wants_probe("usersInfo"):
            probes_out.append(probe("usersInfo", "db.adminCommand({usersInfo:{forAllDBs:true}})", [str(u.get("user")) for u in users],
                                    exit_code=0 if users_valid else 1,
                                    stderr=None if users_valid else "User list unavailable or malformed"))
        accounts = []
        admin_critical_names = {"root", "userAdminAnyDatabase", "dbAdminAnyDatabase", "clusterAdmin", "readWriteAnyDatabase"}
        for u in users:
            username = u.get("user", "")
            auth_db = u.get("db", "admin")
            direct_roles = u.get("roles", [])
            roles = direct_roles + [r for r in u.get("inheritedRoles", []) if r not in direct_roles]
            ents = [
                NormalizedEntitlement(
                    kind="mongo_role", name=r.get("role", ""), scope=r.get("db", ""),
                    source="usersInfo", inherited=r not in direct_roles,
                    attributes={
                        "admin_critical": r.get("role", "") in admin_critical_names,
                        "any_db": r.get("db", "") == "admin",
                    },
                )
                for r in roles
            ]
            principal_type = _classify_mongo_principal(username)
            account_name = f"{username}@{auth_db}"
            last_login = lab_login_events.get(account_name)
            accounts.append(NormalizedAccount(
                account_name=account_name, source_type="mongodb",
                principal_type=principal_type,
                auth_source=AuthSource.db_native,
                enabled_status=EnabledStatus.enabled,
                interactive_status=MongoCollector._interactive_status_for_principal(principal_type),
                last_login=last_login,
                last_login_source="adpct_lab_app.adpct_lab_account_login_events" if last_login else None,
                never_logged_in=False if last_login else None,
                is_shared=False, password_never_expires=False,
                evidence_summary={"auth_db": auth_db, "roles": [r.get("role") for r in roles]},
                entitlements=ents,
            ))

        policies = []
        if target.options.get("collect_password_policy"):
            policies = MongoCollector._collect_policy_live(raw_auth_mechs, raw_ldap_enabled, raw_policy_error, target)
        return CollectionResult(platform=self.platform, probes=probes_out, accounts=accounts, password_policies=policies,
                                account_enumeration_complete=users_valid and bool(accounts))

    @staticmethod
    def _collect_policy_live(
        auth_mechs: list[str],
        ldap_enabled: bool,
        collection_error: str | None,
        target: "Target",
    ) -> "list[NormalizedPasswordPolicy]":
        """Build a NormalizedPasswordPolicy from live getParameter output.

        MongoDB has no native password complexity or expiration engine.
        Policy findings are:
          - Which authentication mechanisms are active (SCRAM-SHA-1 is weak)
          - Whether LDAP (external) auth is configured (enterprise feature)

        The external_policy_enforced flag is set when LDAP is present,
        meaning the actual password rules live outside the database.
        """
        from adpct_discovery.contracts import NormalizedPasswordPolicy

        scram1_enabled  = "SCRAM-SHA-1" in auth_mechs
        scram256_enabled = "SCRAM-SHA-256" in auth_mechs
        # SCRAM-SHA-1 still enabled alongside SHA-256 is a weak-auth finding.
        weak_auth = scram1_enabled and len(auth_mechs) > 0

        return [NormalizedPasswordPolicy(
            policy_source="database_native",
            policy_scope="database",
            policy_name="MongoDB Authentication",
            is_effective_policy=True,
            # No native password complexity or expiration — always None.
            min_password_length=None,
            complexity_enabled=None,
            max_password_age_days=None,
            external_policy_enforced=ldap_enabled,
            requires_external_review=ldap_enabled,
            collection_error=collection_error,
            evidence_summary={
                "authenticationMechanisms": auth_mechs,
                "SCRAM-SHA-1_enabled": scram1_enabled,
                "SCRAM-SHA-256_enabled": scram256_enabled,
                "LDAP_enabled": ldap_enabled,
                "weak_auth_finding": weak_auth,
                "source": "db.adminCommand({getParameter:1,authenticationMechanisms:1})",
                "host": target.hostname,
            },
            confidence_score=85 if not collection_error else 40,
        )]

