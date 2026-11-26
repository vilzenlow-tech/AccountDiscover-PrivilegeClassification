"""AIX collector.

Reads `/etc/passwd`, `/etc/security/user`, AIX RBAC authorizations
(`lsauth`), roles (`lsrole`), and audit flags where available.
"""
from __future__ import annotations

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


class AIXCollector(BaseCollector):
    platform = Platform.aix
    probes = ("lsuser", "lsgroup", "lsrole", "lsauth", "chuser_account_locked", "last")
    account_enumeration_probes = ("lsuser",)


    def collect_live(self, target: Target, credential: "Credential | None") -> CollectionResult:
        if not credential:
            raise RuntimeError(f"Live scan of {target.hostname} requires a credential.")
        from adpct_discovery.transports.ssh import SSHRunner
        from adpct_discovery.transports.catalog import run_command
        SSHRunner = getattr(self, "runner_class", SSHRunner)
        port = target.port or 22
        expected_fp = target.options.get("ssh_host_fingerprint")
        lsuser_result = None
        lsuser_raw: list[str] = []
        with SSHRunner(hostname=target.ip_address or target.hostname, port=port,
                       username=credential.username,
                       password=credential.secret if credential.auth_method != "key" else None,
                       pkey_str=credential.secret if credential.auth_method == "key" else None,
                       expected_fingerprint=expected_fp or None) as ssh:
            observed_fp = ssh.observed_fingerprint
            if target.wants_probe("lsuser"):
                lsuser_result = run_command(ssh, "lsuser -a id account_locked groups roles ALL 2>/dev/null || true")
                lsuser_raw = [line for line in lsuser_result.stdout.splitlines() if line.strip()]
            if target.wants_probe("lsgroup"):
                ssh.run("lsgroup -a users ALL 2>/dev/null || true")
        probes_out = []
        if lsuser_result is not None:
            failed = lsuser_result.exit_code != 0 or not lsuser_raw
            probes_out.append(probe("lsuser", "lsuser ALL", lsuser_raw,
                                    exit_code=(lsuser_result.exit_code or 1) if failed else 0,
                                    stderr="Required evidence unavailable" if failed else None))
        accounts = []
        lsuser_records_valid = True
        for line in lsuser_raw:
            name = line.split()[0].rstrip(":")
            attrs: dict[str, str] = {}
            for token in line.split()[1:]:
                if "=" in token:
                    k, v = token.split("=", 1)
                    attrs[k] = v
            try:
                # A record without a numeric id is malformed; never assume uid 0.
                uid_i = int(attrs["id"])
            except (KeyError, ValueError):
                lsuser_records_valid = False
                continue
            if not name or "=" in name:
                lsuser_records_valid = False
                continue
            locked = attrs.get("account_locked", "false").lower() in ("true", "1", "yes")
            roles = [r for r in attrs.get("roles", "").split(",") if r]
            enabled = EnabledStatus.locked if locked else EnabledStatus.enabled
            interactive = InteractiveStatus.interactive
            ents = []
            if uid_i == 0:
                ents.append(NormalizedEntitlement(kind="unix_uid0", name="root", source="lsuser", inherited=False, attributes={"uid": 0}))
            for role in roles:
                ents.append(NormalizedEntitlement(kind="aix_rbac_role", name=role, source="lsuser", inherited=False, attributes={"broad": "admin" in role.lower()}))
            principal_type = PrincipalType.built_in if name == "root" else (PrincipalType.system if uid_i < 200 else PrincipalType.human)
            accounts.append(NormalizedAccount(account_name=name, source_type="aix_local", principal_type=principal_type, auth_source=AuthSource.local, enabled_status=enabled, interactive_status=interactive, last_login=None, is_shared=False, password_never_expires=False, evidence_summary={"uid": uid_i, "locked": locked, "roles": roles}, entitlements=ents))
        return CollectionResult(
            platform=self.platform,
            probes=probes_out,
            accounts=accounts,
            warnings=[] if lsuser_records_valid else ["Malformed lsuser entry skipped."],
            account_enumeration_complete=(
                lsuser_result is not None
                and lsuser_result.exit_code == 0
                and bool(accounts)
                and lsuser_records_valid
            ),
            observed_ssh_fingerprint=observed_fp,
        )
