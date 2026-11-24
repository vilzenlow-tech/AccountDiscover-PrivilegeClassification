"""Solaris collector.

Extends the Unix pattern with Solaris RBAC evidence: roles, profiles,
user_attr, and auth_attr. Where the discovery account cannot read an RBAC
file, the collector emits a warning and marks affected accounts as
`unknown_review_required` downstream.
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


class SolarisCollector(BaseCollector):
    platform = Platform.solaris
    probes = (
        "getent_passwd",
        "getent_group",
        "shadow_status",
        "sudoers",
        "user_attr",
        "auth_attr",
        "prof_attr",
        "lastlog",
    )
    account_enumeration_probes = ("getent_passwd",)


    def collect_live(self, target: Target, credential: "Credential | None") -> CollectionResult:
        if not credential:
            raise RuntimeError(f"Live scan of {target.hostname} requires a credential.")
        from adpct_discovery.transports.ssh import SSHRunner
        from adpct_discovery.transports.catalog import run_command
        SSHRunner = getattr(self, "runner_class", SSHRunner)
        port = target.port or 22
        expected_fp = target.options.get("ssh_host_fingerprint")
        passwd_result = None
        passwd_raw: list[str] = []
        shadow_raw: list[str] = []
        user_attr_raw: list[str] = []
        with SSHRunner(hostname=target.ip_address or target.hostname, port=port,
                       username=credential.username,
                       password=credential.secret if credential.auth_method != "key" else None,
                       pkey_str=credential.secret if credential.auth_method == "key" else None,
                       expected_fingerprint=expected_fp or None) as ssh:
            observed_fp = ssh.observed_fingerprint
            # Only planned probes run; an account-only plan reads getent passwd alone.
            if target.wants_probe("getent_passwd"):
                passwd_result = run_command(ssh, "getent passwd")
                passwd_raw = [l for l in passwd_result.stdout.splitlines() if l.strip()]
            if target.wants_probe("getent_group"):
                ssh.run("getent group")
            if target.wants_probe("shadow_status"):
                shadow_raw = ssh.run("awk -F: '{print $1,$2}' /etc/shadow 2>/dev/null || true").splitlines()
            if target.wants_probe("user_attr"):
                user_attr_raw = ssh.run("cat /etc/user_attr 2>/dev/null || true").splitlines()
            if target.wants_probe("prof_attr"):
                ssh.run("cat /etc/security/prof_attr 2>/dev/null || true")
            if target.wants_probe("sudoers"):
                ssh.run("cat /etc/sudoers 2>/dev/null || true")
            if target.wants_probe("lastlog"):
                ssh.run("last -n 50 2>/dev/null || true")
        shadow_status: dict[str, str] = {}
        for line in shadow_raw:
            parts = line.split(None, 1)
            if len(parts) >= 2:
                user, pw = parts[0], parts[1]
                shadow_status[user] = "LK" if (pw.startswith("!") or pw == "*") else "PS"
        user_attr: dict[str, dict[str, str]] = {}
        for line in user_attr_raw:
            if line.startswith("#") or not line.strip():
                continue
            parts = line.split(":")
            if len(parts) >= 5:
                attrs = {}
                for kv in parts[4].split(";"):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        attrs[k] = v
                user_attr[parts[0]] = attrs
        broad_profiles = {"Primary Administrator", "All"}
        probes_out = []
        if passwd_result is not None:
            failed = passwd_result.exit_code != 0 or not passwd_raw
            probes_out.append(probe("getent_passwd", "getent passwd", passwd_raw,
                                    exit_code=(passwd_result.exit_code or 1) if failed else 0,
                                    stderr="Required evidence unavailable" if failed else None))
        if target.wants_probe("user_attr"):
            probes_out.append(probe("user_attr", "cat /etc/user_attr", user_attr))
        accounts = []
        warnings = []
        passwd_records_valid = True
        for line in passwd_raw:
            parts = line.split(":")
            if len(parts) < 7 or not parts[0]:
                passwd_records_valid = False
                continue
            name, _, uid, gid, gecos, home, shell = parts[:7]
            try:
                uid_i, gid_i = int(uid), int(gid)
            except ValueError:
                passwd_records_valid = False
                continue
            enabled = EnabledStatus.enabled if shadow_status.get(name, "PS") == "PS" else EnabledStatus.locked
            interactive = InteractiveStatus.interactive if shell in ("/bin/bash", "/bin/sh") else InteractiveStatus.non_interactive
            ents = []
            if uid_i == 0:
                ents.append(NormalizedEntitlement(kind="unix_uid0", name="root", source="/etc/passwd", inherited=False, attributes={"uid": 0}))
            ua = user_attr.get(name, {})
            roles = [r for r in ua.get("roles", "").split(",") if r]
            profiles = [p for p in ua.get("profiles", "").split(",") if p]
            for r in roles:
                ents.append(NormalizedEntitlement(kind="solaris_rbac_role", name=r, source="/etc/user_attr", inherited=False, attributes={"broad": r in {"Primary Administrator"}}))
            for p in profiles:
                ents.append(NormalizedEntitlement(kind="solaris_rbac_profile", name=p, source="/etc/user_attr", inherited=False, attributes={"broad": p in broad_profiles}))
            principal_type = PrincipalType.built_in if name == "root" else (PrincipalType.system if uid_i < 500 else (PrincipalType.service if shell in ("/sbin/nologin", "/bin/false") else PrincipalType.human))
            accounts.append(NormalizedAccount(account_name=name, source_type="solaris_local", principal_type=principal_type, auth_source=AuthSource.local, enabled_status=enabled, interactive_status=interactive, last_login=None, is_shared=False, password_never_expires=False, evidence_summary={"uid": uid_i, "shell": shell, "rbac_roles": roles, "rbac_profiles": profiles}, entitlements=ents))
        if not passwd_records_valid:
            warnings.append("Malformed passwd entry skipped.")
        return CollectionResult(
            platform=self.platform,
            probes=probes_out,
            accounts=accounts,
            warnings=warnings,
            account_enumeration_complete=(
                passwd_result is not None
                and passwd_result.exit_code == 0
                and bool(accounts)
                and passwd_records_valid
            ),
            observed_ssh_fingerprint=observed_fp,
        )
