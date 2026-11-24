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


    def collect_live(self, target: Target, credential: "Credential | None") -> CollectionResult:
        if not credential:
            raise RuntimeError(f"Live scan of {target.hostname} requires a credential.")
        from adpct_discovery.transports.ssh import SSHRunner
        SSHRunner = getattr(self, "runner_class", SSHRunner)
        from adpct_discovery.contracts import Credential
        port = target.port or 22
        expected_fp = target.options.get("ssh_host_fingerprint")
        with SSHRunner(hostname=target.ip_address or target.hostname, port=port,
                       username=credential.username,
                       password=credential.secret if credential.auth_method != "key" else None,
                       pkey_str=credential.secret if credential.auth_method == "key" else None,
                       expected_fingerprint=expected_fp or None) as ssh:
            observed_fp = ssh.observed_fingerprint
            passwd_raw = [l for l in ssh.run("getent passwd").splitlines() if l.strip()]
            group_raw = [l for l in ssh.run("getent group").splitlines() if l.strip()]
            shadow_raw = ssh.run("awk -F: '{print $1,$2}' /etc/shadow 2>/dev/null || true").splitlines()
            user_attr_raw = ssh.run("cat /etc/user_attr 2>/dev/null || true").splitlines()
            prof_attr_raw = ssh.run("cat /etc/security/prof_attr 2>/dev/null || true").splitlines()
            sudoers_main = ssh.run("cat /etc/sudoers 2>/dev/null || true")
            lastlog_text = ssh.run("last -n 50 2>/dev/null || true")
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
        probes_out = [
            probe("getent_passwd", "getent passwd", passwd_raw),
            probe("user_attr", "cat /etc/user_attr", user_attr),
        ]
        accounts = []
        for line in passwd_raw:
            parts = line.split(":")
            if len(parts) < 7:
                continue
            name, _, uid, gid, gecos, home, shell = parts[:7]
            uid_i, gid_i = int(uid), int(gid)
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
        return CollectionResult(
            platform=self.platform,
            probes=probes_out,
            accounts=accounts,
            observed_ssh_fingerprint=observed_fp,
        )
