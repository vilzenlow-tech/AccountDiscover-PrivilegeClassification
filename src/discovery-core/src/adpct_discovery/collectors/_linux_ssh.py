"""Shared SSH-based live collection logic for Linux/Unix platforms.

Ubuntu, CentOS, SLES, and any future RHEL-compatible platforms inherit
``LinuxSSHCollector`` and only need to set
their ``platform`` attribute.  The live path is identical across all of them:
  getent passwd + group, /etc/shadow, /etc/sudoers*, lastlog.
"""
from __future__ import annotations

from adpct_discovery.probes import probe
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
    PrincipalType,
)


class LinuxSSHCollector(BaseCollector):
    """Base for all SSH-based Linux platform collectors.

    Concrete subclasses must set ``platform``.
    Optionally override ``_classify_principal`` for platform-specific logic.
    """

    # Override in subclasses for accurate source_type labelling.
    _source_type: str = "linux_local"
    account_enumeration_probes = ("getent_passwd",)

    def collect_live(self, target: Target, credential: Credential | None) -> CollectionResult:
        if not credential and target.options.get("execution_mode") != "local":
            raise RuntimeError(f"Live scan of {target.hostname} requires a credential.")

        from adpct_discovery.transports.ssh import SSHRunner
        SSHRunner = getattr(self, "runner_class", SSHRunner)
        if target.options.get("execution_mode") == "local":
            from adpct_discovery.transports.local_unix import LocalRunner
            SSHRunner = LocalRunner
            credential = Credential("", "local")

        port = target.port or 22
        auth_method = credential.auth_method or "password"
        expected_fp = target.options.get("ssh_host_fingerprint")

        basic = target.options.get("scan_type") == "basic_discovery"

        def planned(probe_key: str) -> bool:
            if basic and probe_key not in {"getent_passwd", "getent_group"}:
                return False
            return target.wants_probe(probe_key)

        from adpct_discovery.transports.catalog import run_command

        shadow_raw: list[str] = []
        sudoers_d: dict[str, list[str]] = {}
        passwd_raw: list[str] = []
        group_raw: list[str] = []
        passwd_result = None
        sudoers_main = lastlog_text = timezone_offset = wtmp_text = authlog_text = ""
        policy_raw_texts: dict[str, str] = {}
        with SSHRunner(
            hostname=target.ip_address or target.hostname,
            port=port,
            username=credential.username,
            password=credential.secret if auth_method == "password" else None,
            pkey_str=credential.secret if auth_method == "key" else None,
            expected_fingerprint=expected_fp or None,
        ) as ssh:
            observed_fp = ssh.observed_fingerprint
            # Only the planned probes run: a narrowed (account-only) plan never
            # invokes a non-account command on the host.
            if planned("getent_passwd"):
                passwd_result = run_command(ssh, "getent passwd")
                passwd_raw = [l for l in passwd_result.stdout.splitlines() if l.strip()]
            if planned("getent_group"):
                group_raw = [l for l in ssh.run("getent group").splitlines() if l.strip()]
            if planned("shadow_status"):
                # Fields: 1 user, 2 pw, 3 lastchg, 5 max, 8 expire. Colon-joined so
                # empty fields survive (space-joined awk output collapses them).
                shadow_raw = ssh.run(
                    "awk -F: 'BEGIN{OFS=\":\"}{print $1,$2,$3,$5,$8}' /etc/shadow 2>/dev/null || true"
                ).splitlines()
            if planned("sudoers"):
                sudoers_main = ssh.run("cat /etc/sudoers 2>/dev/null || true")
                sudoers_d_files = [
                    f.strip()
                    for f in ssh.run("ls /etc/sudoers.d/ 2>/dev/null || true").splitlines()
                    if f.strip()
                ]
                for fname in sudoers_d_files:
                    content = ssh.run(f"cat /etc/sudoers.d/{fname} 2>/dev/null || true")
                    sudoers_d[f"/etc/sudoers.d/{fname}"] = [
                        l for l in content.splitlines() if l.strip() and not l.startswith("#")
                    ]
            if planned("lastlog"):
                lastlog_text = ssh.run("lastlog 2>/dev/null || true")
                timezone_offset = ssh.run("date +%z 2>/dev/null || true").strip()
                wtmp_text = ssh.run("last -F -w 2>/dev/null || true")
                authlog_text = ssh.run(
                    "grep -hE 'Accepted .* for |session opened for user ' "
                    "/var/log/secure /var/log/auth.log /var/log/secure-* /var/log/auth.log-* "
                    "2>/dev/null | tail -n 1000 || true"
                )
            if not basic:
                # Password policy collection — runs inside the session while open
                if target.options.get("collect_password_policy"):
                    policy_raw_texts["pwquality"] = ssh.run(
                        "cat /etc/security/pwquality.conf 2>/dev/null || "
                        "grep -E 'minlen|dcredit|ucredit|lcredit|ocredit|minclass|dictcheck|retry' "
                        "/etc/pam.d/system-auth 2>/dev/null || true"
                    )
                    policy_raw_texts["login_defs"] = ssh.run(
                        "grep -E '^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_WARN_AGE' "
                        "/etc/login.defs 2>/dev/null || true"
                    )
                    policy_raw_texts["faillock"] = ssh.run(
                        "grep -E 'pam_faillock|pam_tally2' "
                        "/etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null || true"
                    )

        failures = getattr(ssh, "failures", [])
        warnings = ["One or more Unix probes failed; preconfigured read access may be required."] if failures else []
        if (planned("shadow_status") and not shadow_raw) or (planned("sudoers") and not sudoers_main):
            warnings.append("Shadow or sudoers evidence is unavailable.")

        # --- Parse shadow ------------------------------------------------
        from adpct_discovery.collectors._unix_parsers import (
            ShadowEntry,
            merge_login_evidence,
            parse_authlog_last,
            parse_lastlog,
            parse_shadow_line,
            parse_wtmp_last,
        )

        shadow_entries: dict[str, ShadowEntry] = {}
        for line in shadow_raw:
            entry = parse_shadow_line(line)
            if entry:
                shadow_entries[entry.user] = entry

        # --- Parse sudoers ------------------------------------------------
        sudoers_parsed: dict[str, list[str]] = {
            "/etc/sudoers": [
                l for l in sudoers_main.splitlines()
                if l.strip() and not l.startswith("#")
            ]
        }
        sudoers_parsed.update(sudoers_d)

        # --- Parse lastlog ------------------------------------------------
        lastlog_map = parse_lastlog(lastlog_text)
        wtmp_map = parse_wtmp_last(wtmp_text, tz_offset=timezone_offset)
        authlog_map = parse_authlog_last(authlog_text, tz_offset=timezone_offset)
        login_map = merge_login_evidence(lastlog_map, wtmp_map, authlog_map)

        probes_out = []
        if planned("getent_passwd"):
            probes_out.append(probe("getent_passwd", "getent passwd", passwd_raw,
                                    exit_code=passwd_result.exit_code))
        if planned("getent_group"):
            probes_out.append(probe("getent_group", "getent group", group_raw))
        if planned("shadow_status"):
            probes_out.append(probe(
                "shadow_status",
                "awk -F: 'BEGIN{OFS=\":\"}{print $1,$2,$3,$5,$8}' /etc/shadow",
                {u: e.password_status for u, e in shadow_entries.items()},
            ))
        if planned("sudoers"):
            probes_out.append(probe("sudoers", "cat /etc/sudoers + sudoers.d", sudoers_parsed))
        if planned("lastlog"):
            probes_out.extend([
                probe(
                    "lastlog", "lastlog",
                    {u: (dt.isoformat() if dt else ("never" if never else "unknown"))
                     for u, (dt, never) in lastlog_map.items()},
                ),
                probe("wtmp_last", "last -F -w", {u: dt.isoformat() for u, dt in wtmp_map.items()}),
                probe("authlog_last", "grep auth session evidence from system auth logs", {u: dt.isoformat() for u, dt in authlog_map.items()}),
            ])

        accounts: list[NormalizedAccount] = []
        passwd_records_valid = True
        for line in passwd_raw:
            parts = line.split(":")
            if len(parts) < 7 or not parts[0]:
                passwd_records_valid = False
                warnings.append("Malformed passwd entry skipped.")
                continue
            name, _, uid, gid, gecos, home, shell = parts[:7]
            try:
                uid_i, gid_i = int(uid), int(gid)
            except ValueError:
                passwd_records_valid = False
                warnings.append("Malformed passwd entry skipped.")
                continue
            principal_type = self._classify_principal(name, shell, uid_i)
            from datetime import UTC as _UTC, datetime as _dt, timedelta as _td

            entry = shadow_entries.get(name)
            if entry is None:
                enabled = EnabledStatus.unknown
            elif entry.password_status == "locked":
                enabled = EnabledStatus.locked
            elif entry.password_status == "disabled":
                enabled = EnabledStatus.disabled
            elif entry.account_expires_at and entry.account_expires_at < _dt.now(_UTC):
                enabled = EnabledStatus.expired
            else:
                enabled = EnabledStatus.enabled
            interactive = (
                InteractiveStatus.interactive
                if shell in ("/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash")
                else InteractiveStatus.non_interactive
            )
            ents: list[NormalizedEntitlement] = []
            if uid_i == 0:
                ents.append(
                    NormalizedEntitlement(
                        kind="unix_uid0", name="root", source="/etc/passwd",
                        inherited=False, attributes={"uid": 0, "gid": gid_i},
                    )
                )
            for g in group_raw:
                gparts = g.split(":")
                if len(gparts) < 4:
                    continue
                gname, _, _gid, members_raw = gparts[:4]
                if name in [m for m in members_raw.split(",") if m] or _gid == str(gid_i):
                    ents.append(
                        NormalizedEntitlement(
                            kind="unix_group", name=gname, source="/etc/group",
                            attributes={"gid": int(_gid)},
                        )
                    )
            sudo_broad = False
            for path, rules in sudoers_parsed.items():
                for rule in rules:
                    if rule.startswith(("Defaults", "#")):
                        continue
                    if rule.startswith("%"):
                        grp = rule.split()[0].lstrip("%")
                        is_member = any(
                            gname == grp and (name in members_raw.split(",") or _gid == str(gid_i))
                            for gname, _, _gid, members_raw in (
                                g.split(":") for g in group_raw if len(g.split(":")) == 4
                            )
                        )
                        if not is_member:
                            continue
                        via = f"group:{grp}"
                    elif rule.split()[0] != name:
                        continue
                    else:
                        via = "direct"
                    is_broad = "ALL=(ALL)" in rule or "(root) NOPASSWD: ALL" in rule
                    if is_broad:
                        sudo_broad = True
                    ents.append(
                        NormalizedEntitlement(
                            kind="sudo_rule", name=rule.strip(),
                            scope="ALL" if " ALL" in rule else "limited",
                            source=path, inherited=via != "direct", via=via,
                            attributes={"broad": is_broad, "nopasswd": "NOPASSWD" in rule},
                        )
                    )
            last_login, never_logged, login_source = login_map.get(name, (None, None, "unknown"))
            pwd_changed = entry.password_last_changed if entry else None
            pwd_expires = (
                pwd_changed + _td(days=entry.max_days)
                if entry and pwd_changed and entry.max_days and not entry.never_expires
                else None
            )
            accounts.append(
                NormalizedAccount(
                    account_name=name,
                    source_type=self._source_type,
                    principal_type=principal_type,
                    auth_source=AuthSource.local,
                    enabled_status=enabled,
                    interactive_status=interactive,
                    last_login=last_login,
                    last_login_source=login_source,
                    never_logged_in=never_logged,
                    password_last_changed=pwd_changed,
                    password_expires_at=pwd_expires,
                    account_expires_at=entry.account_expires_at if entry else None,
                    is_shared=False,
                    password_never_expires=entry.never_expires if entry else False,
                    evidence_summary={
                        "uid": uid_i, "gid": gid_i, "shell": shell, "home": home,
                        "shadow_status": entry.password_status if entry else "unknown",
                        "shadow_max_days_never_expires": entry.never_expires if entry else None,
                        "sudo_broad": sudo_broad,
                    },
                    entitlements=ents,
                )
            )

        policies: list = []
        if target.options.get("collect_password_policy"):
            try:
                from adpct_discovery.collectors.linux_policy import collect_policy
                policies = collect_policy(policy_raw_texts, target)
            except Exception as exc:
                from adpct_discovery.contracts import NormalizedPasswordPolicy
                policies = [NormalizedPasswordPolicy(
                    policy_source="pam_module",
                    policy_scope="host",
                    policy_name="pam_pwquality",
                    collection_error=f"Policy collection failed: {str(exc)[:400]}",
                    confidence_score=0,
                )]

        for item in probes_out:
            # The remote exit status is kept as reported; an empty account list
            # with exit 0 is still missing evidence.
            if item.probe_key == "getent_passwd" and (item.exit_code != 0 or not passwd_raw):
                item.exit_code = item.exit_code or 1
                item.stderr_excerpt = "Required evidence unavailable"
            if item.probe_key == "getent_group" and "getent group" in failures:
                item.exit_code = 1
                item.stderr_excerpt = "Required evidence unavailable"
            if (item.probe_key == "shadow_status" and not shadow_entries) or (item.probe_key == "sudoers" and not sudoers_main) or (item.probe_key == "lastlog" and not lastlog_text):
                item.exit_code = 1
                item.stderr_excerpt = "Required evidence unavailable"
        return CollectionResult(
            platform=self.platform,
            probes=probes_out,
            accounts=accounts,
            account_enumeration_complete=(
                passwd_result is not None
                and passwd_result.exit_code == 0
                and bool(accounts)
                and passwd_records_valid
            ),
            observed_ssh_fingerprint=observed_fp,
            password_policies=policies,
            warnings=warnings,
        )

    @staticmethod
    def _classify_principal(name: str, shell: str, uid: int) -> PrincipalType:
        if uid == 0 or name == "root":
            return PrincipalType.built_in
        if uid < 1000 and shell in ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false",
                                     "/usr/bin/false", "/dev/null"):
            return PrincipalType.system
        if shell in ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false",
                     "/usr/bin/false", "/dev/null"):
            return PrincipalType.service
        if name.endswith(("_svc", "_service", "svc", "daemon")):
            return PrincipalType.service
        if name in {"nobody", "nfsnobody", "sync", "shutdown", "halt"}:
            return PrincipalType.system
        return PrincipalType.human
