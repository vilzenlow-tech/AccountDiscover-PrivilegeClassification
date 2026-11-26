"""Reviewed read-only Unix probes. Runtime input cannot add shell commands."""
import re
from dataclasses import dataclass

# Exit statuses for reads that never produced a remote status (GNU timeout and
# OpenSSH conventions). Any non-zero status is a failed probe.
TIMEOUT_EXIT = 124
TRANSPORT_EXIT = 255
OUTPUT_LIMIT = 4_000_000


@dataclass(frozen=True)
class CommandResult:
    """Remote stdout and exit status. Remote stderr is never retained: it can
    carry file content or secrets, so it never reaches serialized evidence."""

    stdout: str
    exit_code: int | None


def run_command(runner, command):
    """Run ``command`` and return its stdout with an exit status.

    Runners expose ``run_result``. A runner that only offers ``run`` (an older
    test double) reports failure through its ``failures`` list instead.
    """
    if hasattr(runner, "run_result"):
        result = runner.run_result(command)
        return CommandResult(result.stdout or "", result.exit_code)
    stdout = runner.run(command)
    return CommandResult(stdout or "", 1 if command in getattr(runner, "failures", ()) else 0)

COMMANDS = frozenset({'lsgroup -a users ALL 2>/dev/null || true', "grep -E '^PASS_MAX_DAYS|^PASS_MIN_DAYS|^PASS_WARN_AGE' /etc/login.defs 2>/dev/null || true", "grep -E 'pam_faillock|pam_tally2' /etc/pam.d/system-auth /etc/pam.d/password-auth 2>/dev/null || true", 'cat /etc/passwd 2>/dev/null || true', "awk -F: '{print $1,$2}' /etc/shadow 2>/dev/null || true", 'cat /etc/group 2>/dev/null || true', 'cat /etc/security/prof_attr 2>/dev/null || true', 'last -n 50 2>/dev/null || true', 'cat /etc/user_attr 2>/dev/null || true', 'date +%z 2>/dev/null || true', 'logins -ax 2>/dev/null || true', 'ls /etc/sudoers.d/ 2>/dev/null || true', 'lastlog 2>/dev/null || true', 'last -F -w 2>/dev/null || true', "grep -hE 'Accepted .* for |session opened for user ' /var/log/secure /var/log/auth.log /var/log/secure-* /var/log/auth.log-* 2>/dev/null | tail -n 1000 || true", 'cat /etc/sudoers 2>/dev/null || true', 'getent group', 'awk -F: \'BEGIN{OFS=":"}{print $1,$2,$3,$5,$8}\' /etc/shadow 2>/dev/null || true', "cat /etc/security/pwquality.conf 2>/dev/null || grep -E 'minlen|dcredit|ucredit|lcredit|ocredit|minclass|dictcheck|retry' /etc/pam.d/system-auth 2>/dev/null || true", 'lsuser -a id account_locked groups roles ALL 2>/dev/null || true', 'getent passwd'})


def checked_command(command):
    if command not in COMMANDS and not re.fullmatch(r"cat /etc/sudoers\.d/[A-Za-z0-9_.-]+ 2>/dev/null \|\| true", command):
        raise ValueError("Command is not a permitted discovery probe")
    # Do not hide a failed required read behind `true`.
    if command.endswith(" || true"): command = command[:-8]
    if "/etc/shadow" in command:
        # Preserve only lock state and aging; password hashes never leave the host.
        fields = '$1,status,$3,$5,$8' if 'OFS' in command else '$1,status'
        ofs = 'BEGIN{OFS=":"}' if 'OFS' in command else ''
        command = "awk -F: '" + ofs + '{status=($2 ~ /^!/ && $2 != "!" && $2 != "!!") ? "!locked" : (($2 == "*" || $2 == "!" || $2 == "!!" || $2 == "") ? "!" : "active"); print ' + fields + "}' /etc/shadow"
    return command


def safe_output(command, text):
    if command == "getent passwd" or command.startswith("cat /etc/passwd"):
        lines=[]
        for line in text.splitlines():
            fields=line.split(":")
            if len(fields)>=7: fields[1]="x"
            lines.append(":".join(fields))
        return "\n".join(lines)
    return text
