from __future__ import annotations
from adpct_discovery.contracts import Target

def collect_policy(
    raw_texts: dict[str, str], target: Target
) -> "list[NormalizedPasswordPolicy]":
    """Parse live RHEL password policy from pre-collected SSH command output.

    ``raw_texts`` must contain keys: pwquality, login_defs, faillock.
    These are collected inside the SSH session in ``collect_live()`` before
    the connection is closed.
    """
    from adpct_discovery.contracts import NormalizedPasswordPolicy

    pwquality_raw = raw_texts.get("pwquality", "")
    login_defs_raw = raw_texts.get("login_defs", "")
    faillock_raw = raw_texts.get("faillock", "")

    def _parse_kv(text: str) -> dict:
        result: dict = {}
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" in line:
                k, _, v = line.partition("=")
                result[k.strip()] = v.strip()
        return result

    def _parse_login_defs(text: str) -> dict:
        result: dict = {}
        for line in text.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                result[parts[0]] = parts[1]
        return result

    pwq = _parse_kv(pwquality_raw)
    defs = _parse_login_defs(login_defs_raw)

    min_len = int(pwq["minlen"]) if "minlen" in pwq else None
    dictcheck = pwq.get("dictcheck")
    dict_enabled = dictcheck.strip() not in ("0", "false", "False") if dictcheck is not None else None
    min_class = int(pwq.get("minclass", 0)) if "minclass" in pwq else None

    # PASS_MAX_DAYS=99999 is the Linux/PAM convention for "password never expires".
    # The DB column is SMALLINT (max 32767) so 99999 would overflow.
    # Map 99999 (and any sentinel ≥ 99998) to 0, which is the model's convention for
    # "never expires" (comment in PasswordPolicy: "0 = never expires").
    _raw_max = int(defs["PASS_MAX_DAYS"]) if "PASS_MAX_DAYS" in defs else None
    max_age = 0 if _raw_max is not None and _raw_max >= 99998 else _raw_max

    _raw_min = int(defs["PASS_MIN_DAYS"]) if "PASS_MIN_DAYS" in defs else None
    # PASS_MIN_DAYS is almost always 0-7; guard against unexpected large values too.
    min_age = min(_raw_min, 32767) if _raw_min is not None else None

    # Parse faillock deny=N
    lockout_thresh: int | None = None
    for line in faillock_raw.splitlines():
        if "deny=" in line:
            import re as _re
            m = _re.search(r"deny=(\d+)", line)
            if m:
                lockout_thresh = int(m.group(1))
                break

    history: int | None = None
    for line in pwquality_raw.splitlines():
        if "remember=" in line:
            import re as _re
            m = _re.search(r"remember=(\d+)", line)
            if m:
                history = int(m.group(1))
                break

    return [
        NormalizedPasswordPolicy(
            policy_source="pam_module",
            policy_scope="host",
            policy_name="pam_pwquality",
            is_effective_policy=True,
            min_password_length=min_len,
            complexity_enabled=True if pwq else None,
            password_history_count=history,
            max_password_age_days=max_age,
            min_password_age_days=min_age,
            lockout_threshold=lockout_thresh,
            dictionary_check_enabled=dict_enabled,
            min_char_classes=min_class,
            evidence_summary={
                "source": "/etc/security/pwquality.conf + /etc/login.defs + pam_faillock",
                "host": target.hostname,
                "pwquality_raw": pwquality_raw[:500],
                "login_defs_raw": login_defs_raw[:200],
                "faillock_raw": faillock_raw[:200],
            },
            confidence_score=80 if pwq and defs else 30,
            collection_error=None if pwq and defs else "Password policy evidence incomplete",
        )
    ]
