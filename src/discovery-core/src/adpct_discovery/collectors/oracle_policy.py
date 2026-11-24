"""Oracle password resource profiles with explicit DEFAULT resolution."""
from adpct_discovery.contracts import NormalizedPasswordPolicy


def effective_resource(profiles, profile, resource):
    """Resolve an inherited value without changing its raw evidence."""
    value = profiles.get(profile, {}).get(resource)
    if str(value).strip().upper() == "DEFAULT" and profile != "DEFAULT":
        value = profiles.get("DEFAULT", {}).get(resource)
    return value


def password_policies(profiles, target):
    policies=[]
    for name, values in profiles.items():
        def effective(key):
            return effective_resource(profiles, name, key)
        def integer(key, multiplier=1):
            value = effective(key)
            if key in {"PASSWORD_LIFE_TIME", "FAILED_LOGIN_ATTEMPTS"} and str(value).strip().upper() == "UNLIMITED":
                return 0
            try: return int(float(value)*multiplier)
            except (ValueError,TypeError,OverflowError): return None
        verify=effective("PASSWORD_VERIFY_FUNCTION")
        policies.append(NormalizedPasswordPolicy(
            policy_source="database_native",policy_scope="database",policy_name=name,
            applies_to={"profile":name,"instance":target.instance},
            max_password_age_days=integer("PASSWORD_LIFE_TIME"),
            password_history_count=integer("PASSWORD_REUSE_MAX"),
            complexity_enabled=None if verify is None else str(verify).upper() != "NULL",
            lockout_threshold=integer("FAILED_LOGIN_ATTEMPTS"),
            lockout_duration_minutes=integer("PASSWORD_LOCK_TIME",1440),
            evidence_summary={"resources":values,"instance":target.instance},
            confidence_score=90))
    return policies
