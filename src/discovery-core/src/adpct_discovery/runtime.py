"""Public live collection boundary. Never imports the backend or mock mode."""
from datetime import UTC, datetime
from importlib import import_module
from time import monotonic
from .contracts import Credential, Target
from .enums import Platform
from .serialization import serialize_result

DATABASES = {"oracle_db": ("oracle_db", "OracleDBCollector"), "mysql": ("mysql", "MySQLCollector"),
             "mongodb": ("mongodb", "MongoCollector"), "mssql": ("mssql", "MSSQLCollector"),
             "postgresql": ("postgresql", "PostgreSQLCollector"), "redis": ("redis_db", "RedisCollector")}
LINUX = {"rhel", "centos", "ubuntu", "sles"}
LEGACY = {"solaris": "SolarisCollector", "aix": "AIXCollector", "hpux": "HPUXCollector"}
REQUIRED = {"oracle_db": {"dba_users", "dba_sys_privs", "dba_role_privs", "dba_tab_privs", "dba_profiles"},
            "mysql": {"mysql_users", "mysql_grants"}, "mongodb": {"usersInfo"},
            "mssql": {"server_principals", "databases", "db_users_roles"},
            "postgresql": {"pg_roles", "pg_auth_members"}, "redis": {"acl_list", "acl_whoami", "info_server"},
            "solaris": {"getent_passwd", "user_attr", "auth_attr", "prof_attr", "shadow_status"},
            "aix": {"lsuser", "lsgroup", "password_aging"}, "hpux": {"passwd", "group", "logins", "sudoers", "trusted_system"}}
for _platform in LINUX:
    REQUIRED[_platform] = {"getent_passwd", "getent_group", "shadow_status", "sudoers", "lastlog"}


def collector_for(platform):
    if platform in DATABASES:
        module, cls = DATABASES[platform]
    elif platform in LINUX:
        module, cls = "_linux_ssh", "LinuxSSHCollector"
    else:
        module, cls = platform, LEGACY[platform]
    collector = getattr(import_module("adpct_discovery.collectors." + module), cls)()
    collector.platform = Platform(platform)
    return collector


def collect_target(target: dict, credential: dict | None, options: dict | None = None) -> dict:
    started = monotonic()
    platform = target.get("platform", "")
    mode = target.get("execution_mode", "database" if platform in DATABASES else "ssh")
    settings = {**(target.get("options") or {}), **(options or {}), "execution_mode": mode}
    result = {k: target.get(k) for k in ("asset_id", "hostname", "ip_address", "platform", "instance", "port")}
    result.update(schema_version=2, collector_version="0.1.0", execution_mode=mode, status="failed", accounts_discovered=0,
                  accounts=[], probes=[], password_policies=[], warnings=[], coverage={}, error_code=None,
                  # Lifecycle may mark an account removed only when both are a
                  # literal True: the plan ran every account probe, and they
                  # all exited 0 and parsed fully.
                  account_enumeration_complete=False, full_enumeration=False,
                  scanned_at=datetime.now(UTC).isoformat())
    try:
        if platform not in DATABASES and platform not in LINUX and platform not in LEGACY:
            raise ValueError("unsupported_platform")
        if mode == "local" and platform in LEGACY: raise ValueError("runtime_not_certified")
        if (platform in DATABASES and mode != "database") or (platform not in DATABASES and mode not in {"local", "ssh"}):
            raise ValueError("unsupported_execution_mode")
        if not target.get("asset_id") or not target.get("hostname"): raise ValueError("invalid_target")
        if target.get("port") is not None and (type(target["port"]) is not int or not 1 <= target["port"] <= 65535):
            raise ValueError("invalid_port")
        if mode != "local" and not credential: raise ValueError("credential_required")
        if mode == "ssh" and not settings.get("ssh_host_fingerprint"): raise ValueError("ssh_host_key_required")
        spec = Target(**{k: target.get(k) for k in ("asset_id", "hostname", "ip_address", "instance", "port")}, platform=Platform(platform), options=settings)
        if mode == "local":
            from .transports.local_unix import validate_local_target
            validate_local_target(spec)
        cred = Credential(username=credential.get("username", ""), auth_method=credential.get("auth_method", "password"), secret=credential.get("secret"), extra=credential.get("extra") or {}) if credential else None
        collector = collector_for(platform)
        collected = collector.collect_live(spec, cred)
        safe = serialize_result(collected, (credential.get("secret"),) if credential else ())
        result.update({k: safe[k] for k in ("accounts", "probes", "password_policies", "warnings", "account_enumeration_complete")})
        planned = getattr(collector, "enumeration_planned", None)
        result["full_enumeration"] = bool(planned) and planned(spec) is True
        good = {p["probe_key"] for p in result["probes"] if p.get("exit_code") == 0}
        failed_probes = any(p.get("exit_code") != 0 for p in result["probes"])
        required = REQUIRED[platform]
        if settings.get("scan_type") == "basic_discovery" and platform in LINUX: required = {"getent_passwd", "getent_group"}
        missing = required - good
        coverage = {"accounts": "complete" if not missing else "partial", "entitlements": "complete" if not missing else "partial"}
        # Unclassified warnings and failed supplemental probes must never authorize
        # replacing previously observed grants with an incomplete empty set.
        if result["warnings"] or failed_probes: coverage["entitlements"] = "partial"
        if settings.get("scan_type") == "basic_discovery" and platform in LINUX:
            coverage["entitlements"] = "not_applicable"
        if settings.get("collect_password_policy"):
            coverage["password_policies"] = "complete" if result["password_policies"] and not any(p.get("collection_error") for p in result["password_policies"]) else "unavailable"
        else: coverage["password_policies"] = "not_applicable"
        if missing: result["warnings"].append("Required probes unavailable: " + ", ".join(sorted(missing)))
        result["coverage"] = coverage
        result["accounts_discovered"] = len(result["accounts"])
        result["status"] = "partial_success" if missing or result["warnings"] or failed_probes or "unavailable" in coverage.values() else "success"
        if not result["accounts"] and missing: result["status"] = "failed"
    except ValueError as exc:
        code = str(exc)
        result["error_code"] = code if code in {"unsupported_platform", "runtime_not_certified", "unsupported_execution_mode", "invalid_target", "invalid_port", "credential_required", "ssh_host_key_required", "nonlocal_target", "distro_mismatch", "local_runtime_unavailable"} else "invalid_configuration"
    except (ImportError, ModuleNotFoundError): result["error_code"] = "driver_unavailable"
    except Exception:
        result["error_code"] = "collection_failed"
        result["warnings"].append("Live collection failed; verify connectivity, driver configuration and read privileges.")
    result["duration_ms"] = int((monotonic() - started) * 1000)
    return result
