"""Report scanners this particular installation can actually run."""
from __future__ import annotations

import importlib
import platform

DATABASE_DRIVERS = {
    "oracle_db": "oracledb", "mysql": "pymysql", "mongodb": "pymongo",
    "mssql": "pymssql", "postgresql": "psycopg", "redis": "redis",
}
UNIX_PLATFORMS = ("rhel", "centos", "ubuntu", "sles", "solaris", "aix", "hpux")
SCAN_TYPES = ["credentialed_discovery", "privileged_accounts", "password_policy", "full_discovery"]


def available_module(name: str) -> bool:
    try:
        importlib.import_module(name)
        return True
    except Exception:
        # Installed drivers can still fail while loading native dependencies.
        # Keep heartbeat working and never expose loader exception text.
        return False


def local_platform() -> str | None:
    if platform.system() != "Linux":
        return None
    try:
        distro = platform.freedesktop_os_release().get("ID", "").lower()
    except OSError:
        return None
    return {"rhel": "rhel", "centos": "centos", "rocky": "centos", "almalinux": "centos",
            "ubuntu": "ubuntu", "sles": "sles", "sles_sap": "sles"}.get(distro)


def capabilities() -> list[dict]:
    core = available_module("adpct_discovery.runtime")
    result = []
    for name, driver in DATABASE_DRIVERS.items():
        ready = core and available_module(driver)
        result.append({"platform": name, "modes": ["database"], "scan_types": SCAN_TYPES,
                       "available": ready,
                       "reason": None if ready else f"Install discovery core and {driver} driver"})
    for name in UNIX_PLATFORMS:
        modes = []
        if core and local_platform() == name:
            modes.append("local")
        if core and available_module("paramiko"):
            modes.append("ssh")
        result.append({"platform": name, "modes": modes,
                       "scan_types": ["basic_discovery", *SCAN_TYPES],
                       "available": bool(modes),
                       "reason": None if modes else "Install discovery core and SSH module; native local support requires a compatible host"})
    ready = available_module("winrm")
    result.append({"platform": "windows", "modes": ["winrm"], "scan_types": SCAN_TYPES,
                   "available": ready, "reason": None if ready else "Install Windows module (pywinrm)"})
    return result


def validate_target(target: dict, scan_type: str) -> None:
    if not isinstance(target, dict) or not target.get("asset_id"):
        raise ValueError("A bound asset is required")
    cap = next((item for item in capabilities() if item["platform"] == target.get("platform")), None)
    if not cap or not cap["available"]:
        raise ValueError("Scanner or driver is unavailable")
    if target.get("execution_mode") not in cap["modes"]:
        raise ValueError("Execution mode is unavailable on this agent")
    if scan_type not in cap["scan_types"]:
        raise ValueError("Scan type is unavailable on this agent")
    if target.get("execution_mode") == "local" and local_platform() != target.get("platform"):
        raise ValueError("Local platform does not match this agent host")
