"""Canonical scan-profile definitions shared by every seeding path."""

ACCOUNT_ENUMERATION_PROBES = (
    "getent_passwd",
    "lsuser",
    "passwd",
    "get_localusers",
    "get_localgroups_members",
    "services_runas",
    "scheduled_tasks_runas",
    "dba_users",
    "server_principals",
    "databases",
    "db_users_roles",
    "mysql_users",
    "pg_roles",
    "usersInfo",
    "acl_list",
)

# Probe keys renamed to the shared live collectors' vocabulary. Selections saved
# before the rename are read through this alias; nothing is migrated in place.
LEGACY_PROBE_KEY_ALIASES = {
    # "server_logins" meant the MSSQL account list. That list now also covers
    # every database's users, so the old key expands to all three probes.
    "server_logins": ("server_principals", "databases", "db_users_roles"),
    "list_users": ("usersInfo",),
}


def canonical_probe_keys(keys) -> list[str]:
    """Replace legacy probe keys with current names, keeping order, without duplicates."""
    canonical: list[str] = []
    for key in keys:
        for name in LEGACY_PROBE_KEY_ALIASES.get(key, (key,)):
            if name not in canonical:
                canonical.append(name)
    return canonical


def canonical_probe_selection(probe_selection):
    """Return a well-formed selection with current probe names.

    Anything malformed is returned unchanged so validation still rejects it.
    """
    if not isinstance(probe_selection, dict):
        return probe_selection
    probes = probe_selection.get("probes")
    if not isinstance(probes, list) or not all(isinstance(probe, str) for probe in probes):
        return probe_selection
    return {**probe_selection, "probes": canonical_probe_keys(probes)}

FULL_SCAN_PROFILE = {
    "name": "Full Scan",
    "description": "All enabled assets across all platforms",
    "platforms": [],
    "mode": "safe",
}

ACCOUNT_INVENTORY_PROFILE = {
    "name": "Account Inventory",
    "description": (
        "Account enumeration only — cheap enough to run hourly for fast "
        "new-account detection"
    ),
    "platforms": [],
    "mode": "safe",
    "probe_selection": {"probes": list(ACCOUNT_ENUMERATION_PROBES)},
}

CANONICAL_DETECTION_PROFILES = (
    FULL_SCAN_PROFILE,
    ACCOUNT_INVENTORY_PROFILE,
)
