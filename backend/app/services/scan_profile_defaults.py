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
