"""Account lifecycle detection.

Pure functions first (no DB, no clock), then a thin persistence wrapper.
Mirrors the compute_activity_status / recompute_all_activity split.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import fnmatch
from typing import Any

from app.models.enums import AuthSource, EventRisk, Platform, PrincipalType

# An account is identified within one asset by name + auth source.
AccountKey = tuple[str, AuthSource]

_HIGH_VALUE_CRITICALITY = {"high", "crit"}
_HIGH_VALUE_ENVIRONMENT = {"prod"}


@dataclass(frozen=True)
class LifecycleDiff:
    created: set[AccountKey] = field(default_factory=set)
    disappeared: set[AccountKey] = field(default_factory=set)
    reappeared: set[AccountKey] = field(default_factory=set)
    renamed: list[tuple[AccountKey, AccountKey]] = field(default_factory=list)


def diff_accounts(
    observed: dict[AccountKey, str | None],
    known: dict[AccountKey, str | None],
    previously_gone: set[AccountKey],
    *,
    detect_renames: bool = False,
) -> LifecycleDiff:
    """Compare an observed account set against what was known for one asset.

    ``observed`` and ``known`` map account key -> native_id (or None).
    ``previously_gone`` is the set of keys already marked disappeared, so a
    returning account is reported as reappeared rather than created again.

    A rename consumes exactly one created and one disappeared entry, replacing
    a misleading delete+create pair with a single accurate event.
    """
    created = set(observed) - set(known)
    disappeared = (set(known) - set(observed)) - previously_gone
    reappeared = set(observed) & previously_gone
    renamed: list[tuple[AccountKey, AccountKey]] = []

    if detect_renames:
        gone_by_native_id: dict[str, AccountKey] = {}
        for key in disappeared:
            native_id = known.get(key)
            if native_id:
                gone_by_native_id.setdefault(native_id, key)

        for new_key in sorted(created):
            native_id = observed.get(new_key)
            if native_id and native_id in gone_by_native_id:
                old_key = gone_by_native_id.pop(native_id)
                renamed.append((old_key, new_key))
                created.discard(new_key)
                disappeared.discard(old_key)

    return LifecycleDiff(
        created=created, disappeared=disappeared, reappeared=reappeared, renamed=renamed
    )


def event_risk(
    is_privileged: bool,
    criticality: str | None,
    environment: str | None,
) -> EventRisk:
    """Rank an event by privilege against asset value.

    Assets with no criticality or environment fall to the non-high-value
    branch, which under-reports risk. Asset classification hygiene is a
    prerequisite for trustworthy severity.
    """
    high_value = (
        (criticality or "").lower() in _HIGH_VALUE_CRITICALITY
        or (environment or "").lower() in _HIGH_VALUE_ENVIRONMENT
    )
    if is_privileged and high_value:
        return EventRisk.critical
    if is_privileged:
        return EventRisk.high
    if high_value:
        return EventRisk.medium
    return EventRisk.low


def rule_matches(
    rule: Any,
    *,
    account_name: str,
    principal_type: PrincipalType,
    platform: Platform,
    asset_id: str,
    asset_tags: dict,
    now: datetime,
) -> bool:
    """Whether an approved expected-account rule covers this account.

    Uses fnmatch globs, never regex: user-supplied regex evaluated against
    every account name on every scan is a ReDoS vector.
    """
    if not rule.active:
        return False
    if rule.expires_at is not None and rule.expires_at <= now:
        return False
    if not fnmatch.fnmatchcase(account_name, rule.account_name_glob):
        return False

    allowed_types = rule.match_principal_types
    if allowed_types and principal_type.value not in allowed_types:
        return False

    target = rule.target or {}
    scope = rule.scope
    if scope == "global":
        return True
    if scope == "platform":
        return target.get("platform") == platform.value
    if scope == "asset":
        return str(target.get("asset_id")) == str(asset_id)
    if scope == "asset_group":
        return str(asset_id) in {str(item) for item in target.get("asset_ids", [])}
    if scope == "tag":
        return (asset_tags or {}).get(target.get("key")) == target.get("value")
    return False
