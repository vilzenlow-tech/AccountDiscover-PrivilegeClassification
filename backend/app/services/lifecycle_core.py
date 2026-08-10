"""Pure account-lifecycle comparison, risk, and rule matching."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from app.models.enums import (
    AuthSource,
    EventRisk,
    Platform,
    PrincipalType,
)

AccountKey = tuple[str, AuthSource]

_HIGH_VALUE_CRITICALITY = {"high", "crit", "critical"}
_HIGH_VALUE_ENVIRONMENT = {"prod", "production"}


@dataclass(frozen=True)
class LifecycleDiff:
    created: set[AccountKey] = field(default_factory=set)
    disappeared: set[AccountKey] = field(default_factory=set)
    reappeared: set[AccountKey] = field(default_factory=set)
    renamed: list[tuple[AccountKey, AccountKey]] = field(default_factory=list)
    replaced: set[AccountKey] = field(default_factory=set)


def _key_order(key: AccountKey) -> tuple[str, str]:
    return key[0], key[1].value


def diff_accounts(
    observed: dict[AccountKey, str | None],
    known: dict[AccountKey, str | None],
    previously_gone: set[AccountKey],
    *,
    detect_renames: bool = False,
) -> LifecycleDiff:
    """Return lifecycle transitions, including stable-ID replacement."""
    created = set(observed) - set(known)
    disappeared = (set(known) - set(observed)) - previously_gone
    reappeared = set(observed) & previously_gone
    replaced = {
        key
        for key in set(observed) & set(known)
        if observed[key] is not None and known[key] is not None and observed[key] != known[key]
    }
    reappeared -= replaced
    renamed: list[tuple[AccountKey, AccountKey]] = []

    if detect_renames:
        gone_by_native_id: dict[str, AccountKey] = {}
        for key in sorted(disappeared, key=_key_order):
            native_id = known.get(key)
            if native_id:
                gone_by_native_id.setdefault(native_id, key)

        for new_key in sorted(created, key=_key_order):
            native_id = observed.get(new_key)
            if native_id and native_id in gone_by_native_id:
                old_key = gone_by_native_id.pop(native_id)
                renamed.append((old_key, new_key))
                created.discard(new_key)
                disappeared.discard(old_key)

    return LifecycleDiff(
        created=created,
        disappeared=disappeared,
        reappeared=reappeared,
        renamed=renamed,
        replaced=replaced,
    )


def event_risk(
    is_privileged: bool,
    criticality: str | None,
    environment: str | None,
) -> EventRisk:
    high_value = (criticality or "").casefold() in _HIGH_VALUE_CRITICALITY or (
        environment or ""
    ).casefold() in _HIGH_VALUE_ENVIRONMENT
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
    asset_tags: dict[str, Any],
    now: datetime,
) -> bool:
    """Match an expected-account rule without evaluating user regex."""
    if not rule.active or (rule.expires_at is not None and rule.expires_at <= now):
        return False
    if not fnmatch.fnmatchcase(account_name, rule.account_name_glob):
        return False
    if rule.match_principal_types and principal_type.value not in rule.match_principal_types:
        return False

    target = rule.target or {}
    if rule.scope == "global":
        return True
    if rule.scope == "platform":
        return target.get("platform") == platform.value
    if rule.scope == "asset":
        return str(target.get("asset_id")) == str(asset_id)
    if rule.scope == "asset_group":
        return str(asset_id) in {str(item) for item in target.get("asset_ids", [])}
    if rule.scope == "tag":
        actual = (asset_tags or {}).get(target.get("key"))
        accepted = actual if isinstance(actual, (set, frozenset, list, tuple)) else [actual]
        return str(target.get("value")) in {str(item) for item in accepted if item is not None}
    return False
