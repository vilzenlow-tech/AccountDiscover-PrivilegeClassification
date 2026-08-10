from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.models.enums import EventRisk, Platform, PrincipalType
from app.services.lifecycle import event_risk, rule_matches

NOW = datetime(2026, 8, 8, tzinfo=UTC)


# ── event_risk ────────────────────────────────────────────────────────────────

def test_privileged_on_critical_asset_is_critical():
    assert event_risk(True, "crit", "dev") == EventRisk.critical


def test_privileged_in_prod_is_critical():
    assert event_risk(True, "low", "prod") == EventRisk.critical


def test_privileged_elsewhere_is_high():
    assert event_risk(True, "low", "dev") == EventRisk.high


def test_normal_on_high_value_asset_is_medium():
    assert event_risk(False, "high", "dev") == EventRisk.medium


def test_normal_elsewhere_is_low():
    assert event_risk(False, "low", "dev") == EventRisk.low


def test_unclassified_asset_falls_to_non_high_value_branch():
    assert event_risk(True, None, None) == EventRisk.high
    assert event_risk(False, None, None) == EventRisk.low


# ── rule_matches ──────────────────────────────────────────────────────────────

@dataclass
class FakeRule:
    account_name_glob: str = "svc_*"
    scope: str = "global"
    target: dict = None
    match_principal_types: list | None = None
    active: bool = True
    expires_at: datetime | None = None

    def __post_init__(self):
        if self.target is None:
            self.target = {}


def _match(rule, **kw):
    params = dict(
        account_name="svc_backup",
        principal_type=PrincipalType.service,
        platform=Platform.windows,
        asset_id="11111111-1111-1111-1111-111111111111",
        asset_tags={},
        now=NOW,
    )
    params.update(kw)
    return rule_matches(rule, **params)


def test_glob_matches_prefix_pattern():
    assert _match(FakeRule(account_name_glob="svc_*")) is True


def test_glob_is_case_sensitive_and_does_not_match_other_names():
    assert _match(FakeRule(account_name_glob="app_*")) is False


def test_inactive_rule_never_matches():
    assert _match(FakeRule(active=False)) is False


def test_expired_rule_never_matches():
    assert _match(FakeRule(expires_at=NOW - timedelta(days=1))) is False


def test_unexpired_rule_matches():
    assert _match(FakeRule(expires_at=NOW + timedelta(days=1))) is True


def test_principal_type_narrowing_excludes_other_types():
    rule = FakeRule(match_principal_types=["service"])
    assert _match(rule, principal_type=PrincipalType.human) is False
    assert _match(rule, principal_type=PrincipalType.service) is True


def test_platform_scope_requires_matching_platform():
    rule = FakeRule(scope="platform", target={"platform": "windows"})
    assert _match(rule, platform=Platform.windows) is True
    assert _match(rule, platform=Platform.rhel) is False


def test_asset_scope_requires_matching_asset_id():
    aid = "22222222-2222-2222-2222-222222222222"
    rule = FakeRule(scope="asset", target={"asset_id": aid})
    assert _match(rule, asset_id=aid) is True
    assert _match(rule, asset_id="33333333-3333-3333-3333-333333333333") is False


def test_tag_scope_requires_matching_tag():
    rule = FakeRule(scope="tag", target={"key": "env", "value": "lab"})
    assert _match(rule, asset_tags={"env": "lab"}) is True
    assert _match(rule, asset_tags={"env": "prod"}) is False


def test_regex_metacharacters_are_treated_literally_by_glob():
    assert _match(FakeRule(account_name_glob=".*")) is False


def test_unknown_scope_does_not_match():
    assert _match(FakeRule(scope="nonsense")) is False
