"""Narrow-but-complete account scans may retire accounts; unknown ones may not.

The guard exists because a false 'account deleted' is a fire drill. Relaxing it
from 'no narrowing at all' to 'the account probes definitely ran' keeps that
protection while allowing a cheap hourly inventory scan to be useful.
"""
from datetime import UTC, datetime

import pytest

from app.collectors.base import CollectionResult, ProbeResult
from app.models.account import Account
from app.models.asset import Asset
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    Platform,
    PrincipalType,
    PrivilegeClass,
)
from app.models.job import DiscoveryJob, DiscoveryJobTarget, ScanProfile
from app.services import scan_service
from app.services.lifecycle import (
    PriorState,
    collection_is_authoritative,
    enumeration_is_authoritative,
    record_lifecycle_events,
)

REQUIRED = ("getent_passwd",)
NOW = datetime(2026, 8, 12, tzinfo=UTC)


def test_no_probe_selection_is_authoritative():
    # A full scan runs everything.
    assert enumeration_is_authoritative(None, REQUIRED) is True


def test_empty_probe_selection_is_authoritative():
    assert enumeration_is_authoritative({}, REQUIRED) is True


@pytest.mark.parametrize(
    "probe_selection",
    [[], "", 0, False, ()],
    ids=["list", "string", "integer", "boolean", "tuple"],
)
def test_falsey_non_dict_probe_selection_is_not_authoritative(probe_selection):
    assert enumeration_is_authoritative(probe_selection, REQUIRED) is False


def test_selection_including_required_probe_is_authoritative():
    selection = {"probes": ["getent_passwd", "sudoers"]}
    assert enumeration_is_authoritative(selection, REQUIRED) is True


def test_selection_missing_required_probe_is_not_authoritative():
    selection = {"probes": ["sudoers", "lastlog"]}
    assert enumeration_is_authoritative(selection, REQUIRED) is False


def test_collector_with_no_declared_probes_is_never_authoritative_when_narrowed():
    # Unknown platform + narrowing => refuse to retire accounts.
    assert enumeration_is_authoritative({"probes": ["anything"]}, ()) is False


def test_collector_with_no_declared_probes_is_authoritative_when_not_narrowed():
    assert enumeration_is_authoritative(None, ()) is True


def test_all_required_probes_must_be_present_not_just_one():
    required = ("getent_passwd", "getent_group")
    assert enumeration_is_authoritative({"probes": ["getent_passwd"]}, required) is False
    assert (
        enumeration_is_authoritative(
            {"probes": ["getent_passwd", "getent_group"]}, required
        )
        is True
    )


def test_unexpected_selection_shape_is_not_authoritative():
    # Fail closed on anything we do not understand.
    assert enumeration_is_authoritative({"unexpected": True}, REQUIRED) is False


def _probe_result(key: str, *, exit_code: int | None = 0) -> ProbeResult:
    return ProbeResult(
        probe_key=key,
        command=key,
        exit_code=exit_code,
        stderr_excerpt=None,
        output={},
        duration_ms=1,
        collected_at=NOW,
    )


def test_authority_requires_every_required_probe_to_have_succeeded():
    selection = {"probes": ["getent_passwd", "getent_group"]}

    assert collection_is_authoritative(
        selection,
        ("getent_passwd", "getent_group"),
        [_probe_result("getent_passwd"), _probe_result("getent_group", exit_code=1)],
        account_enumeration_complete=True,
    ) is False


def test_authority_requires_explicit_collector_completeness():
    assert collection_is_authoritative(
        {"probes": ["getent_passwd"]},
        REQUIRED,
        [_probe_result("getent_passwd")],
        account_enumeration_complete=False,
    ) is False


def test_successful_required_probe_and_explicit_completeness_are_authoritative():
    assert collection_is_authoritative(
        {"probes": ["getent_passwd"]},
        REQUIRED,
        [_probe_result("getent_passwd")],
        account_enumeration_complete=True,
    ) is True


@pytest.mark.parametrize(
    ("selected_probes", "required_probes"),
    [
        ([123], ("123",)),
        (["getent_passwd", None], REQUIRED),
        (["getent_passwd", {"name": "sudoers"}], REQUIRED),
    ],
    ids=["coercible-integer", "null-element", "object-element"],
)
def test_malformed_probe_list_elements_are_not_authoritative(
    selected_probes,
    required_probes,
):
    assert (
        enumeration_is_authoritative(
            {"probes": selected_probes},
            required_probes,
        )
        is False
    )


def _account(asset: Asset, name: str) -> Account:
    return Account(
        asset=asset,
        platform=asset.platform,
        source_type="unix_local",
        account_name=name,
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        discovered_at=NOW,
        lifecycle_state="present",
    )


def _record_narrowed_disappearance(
    db_session,
    *,
    enumeration_authoritative: bool,
    account_enumeration_complete: bool = True,
):
    asset = Asset(hostname="probe-authority", platform=Platform.rhel)
    gone = _account(asset, "gone")
    seen = _account(asset, "seen")
    db_session.add_all([asset, gone, seen])
    db_session.flush()
    prior = PriorState(
        known={
            ("gone", AuthSource.local): None,
            ("seen", AuthSource.local): None,
        },
        previously_gone=set(),
    )
    counts = record_lifecycle_events(
        db_session,
        asset=asset,
        accounts=[seen],
        prior=prior,
        job_id=None,
        job_target_id=None,
        collection_mode="live",
        probe_selection_active=True,
        enumeration_authoritative=enumeration_authoritative,
        account_enumeration_complete=account_enumeration_complete,
        is_first_scan=False,
        now=NOW,
    )
    return counts, gone


def test_narrowed_scan_missing_required_probe_cannot_retire_account(db_session):
    counts, gone = _record_narrowed_disappearance(
        db_session,
        enumeration_authoritative=False,
    )

    assert counts.get("disappeared", 0) == 0
    assert gone.lifecycle_state == "present"


def test_narrowed_scan_with_all_required_probes_can_retire_account(db_session):
    counts, gone = _record_narrowed_disappearance(
        db_session,
        enumeration_authoritative=True,
    )

    assert counts["disappeared"] == 1
    assert gone.lifecycle_state == "disappeared"


def test_collector_completeness_vetoes_authoritative_probe_selection(db_session):
    counts, gone = _record_narrowed_disappearance(
        db_session,
        enumeration_authoritative=True,
        account_enumeration_complete=False,
    )

    assert counts.get("disappeared", 0) == 0
    assert gone.lifecycle_state == "present"


@pytest.mark.parametrize(
    ("selected_probes", "expected_authoritative"),
    [
        (["getent_passwd", "sudoers"], True),
        (["sudoers"], False),
    ],
)
def test_scan_service_passes_probe_authority_to_lifecycle(
    db_session,
    monkeypatch,
    selected_probes,
    expected_authoritative,
):
    profile = ScanProfile(
        name=f"authority-{expected_authoritative}",
        probe_selection={"probes": selected_probes},
    )
    asset = Asset(hostname="scan-authority", platform=Platform.rhel)
    job = DiscoveryJob(
        scope_description="one",
        scope={"credential_mode": "none"},
        profile_id=profile.id,
    )
    db_session.add_all([profile, asset])
    db_session.flush()
    job.profile_id = profile.id
    db_session.add(job)
    db_session.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.commit()

    class SuccessfulCollector:
        probes = ("getent_passwd", "sudoers")
        account_enumeration_probes = REQUIRED

        def collect(self, target, credential):
            return CollectionResult(
                platform=Platform.rhel,
                probes=[_probe_result("getent_passwd")],
                accounts=[],
                account_enumeration_complete=True,
            )

    lifecycle_kwargs = {}

    def capture_lifecycle_call(*args, **kwargs):
        lifecycle_kwargs.update(kwargs)
        return {}

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: SuccessfulCollector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda db, asset: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})
    monkeypatch.setattr(scan_service, "_persist_raw", lambda *args, **kwargs: [])
    monkeypatch.setattr(scan_service, "_upsert_accounts", lambda *args, **kwargs: ([], []))
    monkeypatch.setattr(scan_service, "_evaluate_and_write_findings", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        scan_service,
        "_generate_password_never_expires_findings",
        lambda *args, **kwargs: 0,
    )
    monkeypatch.setattr(scan_service, "record_lifecycle_events", capture_lifecycle_call)

    scan_service.run_target(db_session, target.id)

    assert lifecycle_kwargs["enumeration_authoritative"] is expected_authoritative


def test_run_target_passes_selection_before_collector_execution(db_session, monkeypatch):
    profile = ScanProfile(
        name="account-only-execution",
        probe_selection={"probes": ["getent_passwd"]},
    )
    asset = Asset(hostname="selected-execution", platform=Platform.rhel)
    job = DiscoveryJob(
        scope_description="one",
        scope={"credential_mode": "none"},
    )
    db_session.add_all([profile, asset, job])
    db_session.flush()
    job.profile_id = profile.id
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.commit()

    invoked: list[str] = []

    class SelectionAwareCollector:
        probes = ("getent_passwd", "sudoers")
        account_enumeration_probes = REQUIRED

        def collect(self, collector_target, credential):
            for key in self.probes:
                if collector_target.wants_probe(key):
                    invoked.append(key)
            return CollectionResult(
                platform=Platform.rhel,
                probes=[_probe_result(key) for key in invoked],
                accounts=[],
                account_enumeration_complete=True,
            )

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: SelectionAwareCollector())
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})
    monkeypatch.setattr(scan_service, "_persist_raw", lambda *args, **kwargs: [])
    monkeypatch.setattr(scan_service, "_upsert_accounts", lambda *args, **kwargs: ([], []))
    monkeypatch.setattr(scan_service, "_evaluate_and_write_findings", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan_service, "_generate_password_never_expires_findings", lambda *args, **kwargs: 0)
    monkeypatch.setattr(scan_service, "record_lifecycle_events", lambda *args, **kwargs: {})

    scan_service.run_target(db_session, target.id)

    assert invoked == ["getent_passwd"]


@pytest.mark.parametrize("malformed", [[], "", 0, False], ids=["list", "string", "zero", "false"])
def test_run_target_rejects_falsey_malformed_selection_before_collection(
    db_session,
    monkeypatch,
    malformed,
):
    profile = ScanProfile(name=f"malformed-{type(malformed).__name__}")
    asset = Asset(hostname=f"malformed-{type(malformed).__name__}", platform=Platform.rhel)
    job = DiscoveryJob(scope_description="one", scope={"credential_mode": "none"})
    db_session.add_all([profile, asset, job])
    db_session.flush()
    profile.probe_selection = malformed
    job.profile_id = profile.id
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.commit()

    invoked = False

    class CollectorThatMustNotRun:
        probes = ("getent_passwd",)
        account_enumeration_probes = REQUIRED

        def collect(self, collector_target, credential):
            nonlocal invoked
            invoked = True
            raise AssertionError("collector must not run")

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: CollectorThatMustNotRun())
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})

    scan_service.run_target(db_session, target.id)
    db_session.refresh(target)

    assert invoked is False
    assert target.status.value == "failed"
    assert "probe selection" in (target.error_detail or "").lower()
