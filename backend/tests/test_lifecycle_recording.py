"""Guard behaviour for lifecycle recording and scan-path integration."""
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy.dialects import postgresql

from app.collectors.base import CollectionResult
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    EventDisposition,
    EventRisk,
    JobStatus,
    LifecycleEventType,
    Platform,
    PrincipalType,
    PrivilegeClass,
)
from app.services.lifecycle import PriorState, load_prior_account_state, record_lifecycle_events

NOW = datetime(2026, 8, 8, tzinfo=UTC)


class FakeAsset:
    id = "11111111-1111-1111-1111-111111111111"
    hostname = "host1"
    platform = Platform.windows
    criticality = "crit"
    environment = "prod"
    tags: dict = {}


class FakeAccount:
    def __init__(self, name, privileged=False, native_id=None):
        self.id = None
        self.account_name = name
        self.auth_source = AuthSource.local
        self.native_id = native_id
        self.principal_type = PrincipalType.human
        self.enabled_status = EnabledStatus.enabled
        self.privilege_classification = (
            PrivilegeClass.full_admin if privileged else PrivilegeClass.non_privileged
        )
        self.lifecycle_state = "present"


def _record(db_session, **overrides):
    params = dict(
        asset=FakeAsset(),
        accounts=[FakeAccount("alice")],
        prior=PriorState(known={}, previously_gone=set()),
        job_id=None,
        job_target_id=None,
        collection_mode="live",
        probe_selection_active=False,
        is_first_scan=False,
        now=NOW,
    )
    params.update(overrides)
    return record_lifecycle_events(db_session, **params)


def test_first_scan_records_baseline_not_created(db_session):
    counts = _record(db_session, is_first_scan=True)

    assert counts["baseline"] == 1
    assert counts.get("created", 0) == 0


def test_baseline_events_are_not_actionable(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    _record(db_session, is_first_scan=True)

    ev = db_session.query(AccountLifecycleEvent).one()
    assert ev.event_type == LifecycleEventType.baseline
    assert ev.disposition == EventDisposition.not_applicable


def test_new_account_on_later_scan_is_created_and_pending(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    counts = _record(db_session)

    assert counts["created"] == 1
    assert db_session.query(AccountLifecycleEvent).one().disposition == EventDisposition.pending


def test_guard_empty_observed_records_nothing(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    counts = _record(db_session, accounts=[])

    assert counts == {}
    assert db_session.query(AccountLifecycleEvent).count() == 0


def test_guard_narrowed_profile_suppresses_disappearance_but_keeps_creations(db_session):
    prior = PriorState(known={("gone", AuthSource.local): None}, previously_gone=set())

    counts = _record(db_session, prior=prior, probe_selection_active=True)

    assert counts["created"] == 1
    assert counts.get("disappeared", 0) == 0


def test_full_profile_does_record_disappearance(db_session):
    from app.models.account import Account

    gone = Account(
        asset_id=FakeAsset.id,
        platform=Platform.windows,
        source_type="windows_local",
        account_name="gone",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        discovered_at=NOW,
    )
    db_session.add(gone)
    db_session.flush()

    prior = PriorState(known={("gone", AuthSource.local): None}, previously_gone=set())
    counts = _record(db_session, prior=prior)

    assert counts["disappeared"] == 1
    assert gone.lifecycle_state == "disappeared"


def test_disappearance_of_unknown_row_is_skipped_not_crashed(db_session):
    prior = PriorState(known={("phantom", AuthSource.local): None}, previously_gone=set())

    counts = _record(db_session, prior=prior)

    assert counts.get("disappeared", 0) == 0


def test_privileged_event_on_prod_critical_asset_is_critical_risk(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    _record(db_session, accounts=[FakeAccount("root", privileged=True)])

    ev = db_session.query(AccountLifecycleEvent).one()
    assert ev.is_privileged_at_event is True
    assert ev.risk_at_event == EventRisk.critical


def test_asset_criticality_is_snapshotted(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    asset = FakeAsset()
    _record(db_session, asset=asset)
    asset.criticality = "low"
    asset.environment = "dev"

    ev = db_session.query(AccountLifecycleEvent).one()
    assert ev.asset_criticality_at_event == "crit"
    assert ev.asset_environment_at_event == "prod"


def test_mock_mode_is_tagged_on_the_event(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    _record(db_session, collection_mode="mock")

    assert db_session.query(AccountLifecycleEvent).one().collection_mode == "mock"


def test_reappeared_account_returns_to_present_state(db_session):
    account = FakeAccount("alice")
    account.lifecycle_state = "disappeared"
    prior = PriorState(
        known={("alice", AuthSource.local): None},
        previously_gone={("alice", AuthSource.local)},
    )

    counts = _record(db_session, accounts=[account], prior=prior)

    assert counts["reappeared"] == 1
    assert account.lifecycle_state == "present"


@pytest.mark.parametrize(
    ("platform", "probe_selection_active", "expected_renames"),
    [
        (Platform.windows, False, 1),
        (Platform.windows, True, 0),
        (Platform.rhel, False, 0),
    ],
)
def test_rename_detection_is_limited_to_full_windows_profiles(
    db_session, platform, probe_selection_active, expected_renames
):
    prior = PriorState(
        known={("old", AuthSource.local): "SID-1"}, previously_gone=set()
    )
    asset = FakeAsset()
    asset.platform = platform

    counts = _record(
        db_session,
        asset=asset,
        accounts=[FakeAccount("new", native_id="SID-1")],
        prior=prior,
        probe_selection_active=probe_selection_active,
    )

    assert counts.get("renamed", 0) == expected_renames


def test_rename_marks_old_row_gone_without_delayed_disappearance(db_session):
    from app.models.account import Account
    from app.models.account_lifecycle import AccountLifecycleEvent

    old = Account(
        asset_id=FakeAsset.id,
        platform=Platform.windows,
        source_type="windows_local",
        account_name="old",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        native_id="SID-1",
        discovered_at=NOW,
    )
    new = Account(
        asset_id=FakeAsset.id,
        platform=Platform.windows,
        source_type="windows_local",
        account_name="new",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        native_id="SID-1",
        discovered_at=NOW,
    )
    db_session.add_all([old, new])
    db_session.flush()

    prior = PriorState(known={("old", AuthSource.local): "SID-1"}, previously_gone=set())
    counts = _record(db_session, accounts=[new], prior=prior)

    assert counts == {"renamed": 1}
    assert old.lifecycle_state == "disappeared"
    assert new.lifecycle_state == "present"

    next_prior = load_prior_account_state(db_session, FakeAsset.id)
    counts = _record(db_session, accounts=[new], prior=next_prior)

    assert counts == {}
    assert db_session.query(AccountLifecycleEvent).count() == 1


def test_suppression_errors_fail_visible_as_pending(db_session, monkeypatch):
    from app.models.account_lifecycle import AccountLifecycleEvent

    monkeypatch.setattr("app.services.lifecycle._active_rules", lambda db: [object()])
    monkeypatch.setattr(
        "app.services.lifecycle.rule_matches",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("bad rule")),
    )

    _record(db_session)

    assert db_session.query(AccountLifecycleEvent).one().disposition == EventDisposition.pending


def test_rule_loading_errors_fail_visible_as_pending(db_session, monkeypatch):
    from app.models.account_lifecycle import AccountLifecycleEvent

    monkeypatch.setattr(
        "app.services.lifecycle._active_rules",
        lambda db: (_ for _ in ()).throw(RuntimeError("rules unavailable")),
    )

    _record(db_session)

    assert db_session.query(AccountLifecycleEvent).one().disposition == EventDisposition.pending


def test_repeated_recording_for_one_target_is_idempotent(db_session):
    from app.models.account import Account
    from app.models.account_lifecycle import AccountLifecycleEvent

    account = Account(
        asset_id=FakeAsset.id,
        platform=Platform.windows,
        source_type="windows_local",
        account_name="alice",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        discovered_at=NOW,
    )
    db_session.add(account)
    db_session.flush()
    target_id = uuid.uuid4()
    first = _record(db_session, accounts=[account], job_target_id=target_id)
    second = _record(
        db_session,
        accounts=[account],
        job_target_id=target_id,
        now=NOW.replace(microsecond=1),
    )

    assert first == {"created": 1}
    assert second == {}
    assert db_session.query(AccountLifecycleEvent).count() == 1


def test_prior_state_is_frozen_before_account_changes(db_session):
    from app.models.account import Account

    account = Account(
        asset_id=FakeAsset.id,
        platform=Platform.windows,
        source_type="windows_local",
        account_name="before",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        native_id="SID-before",
        lifecycle_state="disappeared",
        discovered_at=NOW,
    )
    db_session.add(account)
    db_session.flush()

    prior = load_prior_account_state(db_session, FakeAsset.id)
    account.account_name = "after"
    account.native_id = "SID-after"

    assert prior.known == {("before", AuthSource.local): "SID-before"}
    assert prior.previously_gone == {("before", AuthSource.local)}


def test_failed_collection_never_invokes_lifecycle_recording(db_session, monkeypatch):
    from app.models.asset import Asset
    from app.models.job import DiscoveryJob, DiscoveryJobTarget
    from app.services import scan_service

    asset = Asset(hostname="recording-failure", platform=Platform.windows)
    job = DiscoveryJob(scope_description="one", scope={"credential_mode": "asset"})
    db_session.add_all([asset, job])
    db_session.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.flush()
    target_id = target.id
    db_session.commit()
    calls = []

    class FailingCollector:
        def collect(self, target, credential):
            raise RuntimeError("collection failed")

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: FailingCollector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda db, asset: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})
    monkeypatch.setattr(scan_service, "record_lifecycle_events", lambda *args, **kwargs: calls.append(args))

    scan_service.run_target(db_session, target_id)

    assert calls == []
    assert db_session.get(DiscoveryJobTarget, target_id).status == JobStatus.failed


def test_successful_collection_records_only_after_target_is_success(db_session, monkeypatch):
    from app.models.asset import Asset
    from app.models.job import DiscoveryJob, DiscoveryJobTarget
    from app.services import scan_service

    asset = Asset(hostname="recording-success", platform=Platform.windows)
    job = DiscoveryJob(scope_description="one", scope={"credential_mode": "asset"})
    db_session.add_all([asset, job])
    db_session.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.flush()

    class SuccessfulCollector:
        def collect(self, target, credential):
            return CollectionResult(platform=Platform.windows, probes=[], accounts=[])

    def assert_success(db, **kwargs):
        assert db.get(DiscoveryJobTarget, target.id).status == JobStatus.success
        return {"baseline": 0}

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: SuccessfulCollector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda db, asset: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})
    monkeypatch.setattr(scan_service, "_persist_raw", lambda *args, **kwargs: [])
    monkeypatch.setattr(scan_service, "_upsert_accounts", lambda *args, **kwargs: ([], []))
    monkeypatch.setattr(scan_service, "_evaluate_and_write_findings", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        scan_service, "_generate_password_never_expires_findings", lambda *args, **kwargs: 0
    )
    monkeypatch.setattr(scan_service, "record_lifecycle_events", assert_success)

    scan_service.run_target(db_session, target.id)

    assert db_session.get(DiscoveryJobTarget, target.id).stats["lifecycle"] == {"baseline": 0}


def test_completed_target_is_claimed_once_and_not_recollected(db_session, monkeypatch):
    from app.models.asset import Asset
    from app.models.job import DiscoveryJob, DiscoveryJobTarget
    from app.services import scan_service

    asset = Asset(hostname="duplicate-delivery", platform=Platform.windows)
    job = DiscoveryJob(scope_description="one", scope={"credential_mode": "asset"})
    db_session.add_all([asset, job])
    db_session.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.flush()
    collection_calls = []
    recording_calls = []
    class SuccessfulCollector:
        def collect(self, target, credential):
            collection_calls.append(target.asset_id)
            return CollectionResult(platform=Platform.windows, probes=[], accounts=[])

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: SuccessfulCollector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda db, asset: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})
    monkeypatch.setattr(scan_service, "_persist_raw", lambda *args, **kwargs: [])
    monkeypatch.setattr(scan_service, "_upsert_accounts", lambda *args, **kwargs: ([], []))
    monkeypatch.setattr(scan_service, "_evaluate_and_write_findings", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        scan_service, "_generate_password_never_expires_findings", lambda *args, **kwargs: 0
    )
    monkeypatch.setattr(
        scan_service, "record_lifecycle_events", lambda *args, **kwargs: recording_calls.append(1) or {}
    )

    scan_service.run_target(db_session, target.id)
    scan_service.run_target(db_session, target.id)

    assert collection_calls == [str(asset.id)]
    assert recording_calls == [1]


def test_queued_retry_of_failed_target_is_claimed_again(db_session, monkeypatch):
    from app.models.asset import Asset
    from app.models.job import DiscoveryJob, DiscoveryJobTarget
    from app.services import scan_service

    asset = Asset(hostname="retry-delivery", platform=Platform.windows)
    job = DiscoveryJob(scope_description="one", scope={"credential_mode": "asset"})
    db_session.add_all([asset, job])
    db_session.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.commit()
    attempts = []
    recordings = []
    class RetryCollector:
        def collect(self, target, credential):
            attempts.append(1)
            if len(attempts) == 1:
                raise RuntimeError("first attempt failed")
            return CollectionResult(platform=Platform.windows, probes=[], accounts=[])

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: RetryCollector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda db, asset: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})
    monkeypatch.setattr(scan_service, "_persist_raw", lambda *args, **kwargs: [])
    monkeypatch.setattr(scan_service, "_upsert_accounts", lambda *args, **kwargs: ([], []))
    monkeypatch.setattr(scan_service, "_evaluate_and_write_findings", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        scan_service, "_generate_password_never_expires_findings", lambda *args, **kwargs: 0
    )
    monkeypatch.setattr(
        scan_service, "record_lifecycle_events", lambda *args, **kwargs: recordings.append(1) or {}
    )

    scan_service.run_target(db_session, target.id)
    retry = db_session.get(DiscoveryJobTarget, target.id)
    retry.status = JobStatus.queued
    db_session.commit()
    scan_service.run_target(db_session, target.id)

    assert attempts == [1, 1]
    assert recordings == [1]
    assert db_session.get(DiscoveryJobTarget, target.id).status == JobStatus.success


def test_target_claim_statement_uses_postgresql_row_lock():
    from app.services.scan_service import _target_claim_statement

    statement = _target_claim_statement(uuid.uuid4())
    assert "FOR UPDATE" in str(statement.compile(dialect=postgresql.dialect()))
