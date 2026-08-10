"""Risk-driven notifications for newly created lifecycle events."""
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy.exc import SQLAlchemyError

from app.collectors.base import CollectionResult, NormalizedAccount, NormalizedEntitlement
from app.models.account import Account
from app.models.account_lifecycle import AccountLifecycleEvent, ExpectedAccountRule
from app.models.asset import Asset
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    EventDisposition,
    EventRisk,
    Platform,
    PrincipalType,
    PrivilegeClass,
)
from app.models.finding import PrivilegeFinding
from app.models.job import DiscoveryJob, DiscoveryJobTarget
from app.models.notification import Notification
from app.models.rule import ClassificationRule
from app.services.lifecycle import PriorState, record_lifecycle_events

NOW = datetime(2026, 8, 8, tzinfo=UTC)


class FakeAsset:
    id = "11111111-1111-1111-1111-111111111111"
    hostname = "host1"
    platform = Platform.windows
    criticality = "crit"
    environment = "prod"
    tags: dict = {}


class FakeAccount:
    def __init__(self, name, klass, principal_type=PrincipalType.human):
        self.id = None
        self.account_name = name
        self.auth_source = AuthSource.local
        self.native_id = None
        self.principal_type = principal_type
        self.enabled_status = EnabledStatus.enabled
        self.privilege_classification = klass
        self.lifecycle_state = "present"


def _run(
    db_session,
    accounts,
    *,
    criticality="crit",
    environment="prod",
    collection_mode="live",
    is_first_scan=False,
    job_target_id=None,
    now=NOW,
):
    asset = FakeAsset()
    asset.criticality = criticality
    asset.environment = environment
    return record_lifecycle_events(
        db_session,
        asset=asset,
        accounts=accounts,
        prior=PriorState(known={}, previously_gone=set()),
        job_id=None,
        job_target_id=job_target_id,
        collection_mode=collection_mode,
        probe_selection_active=False,
        is_first_scan=is_first_scan,
        now=now,
    )


def test_critical_privileged_creation_raises_notification_with_context(db_session):
    _run(db_session, [FakeAccount("root", PrivilegeClass.full_admin)])

    notification = db_session.query(Notification).one()
    assert notification.kind == "lifecycle.privileged_account_created"
    assert notification.severity == "critical"
    assert notification.title == "New privileged account 'root' on host1"
    assert "Risk critical" in notification.body
    assert notification.context == {
        "asset_id": FakeAsset.id,
        "account_name": "root",
        "hostname": "host1",
        "risk": "critical",
    }


def test_high_risk_privileged_creation_uses_warning_severity(db_session):
    _run(
        db_session,
        [FakeAccount("root", PrivilegeClass.full_admin)],
        criticality="low",
        environment="dev",
    )

    notification = db_session.query(Notification).one()
    assert notification.severity == "warning"
    assert notification.context["risk"] == "high"


@pytest.mark.parametrize(
    ("criticality", "environment", "expected_risk"),
    [("crit", "prod", EventRisk.medium), ("low", "dev", EventRisk.low)],
)
def test_normal_medium_and_low_risk_creations_do_not_notify(
    db_session, criticality, environment, expected_risk
):
    _run(
        db_session,
        [FakeAccount("alice", PrivilegeClass.non_privileged)],
        criticality=criticality,
        environment=environment,
    )

    event = db_session.query(AccountLifecycleEvent).one()
    assert event.risk_at_event == expected_risk
    assert db_session.query(Notification).count() == 0


def test_baseline_events_never_notify(db_session):
    _run(
        db_session,
        [FakeAccount("root", PrivilegeClass.full_admin)],
        is_first_scan=True,
    )

    event = db_session.query(AccountLifecycleEvent).one()
    assert event.disposition == EventDisposition.not_applicable
    assert db_session.query(Notification).count() == 0


def test_mock_mode_never_notifies(db_session):
    _run(
        db_session,
        [FakeAccount("root", PrivilegeClass.full_admin)],
        collection_mode="mock",
    )

    assert db_session.query(AccountLifecycleEvent).one().collection_mode == "mock"
    assert db_session.query(Notification).count() == 0


def test_matching_expected_rule_records_auto_suppressed_event_without_notification(
    db_session,
):
    rule = ExpectedAccountRule(
        name="approved roots",
        scope="global",
        target={},
        account_name_glob="root",
        match_principal_types=["human"],
        approved_by="ciso@example.com",
        approved_at=NOW,
        active=True,
    )
    db_session.add(rule)
    db_session.flush()

    _run(db_session, [FakeAccount("root", PrivilegeClass.full_admin)])

    event = db_session.query(AccountLifecycleEvent).one()
    assert event.disposition == EventDisposition.auto_suppressed
    assert event.suppressed_by_rule_id == rule.id
    assert db_session.query(Notification).count() == 0


def test_rule_load_error_fails_pending_and_notifies(db_session, monkeypatch):
    monkeypatch.setattr(
        "app.services.lifecycle._active_rules",
        lambda _db: (_ for _ in ()).throw(RuntimeError("rules unavailable")),
    )

    _run(db_session, [FakeAccount("root", PrivilegeClass.full_admin)])

    assert db_session.query(AccountLifecycleEvent).one().disposition == EventDisposition.pending
    assert db_session.query(Notification).count() == 1


def test_rule_match_error_fails_pending_and_notifies(db_session, monkeypatch):
    monkeypatch.setattr("app.services.lifecycle._active_rules", lambda _db: [object()])
    monkeypatch.setattr(
        "app.services.lifecycle.rule_matches",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("bad rule")),
    )

    _run(db_session, [FakeAccount("root", PrivilegeClass.full_admin)])

    assert db_session.query(AccountLifecycleEvent).one().disposition == EventDisposition.pending
    assert db_session.query(Notification).count() == 1


def test_deterministic_event_replay_does_not_duplicate_notification(db_session):
    account = Account(
        asset_id=FakeAsset.id,
        platform=Platform.windows,
        source_type="windows_local",
        account_name="replayed-admin",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.full_admin,
        discovered_at=NOW,
    )
    db_session.add(account)
    db_session.flush()
    job_target_id = uuid.uuid4()

    first = _run(db_session, [account], job_target_id=job_target_id)
    second = _run(db_session, [account], job_target_id=job_target_id)

    assert first == {"created": 1}
    assert second == {}
    assert db_session.query(AccountLifecycleEvent).count() == 1
    assert db_session.query(Notification).count() == 1


def test_notification_title_fits_postgresql_column_for_maximum_identities(db_session):
    asset = FakeAsset()
    asset.hostname = "h" * 255
    account_name = "a" * 255

    record_lifecycle_events(
        db_session,
        asset=asset,
        accounts=[FakeAccount(account_name, PrivilegeClass.full_admin)],
        prior=PriorState(known={}, previously_gone=set()),
        job_id=None,
        job_target_id=None,
        collection_mode="live",
        probe_selection_active=False,
        is_first_scan=False,
        now=NOW,
    )

    notification = db_session.query(Notification).one()
    assert Notification.__table__.c.title.type.length == 255
    assert len(notification.title) <= 255
    assert notification.context["account_name"] == account_name
    assert notification.context["hostname"] == asset.hostname


def test_sqlalchemy_rule_load_error_propagates_instead_of_using_broken_transaction(
    db_session, monkeypatch
):
    monkeypatch.setattr(
        "app.services.lifecycle._active_rules",
        lambda _db: (_ for _ in ()).throw(SQLAlchemyError("transaction unusable")),
    )

    with pytest.raises(SQLAlchemyError, match="transaction unusable"):
        _run(db_session, [FakeAccount("root", PrivilegeClass.full_admin)])

    assert db_session.query(AccountLifecycleEvent).count() == 0
    assert db_session.query(Notification).count() == 0


def _run_scan(db_session, monkeypatch, *, mode, expected=False, repeat=False):
    from app.services import scan_service

    asset = Asset(
        hostname=f"scan-{mode}-{expected}-{repeat}",
        platform=Platform.windows,
        criticality="crit",
        environment="prod",
    )
    db_session.add(asset)
    db_session.flush()
    if mode == "mock" or expected or repeat:
        db_session.add(
            Account(
                asset_id=asset.id,
                platform=Platform.windows,
                source_type="windows_local",
                account_name="existing-user",
                auth_source=AuthSource.local,
                principal_type=PrincipalType.human,
                enabled_status=EnabledStatus.enabled,
                privilege_classification=PrivilegeClass.non_privileged,
                discovered_at=NOW,
            )
        )
    rule = ClassificationRule(
        rule_key=f"scan-rule-{mode}-{expected}-{repeat}",
        name="Windows local administrator",
        platform=Platform.windows,
        predicate={
            "entitlement_kind_name_in": {
                "kind": "windows_local_group",
                "names": ["Administrators"],
            }
        },
        classify_as=PrivilegeClass.full_admin,
        confidence=99,
        explanation_template="{account} is an administrator: {matched}",
        priority=10,
    )
    db_session.add(rule)
    if expected:
        db_session.add(
            ExpectedAccountRule(
                name="approved root",
                scope="global",
                target={},
                account_name_glob="root",
                approved_by="ciso@example.com",
                approved_at=NOW,
                active=True,
            )
        )
    db_session.flush()

    normalized = NormalizedAccount(
        account_name="root",
        source_type="windows_local",
        principal_type=PrincipalType.human,
        auth_source=AuthSource.local,
        enabled_status=EnabledStatus.enabled,
        entitlements=[
            NormalizedEntitlement(kind="windows_local_group", name="Administrators")
        ],
    )
    result = CollectionResult(platform=Platform.windows, probes=[], accounts=[normalized])

    class Collector:
        def collect(self, target, credential):
            return result

    monkeypatch.setattr(scan_service, "get_collector", lambda _platform: Collector())
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda *_args: {})
    monkeypatch.setattr(scan_service, "_persist_raw", lambda *_args: ["evidence-ref"])
    monkeypatch.setattr(
        scan_service, "_generate_password_never_expires_findings", lambda *_args, **_kw: 0
    )
    monkeypatch.setattr(
        scan_service,
        "get_settings",
        lambda: type("Settings", (), {"collector_mode": mode})(),
    )

    def execute_target():
        job = DiscoveryJob(
            scope_description="notification integration",
            scope={"credential_mode": "none"},
        )
        db_session.add(job)
        db_session.flush()
        target = DiscoveryJobTarget(
            job_id=job.id,
            asset_id=asset.id,
            platform=asset.platform,
        )
        db_session.add(target)
        db_session.flush()
        scan_service.run_target(db_session, target.id)

    execute_target()
    if repeat:
        execute_target()

    return asset


@pytest.mark.parametrize(
    ("mode", "expected"),
    [("live", False), ("mock", False), ("live", True)],
    ids=["baseline", "mock", "suppressed"],
)
def test_scan_path_baseline_mock_and_suppressed_creations_do_not_alert(
    db_session, monkeypatch, mode, expected
):
    _run_scan(db_session, monkeypatch, mode=mode, expected=expected)

    assert db_session.query(PrivilegeFinding).count() == 1
    assert db_session.query(Notification).count() == 0


def test_scan_path_only_lifecycle_eligible_creation_alerts_and_replay_is_quiet(
    db_session, monkeypatch
):
    _run_scan(db_session, monkeypatch, mode="live", repeat=True)

    notifications = db_session.query(Notification).all()
    assert db_session.query(PrivilegeFinding).count() == 2
    assert len(notifications) == 1
    assert notifications[0].kind == "lifecycle.privileged_account_created"
