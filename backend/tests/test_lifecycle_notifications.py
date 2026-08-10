"""Risk-driven notifications for newly created lifecycle events."""
import uuid
from datetime import UTC, datetime

import pytest

from app.models.account import Account
from app.models.account_lifecycle import AccountLifecycleEvent, ExpectedAccountRule
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    EventDisposition,
    EventRisk,
    Platform,
    PrincipalType,
    PrivilegeClass,
)
from app.models.notification import Notification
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
