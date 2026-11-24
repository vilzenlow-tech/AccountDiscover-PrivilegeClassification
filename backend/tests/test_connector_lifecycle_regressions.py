"""Connector-agent ingestion must share the direct-scan lifecycle contract."""

from datetime import UTC, datetime, timedelta

from sqlalchemy.dialects import postgresql

from app.models.account import Account
from app.models.account_lifecycle import (
    AccountLifecycleEvent,
    LifecycleObservation,
)
from app.models.asset import Asset
from app.models.connector_agent import ConnectorAgent, ConnectorAgentJob, ConnectorAgentResult
from app.models.enums import (
    PRIVILEGED_CLASSES,
    ConnectorAgentStatus,
    LifecycleEventType,
    Platform,
    PrivilegeClass,
)
from app.models.notification import Notification
from app.models.rule import ClassificationRule
from app.services.connector_result_ingestion import ingest_connector_result

NOW = datetime(2026, 8, 8, tzinfo=UTC)


def _account(name, sid):
    return {
        "account_name": name,
        "source_type": "windows_local",
        "principal_type": "human",
        "auth_source": "local",
        "enabled_status": "enabled",
        "interactive_status": "unknown",
        "native_id": sid,
        "evidence_summary": {"sid": sid},
        "entitlements": [{"kind": "windows_local_group", "name": "Administrators"}],
    }


def _result(
    db,
    agent,
    asset,
    accounts,
    *,
    scanned_at,
    suffix,
    collection_mode="live",
    complete=True,
    full=True,
    status="success",
    coverage=None,
):
    job = ConnectorAgentJob(
        agent_id=agent.id,
        payload={"targets": [{"asset_id": str(asset.id)}]},
    )
    db.add(job)
    db.flush()
    result = ConnectorAgentResult(
        agent_id=agent.id,
        job_id=job.id,
        is_complete=True,
        payload={
            "status": "success",
            "target_results": [
                {
                    "asset_id": str(asset.id),
                    "hostname": f"agent-returned-{suffix}",
                    "platform": "windows",
                    "status": status,
                    "scanned_at": scanned_at.isoformat(),
                    "collection_mode": collection_mode,
                    "account_enumeration_complete": complete,
                    "full_enumeration": full,
                    "accounts_discovered": len(accounts),
                    "accounts": accounts,
                    **({"coverage": coverage} if coverage is not None else {}),
                }
            ],
        },
    )
    db.add(result)
    db.flush()
    return result


def test_connector_result_preserves_asset_binding_native_ids_and_lifecycle(db_session):
    asset = Asset(hostname="canonical-host", platform=Platform.windows)
    agent = ConnectorAgent(name="lifecycle-agent", status=ConnectorAgentStatus.approved)
    rule = ClassificationRule(
        rule_key="connector-local-admin",
        name="Connector local administrator",
        platform=Platform.windows,
        predicate={
            "entitlement_kind_name_in": {
                "kind": "windows_local_group",
                "names": ["Administrators"],
            }
        },
        classify_as=PrivilegeClass.full_admin,
        confidence=99,
        risk_modifier=0,
        explanation_template="Administrative account {account}",
        priority=1,
        enabled=True,
        version=1,
    )
    db_session.add_all([asset, agent, rule])
    db_session.flush()
    first = _result(
        db_session,
        agent,
        asset,
        [_account("alice", "SID-A")],
        scanned_at=NOW,
        suffix="one",
    )
    ingest_connector_result(db_session, first)
    second = _result(
        db_session,
        agent,
        asset,
        [_account("alice", "SID-A"), _account("bob", "SID-B")],
        scanned_at=NOW + timedelta(hours=1),
        suffix="two",
    )
    ingest_connector_result(db_session, second)
    db_session.flush()

    assert db_session.query(Asset).count() == 1
    assert db_session.query(Account).filter_by(account_name="bob").one().native_id == "SID-B"
    events = db_session.query(AccountLifecycleEvent).all()
    assert [event.event_type for event in events].count(LifecycleEventType.baseline) == 1
    created = next(event for event in events if event.event_type == LifecycleEventType.created)
    assert created.account_name == "bob"
    assert created.connector_agent_job_id == second.job_id
    assert created.connector_agent_result_id == second.id
    assert (
        db_session.query(Notification)
        .filter_by(kind="lifecycle.privileged_account_created")
        .count()
        == 1
    )
    assert db_session.query(LifecycleObservation).filter_by(eligible=True).count() == 2


def test_partial_entitlement_coverage_still_classifies_and_alerts_new_privileged_account(db_session):
    """Agent-path counterpart of the central R7 test (partial scan after a baseline)."""
    asset = Asset(hostname="partial-coverage-host", platform=Platform.windows)
    agent = ConnectorAgent(name="partial-coverage-agent", status=ConnectorAgentStatus.approved)
    rule = ClassificationRule(
        rule_key="connector-partial-local-admin",
        name="Connector local administrator",
        platform=Platform.windows,
        predicate={
            "entitlement_kind_name_in": {
                "kind": "windows_local_group",
                "names": ["Administrators"],
            }
        },
        classify_as=PrivilegeClass.full_admin,
        confidence=99,
        risk_modifier=0,
        explanation_template="Administrative account {account}",
        priority=1,
        enabled=True,
        version=1,
    )
    db_session.add_all([asset, agent, rule])
    db_session.flush()
    baseline = _result(
        db_session, agent, asset, [_account("alice", "SID-A")], scanned_at=NOW, suffix="one"
    )
    ingest_connector_result(db_session, baseline)
    assert db_session.query(Notification).count() == 0
    alice_baseline_class = db_session.query(Account).filter_by(account_name="alice").one().privilege_classification
    assert alice_baseline_class in PRIVILEGED_CLASSES

    # The coverage the bundled agent runtime emits for a partial collection.
    alice_without_grants = {**_account("alice", "SID-A"), "entitlements": []}
    partial = _result(
        db_session,
        agent,
        asset,
        [alice_without_grants, _account("bob", "SID-B")],
        scanned_at=NOW + timedelta(hours=1),
        suffix="two",
        complete=False,
        status="partial_success",
        coverage={"accounts": "complete", "entitlements": "partial"},
    )
    ingest_connector_result(db_session, partial)
    db_session.flush()

    accounts = {account.account_name: account for account in db_session.query(Account).all()}
    assert accounts["bob"].privilege_classification in PRIVILEGED_CLASSES
    # Partial coverage may only escalate: alice's missing grants do not demote her.
    assert accounts["alice"].privilege_classification == alice_baseline_class
    created = (
        db_session.query(AccountLifecycleEvent)
        .filter_by(event_type=LifecycleEventType.created)
        .one()
    )
    assert (created.account_name, created.is_privileged_at_event) == ("bob", True)
    assert [
        (notification.kind, notification.context["account_name"])
        for notification in db_session.query(Notification).all()
    ] == [("lifecycle.privileged_account_created", "bob")]


def test_legacy_connector_sid_fallback_and_partial_result_is_ineligible(db_session):
    asset = Asset(hostname="legacy-agent-host", platform=Platform.windows)
    agent = ConnectorAgent(name="legacy-lifecycle-agent")
    db_session.add_all([asset, agent])
    db_session.flush()
    account = _account("legacy", "SID-LEGACY")
    account.pop("native_id")
    result = _result(
        db_session,
        agent,
        asset,
        [account],
        scanned_at=NOW,
        suffix="legacy",
    )
    target = result.payload["target_results"][0]
    target["account_enumeration_complete"] = False
    ingest_connector_result(db_session, result)
    db_session.flush()

    assert db_session.query(Account).one().native_id == "SID-LEGACY"
    observation = db_session.query(LifecycleObservation).one()
    assert observation.eligible is False
    assert db_session.query(AccountLifecycleEvent).count() == 0


def test_connector_mock_result_cannot_overwrite_live_identity(db_session):
    asset = Asset(hostname="connector-mode-isolation", platform=Platform.windows)
    agent = ConnectorAgent(name="connector-mode-agent")
    db_session.add_all([asset, agent])
    db_session.flush()
    live = _result(
        db_session,
        agent,
        asset,
        [_account("alice", "SID-LIVE")],
        scanned_at=NOW,
        suffix="live",
    )
    ingest_connector_result(db_session, live)
    mock = _result(
        db_session,
        agent,
        asset,
        [_account("alice", "SID-MOCK"), _account("mock-only", "SID-MOCK-ONLY")],
        scanned_at=NOW + timedelta(hours=1),
        suffix="mock",
        collection_mode="mock",
    )

    ingest_connector_result(db_session, mock)
    db_session.flush()

    alice = db_session.query(Account).filter_by(account_name="alice").one()
    mock_only = db_session.query(Account).filter_by(account_name="mock-only").one()
    assert alice.native_id == "SID-LIVE"
    assert alice.collection_mode == "live"
    assert mock_only.collection_mode == "mock"
    assert db_session.query(AccountLifecycleEvent).count() == 1


def test_connector_completeness_flags_require_literal_booleans(db_session):
    asset = Asset(hostname="connector-literal-flags", platform=Platform.windows)
    agent = ConnectorAgent(name="connector-literal-agent")
    db_session.add_all([asset, agent])
    db_session.flush()
    first = _result(
        db_session,
        agent,
        asset,
        [_account("alice", "SID-A")],
        scanned_at=NOW,
        suffix="first",
    )
    ingest_connector_result(db_session, first)
    second = _result(
        db_session,
        agent,
        asset,
        [_account("bob", "SID-B")],
        scanned_at=NOW + timedelta(hours=1),
        suffix="string-false",
        complete="false",
        full="false",
    )

    ingest_connector_result(db_session, second)
    db_session.flush()

    second_observation = (
        db_session.query(LifecycleObservation).filter_by(connector_agent_result_id=second.id).one()
    )
    assert second_observation.eligible is False
    assert (
        db_session.query(AccountLifecycleEvent)
        .filter_by(event_type=LifecycleEventType.disappeared)
        .count()
        == 0
    )


def test_connector_unknown_collection_mode_cannot_advance_live_state(db_session):
    asset = Asset(hostname="connector-unknown-mode", platform=Platform.windows)
    agent = ConnectorAgent(name="connector-unknown-mode-agent")
    db_session.add_all([asset, agent])
    db_session.flush()
    first = _result(
        db_session,
        agent,
        asset,
        [_account("alice", "SID-A")],
        scanned_at=NOW,
        suffix="first",
    )
    ingest_connector_result(db_session, first)
    second = _result(
        db_session,
        agent,
        asset,
        [_account("alice", "SID-SPOOFED"), _account("bob", "SID-B")],
        scanned_at=NOW + timedelta(hours=1),
        suffix="unknown-mode",
        collection_mode="spoofed",
    )

    ingest_connector_result(db_session, second)
    db_session.flush()

    second_observation = (
        db_session.query(LifecycleObservation).filter_by(connector_agent_result_id=second.id).one()
    )
    assert second_observation.eligible is False
    alice = db_session.query(Account).filter_by(account_name="alice").one()
    assert alice.native_id == "SID-A"
    assert alice.collection_mode == "live"
    assert (
        db_session.query(AccountLifecycleEvent)
        .filter(AccountLifecycleEvent.connector_agent_result_id == second.id)
        .count()
        == 0
    )


def test_connector_future_clock_skew_cannot_extend_coverage(db_session):
    asset = Asset(hostname="connector-future-clock", platform=Platform.windows)
    agent = ConnectorAgent(name="connector-clock-agent")
    db_session.add_all([asset, agent])
    db_session.flush()
    before = datetime.now(UTC)
    result = _result(
        db_session,
        agent,
        asset,
        [_account("alice", "SID-A")],
        scanned_at=before + timedelta(days=3650),
        suffix="future",
    )

    ingest_connector_result(db_session, result)
    db_session.flush()

    observation = db_session.query(LifecycleObservation).one()
    observed_at = observation.observed_at
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=UTC)
    assert observed_at <= datetime.now(UTC) + timedelta(minutes=5)


def test_connector_lifecycle_failure_does_not_mutate_lifecycle_state(db_session, monkeypatch):
    from app.services import connector_result_ingestion

    asset = Asset(hostname="connector-savepoint", platform=Platform.windows)
    account = Account(
        asset=asset,
        platform=Platform.windows,
        source_type="windows_local",
        account_name="alice",
        auth_source="local",
        principal_type="human",
        enabled_status="enabled",
        privilege_classification="non_privileged",
        collection_mode="live",
        lifecycle_state="disappeared",
        native_id="SID-A",
        discovered_at=NOW,
    )
    agent = ConnectorAgent(name="connector-savepoint-agent")
    db_session.add_all([asset, account, agent])
    db_session.flush()
    result = _result(
        db_session,
        agent,
        asset,
        [_account("alice", "SID-A")],
        scanned_at=NOW,
        suffix="savepoint",
    )
    monkeypatch.setattr(
        connector_result_ingestion,
        "record_lifecycle_events",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("lifecycle broke")),
    )

    ingest_connector_result(db_session, result)
    db_session.flush()

    assert db_session.get(Account, account.id).lifecycle_state == "disappeared"
    assert db_session.query(Notification).filter_by(kind="lifecycle.processing_failed").count() == 1


def test_connector_batches_claim_assets_in_canonical_order(db_session, monkeypatch):
    from app.services import connector_result_ingestion

    assets = [
        Asset(hostname="connector-order-a", platform=Platform.windows),
        Asset(hostname="connector-order-b", platform=Platform.windows),
    ]
    agent = ConnectorAgent(name="connector-order-agent")
    db_session.add_all([*assets, agent])
    db_session.flush()
    ordered_ids = sorted(str(asset.id) for asset in assets)
    result = ConnectorAgentResult(
        agent_id=agent.id,
        is_complete=True,
        payload={
            "target_results": [
                {
                    "asset_id": asset_id,
                    "hostname": asset_id,
                    "platform": "windows",
                    "status": "success",
                    "collection_mode": "live",
                    "account_enumeration_complete": False,
                    "full_enumeration": False,
                    "accounts": [],
                }
                for asset_id in reversed(ordered_ids)
            ]
        },
    )
    db_session.add(result)
    db_session.flush()
    seen = []
    original = connector_result_ingestion._upsert_asset

    def tracking_upsert(db, target):
        seen.append(target["asset_id"])
        return original(db, target)

    monkeypatch.setattr(connector_result_ingestion, "_upsert_asset", tracking_upsert)

    ingest_connector_result(db_session, result)

    assert seen == ordered_ids


def test_connector_fallback_uses_transaction_scoped_advisory_lock():
    from app.services import connector_result_ingestion

    statement = connector_result_ingestion._connector_identity_lock_statement(
        "host:legacy-agent|instance:"
    )
    compiled = str(statement.compile(dialect=postgresql.dialect()))

    assert "pg_advisory_xact_lock" in compiled
    assert "hashtextextended" in compiled
