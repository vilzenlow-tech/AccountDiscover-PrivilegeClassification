"""Final-review regressions for durable lifecycle state and API semantics."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException

from app.api.v1.lifecycle import _utc
from app.models.account import Account
from app.models.account_lifecycle import (
    AccountLifecycleEvent,
    ExpectedAccountRule,
    LifecycleAccountState,
)
from app.models.asset import Asset
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    EventDisposition,
    LifecycleEventType,
    Platform,
    PrincipalType,
    PrivilegeClass,
    TagCategory,
)
from app.models.notification import Notification
from app.models.tag import AssetTag, Tag
from app.schemas.lifecycle import LifecycleEventOut
from app.services.lifecycle import (
    PriorState,
    load_prior_account_state,
    record_lifecycle_events,
)

NOW = datetime(2026, 8, 8, tzinfo=UTC)


def _account(asset, name="alice", native_id="SID-A", *, privileged=False):
    row = Account(
        asset_id=asset.id,
        platform=asset.platform,
        source_type="windows_local",
        account_name=name,
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=(
            PrivilegeClass.full_admin if privileged else PrivilegeClass.non_privileged
        ),
        native_id=native_id,
        discovered_at=NOW,
    )
    return row


def _record(db, asset, accounts, prior, **overrides):
    params = {
        "job_id": None,
        "job_target_id": None,
        "connector_agent_job_id": None,
        "connector_agent_result_id": None,
        "collection_mode": "live",
        "probe_selection_active": False,
        "account_enumeration_complete": True,
        "is_first_scan": False,
        "now": NOW,
    }
    params.update(overrides)
    return record_lifecycle_events(db, asset=asset, accounts=accounts, prior=prior, **params)


def test_event_freezes_asset_identity_and_exposes_all_provenance(db_session):
    asset = Asset(hostname="host-before", ip_address="10.0.0.8", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    account = _account(asset)
    db_session.add(account)
    db_session.flush()
    target_id = uuid.uuid4()
    connector_job_id = uuid.uuid4()
    connector_result_id = uuid.uuid4()

    _record(
        db_session,
        asset,
        [account],
        PriorState(known={}, previously_gone=set()),
        job_target_id=target_id,
        connector_agent_job_id=connector_job_id,
        connector_agent_result_id=connector_result_id,
    )
    event = db_session.query(AccountLifecycleEvent).one()
    asset.hostname = "host-after"
    asset.ip_address = "10.0.0.9"

    assert event.asset_id_at_event == asset.id
    assert event.asset_hostname_at_event == "host-before"
    assert event.asset_ip_address_at_event == "10.0.0.8"
    payload = LifecycleEventOut.model_validate(event)
    assert payload.job_target_id == target_id
    assert payload.connector_agent_job_id == connector_job_id
    assert payload.connector_agent_result_id == connector_result_id


def test_event_orm_matches_migration_defaults_and_dashboard_index():
    table = AccountLifecycleEvent.__table__
    assert table.c.disposition.server_default is not None
    assert ExpectedAccountRule.__table__.c.active.server_default is not None
    assert "ix_lifecycle_events_dashboard" in {index.name for index in table.indexes}


def test_naive_lifecycle_date_filter_is_rejected():
    with pytest.raises(HTTPException) as exc:
        _utc(datetime(2026, 8, 8))
    assert exc.value.status_code == 422
    assert _utc(datetime(2026, 8, 8, tzinfo=UTC)) == datetime(2026, 8, 8, tzinfo=UTC)


def test_incomplete_enumeration_never_marks_missing_account_disappeared(db_session):
    asset = Asset(hostname="partial", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    gone = _account(asset, "gone")
    seen = _account(asset, "seen", "SID-S")
    db_session.add_all([gone, seen])
    db_session.flush()

    counts = _record(
        db_session,
        asset,
        [seen],
        PriorState(known={("gone", AuthSource.local): "SID-G"}, previously_gone=set()),
        account_enumeration_complete=False,
    )

    assert counts.get("disappeared", 0) == 0
    assert gone.lifecycle_state == "present"


def test_first_narrowed_scan_does_not_create_a_false_baseline(db_session):
    asset = Asset(hostname="narrow-first", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    privileged = _account(asset, "admin", privileged=True)
    db_session.add(privileged)
    db_session.flush()

    counts = _record(
        db_session,
        asset,
        [privileged],
        PriorState(known={}, previously_gone=set()),
        probe_selection_active=True,
        is_first_scan=True,
    )

    assert counts == {}
    assert db_session.query(AccountLifecycleEvent).count() == 0


def test_same_key_native_id_replacement_freezes_old_and_new_identity(db_session):
    asset = Asset(hostname="replacement", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    current = _account(asset, native_id="SID-B")
    db_session.add(current)
    db_session.flush()

    counts = _record(
        db_session,
        asset,
        [current],
        PriorState(
            known={("alice", AuthSource.local): "SID-A"},
            previously_gone=set(),
        ),
    )

    events = (
        db_session.query(AccountLifecycleEvent).order_by(AccountLifecycleEvent.event_type).all()
    )
    assert counts == {"disappeared": 1, "created": 1}
    assert {(event.event_type, event.native_id) for event in events} == {
        (LifecycleEventType.disappeared, "SID-A"),
        (LifecycleEventType.created, "SID-B"),
    }
    assert current.lifecycle_state == "present"


@pytest.mark.parametrize(
    "authority_overrides",
    [
        {"probe_selection_active": True, "enumeration_authoritative": False},
        {"account_enumeration_complete": False},
    ],
    ids=["narrowed-non-authoritative", "incomplete"],
)
def test_native_id_replacement_does_not_emit_destructive_half_without_authority(
    db_session,
    authority_overrides,
):
    asset = Asset(hostname="replacement-guarded", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    current = _account(asset, native_id="SID-B")
    db_session.add(current)
    db_session.flush()

    counts = _record(
        db_session,
        asset,
        [current],
        PriorState(
            known={("alice", AuthSource.local): "SID-A"},
            previously_gone=set(),
        ),
        **authority_overrides,
    )

    events = db_session.query(AccountLifecycleEvent).all()
    assert counts == {"created": 1}
    assert [(event.event_type, event.native_id) for event in events] == [
        (LifecycleEventType.created, "SID-B")
    ]
    assert current.lifecycle_state == "present"


def test_managed_tag_assignment_can_auto_suppress_created_account(db_session):
    asset = Asset(hostname="tagged", platform=Platform.windows, tags={})
    tag = Tag(tag_name="Production", tag_code="prod", category=TagCategory.environment)
    db_session.add_all([asset, tag])
    db_session.flush()
    asset.tag_assignments.append(AssetTag(tag_id=tag.id))
    account = _account(asset)
    rule = ExpectedAccountRule(
        name="managed production accounts",
        scope="tag",
        target={"key": "environment", "value": "prod"},
        account_name_glob="alice",
        approved_by="reviewer@example.test",
        approved_at=NOW,
        active=True,
    )
    db_session.add_all([account, rule])
    db_session.flush()

    _record(
        db_session,
        asset,
        [account],
        PriorState(known={}, previously_gone=set()),
    )

    event = db_session.query(AccountLifecycleEvent).one()
    assert event.disposition == EventDisposition.auto_suppressed
    assert event.suppressed_by_rule_id == rule.id


def test_pending_privileged_is_unbounded_created_backlog_only(db_session):
    from app.api.v1.lifecycle import _pending_privileged_count

    asset = Asset(hostname="pending", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    account = _account(asset, privileged=True)
    db_session.add(account)
    db_session.flush()
    common = {
        "account_id": account.id,
        "asset_id": asset.id,
        "asset_id_at_event": asset.id,
        "asset_hostname_at_event": asset.hostname,
        "account_name": account.account_name,
        "auth_source": AuthSource.local,
        "platform": Platform.windows,
        "privilege_classification_at_event": PrivilegeClass.full_admin,
        "is_privileged_at_event": True,
        "principal_type_at_event": PrincipalType.human,
        "enabled_status_at_event": EnabledStatus.enabled,
        "risk_at_event": "high",
        "collection_mode": "live",
        "disposition": EventDisposition.pending,
    }
    db_session.add_all(
        [
            AccountLifecycleEvent(
                **common,
                event_type=LifecycleEventType.created,
                detected_at=NOW - timedelta(days=500),
            ),
            AccountLifecycleEvent(
                **common,
                id=uuid.uuid4(),
                event_type=LifecycleEventType.renamed,
                detected_at=NOW,
            ),
        ]
    )
    db_session.flush()

    assert _pending_privileged_count(db_session) == 1


def test_mock_inventory_cannot_overwrite_or_seed_live_lifecycle_state(db_session, monkeypatch):
    from app.collectors.base import CollectionResult, NormalizedAccount
    from app.services import scan_service
    from app.services.lifecycle import load_prior_account_state

    asset = Asset(hostname="mode-isolation", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    live = _account(asset, native_id="SID-LIVE")
    live.collection_mode = "live"
    db_session.add(live)
    db_session.flush()
    _record(
        db_session,
        asset,
        [live],
        PriorState(known={}, previously_gone=set()),
        is_first_scan=True,
    )

    monkeypatch.setattr(
        scan_service,
        "get_settings",
        lambda: type("Settings", (), {"collector_mode": "mock"})(),
    )
    mock_result = CollectionResult(
        platform=Platform.windows,
        probes=[],
        accounts=[
            NormalizedAccount(
                account_name="alice",
                source_type="windows_local",
                auth_source=AuthSource.local,
                native_id="SID-MOCK",
            ),
            NormalizedAccount(
                account_name="bob",
                source_type="windows_local",
                auth_source=AuthSource.local,
                native_id="SID-BOB-MOCK",
            ),
        ],
    )
    mock_rows, _ = scan_service._upsert_accounts(db_session, asset, mock_result)
    assert next(row for row in mock_rows if row.account_name == "alice").native_id == "SID-LIVE"
    assert next(row for row in mock_rows if row.account_name == "alice").collection_mode == "live"
    _record(
        db_session,
        asset,
        mock_rows,
        load_prior_account_state(db_session, asset.id),
        collection_mode="mock",
    )

    prior = load_prior_account_state(db_session, asset.id)
    assert prior.known == {("alice", AuthSource.local): "SID-LIVE"}
    assert db_session.query(AccountLifecycleEvent).count() == 1


def test_first_narrowed_then_full_scan_baselines_every_observed_account(db_session):
    asset = Asset(hostname="deferred-baseline", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    alice = _account(asset, "alice", "SID-A")
    bob = _account(asset, "bob", "SID-B", privileged=True)
    db_session.add_all([alice, bob])
    db_session.flush()
    empty_prior = PriorState(known={}, previously_gone=set())

    _record(
        db_session,
        asset,
        [alice],
        empty_prior,
        probe_selection_active=True,
        is_first_scan=True,
    )
    counts = _record(
        db_session,
        asset,
        [alice, bob],
        empty_prior,
        is_first_scan=True,
        now=NOW + timedelta(hours=1),
    )

    assert counts == {"baseline": 2}
    assert (
        db_session.query(Notification)
        .filter_by(kind="lifecycle.privileged_account_created")
        .count()
        == 0
    )


def test_backfilled_live_baseline_is_an_authoritative_checkpoint(db_session):
    asset = Asset(hostname="pre-lifecycle", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    account = _account(asset)
    account.collection_mode = "live"
    db_session.add(account)
    db_session.flush()
    db_session.add(
        AccountLifecycleEvent(
            account_id=account.id,
            asset_id=asset.id,
            asset_id_at_event=asset.id,
            asset_hostname_at_event=asset.hostname,
            account_name=account.account_name,
            auth_source=account.auth_source,
            platform=asset.platform,
            native_id=account.native_id,
            event_type=LifecycleEventType.baseline,
            detected_at=NOW,
            privilege_classification_at_event=account.privilege_classification,
            is_privileged_at_event=False,
            principal_type_at_event=account.principal_type,
            enabled_status_at_event=account.enabled_status,
            risk_at_event="low",
            collection_mode="live",
            disposition=EventDisposition.not_applicable,
        )
    )
    db_session.flush()

    prior = load_prior_account_state(db_session, asset.id)

    assert prior.has_authoritative_baseline is True


def test_first_post_backfill_scan_seeds_disappeared_durable_state(db_session):
    asset = Asset(hostname="pre-lifecycle-disappearance", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    alice = _account(asset, "alice", "SID-A")
    bob = _account(asset, "bob", "SID-B")
    alice.collection_mode = bob.collection_mode = "live"
    db_session.add_all([alice, bob])
    db_session.flush()
    db_session.add(
        AccountLifecycleEvent(
            account_id=alice.id,
            asset_id=asset.id,
            asset_id_at_event=asset.id,
            asset_hostname_at_event=asset.hostname,
            account_name=alice.account_name,
            auth_source=alice.auth_source,
            platform=asset.platform,
            native_id=alice.native_id,
            event_type=LifecycleEventType.baseline,
            detected_at=NOW,
            privilege_classification_at_event=alice.privilege_classification,
            is_privileged_at_event=False,
            principal_type_at_event=alice.principal_type,
            enabled_status_at_event=alice.enabled_status,
            risk_at_event="low",
            collection_mode="live",
            disposition=EventDisposition.not_applicable,
        )
    )
    db_session.flush()
    prior = load_prior_account_state(db_session, asset.id)

    _record(db_session, asset, [alice], prior, now=NOW + timedelta(hours=1))

    state = (
        db_session.query(LifecycleAccountState)
        .filter_by(asset_id=asset.id, account_name="bob")
        .one()
    )
    assert state.native_id == "SID-B"
    assert state.lifecycle_state == "disappeared"


def test_missing_native_id_does_not_erase_last_stable_identity(db_session):
    asset = Asset(hostname="intermittent-native-id", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    account = _account(asset, native_id="SID-A")
    account.collection_mode = "live"
    db_session.add(account)
    db_session.flush()
    _record(
        db_session,
        asset,
        [account],
        PriorState(known={}, previously_gone=set()),
        is_first_scan=True,
    )

    account.native_id = None
    prior = load_prior_account_state(db_session, asset.id)
    assert _record(db_session, asset, [account], prior, now=NOW + timedelta(hours=1)) == {}
    state = db_session.query(LifecycleAccountState).one()
    assert state.native_id == "SID-A"

    account.native_id = "SID-B"
    prior = load_prior_account_state(db_session, asset.id)
    counts = _record(db_session, asset, [account], prior, now=NOW + timedelta(hours=2))
    assert counts == {"disappeared": 1, "created": 1}


def test_authoritative_baseline_does_not_seed_unobserved_stale_accounts(db_session):
    asset = Asset(hostname="clean-baseline", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    observed = _account(asset, "observed", "SID-O")
    stale = _account(asset, "stale", "SID-S")
    observed.collection_mode = stale.collection_mode = "live"
    db_session.add_all([observed, stale])
    db_session.flush()
    prior = load_prior_account_state(db_session, asset.id)

    _record(db_session, asset, [observed], prior, is_first_scan=True)

    states = {
        row.account_name: row.lifecycle_state
        for row in db_session.query(LifecycleAccountState).all()
    }
    assert states == {"observed": "present"}
