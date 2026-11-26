"""Lifecycle failures are isolated from successful inventory persistence."""

from datetime import UTC, datetime

from sqlalchemy.dialects import postgresql

from app.collectors.base import CollectionResult, NormalizedAccount
from app.models.account import Account
from app.models.asset import Asset
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    JobStatus,
    Platform,
    PrincipalType,
    PrivilegeClass,
)
from app.models.job import DiscoveryJob, DiscoveryJobTarget
from app.models.notification import Notification
from app.services import scan_service


def test_asset_claim_statement_uses_row_lock():
    statement = scan_service._asset_claim_statement("00000000-0000-0000-0000-000000000001")
    compiled = str(statement.compile(dialect=postgresql.dialect()))
    assert "FOR UPDATE" in compiled


def test_lifecycle_failure_keeps_inventory_and_successful_target(db_session, monkeypatch):
    asset = Asset(hostname="lifecycle-nonfatal", platform=Platform.windows)
    job = DiscoveryJob(scope_description="one", scope={"credential_mode": "asset"})
    db_session.add_all([asset, job])
    db_session.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.commit()

    class SuccessfulCollector:
        def collect(self, target, credential):
            return CollectionResult(
                platform=Platform.windows,
                probes=[],
                accounts=[],
                account_enumeration_complete=True,
            )

    def persist_inventory(db, asset, result, raw_evidence_refs=None):
        account = Account(
            asset_id=asset.id,
            platform=asset.platform,
            source_type="windows_local",
            account_name="persisted",
            auth_source=AuthSource.local,
            principal_type=PrincipalType.human,
            enabled_status=EnabledStatus.enabled,
            privilege_classification=PrivilegeClass.non_privileged,
            discovered_at=datetime.now(UTC),
        )
        db.add(account)
        db.flush()
        return [account], []

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: SuccessfulCollector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda db, asset: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})
    monkeypatch.setattr(scan_service, "_persist_raw", lambda *args, **kwargs: [])
    monkeypatch.setattr(scan_service, "_upsert_accounts", persist_inventory)
    monkeypatch.setattr(scan_service, "_evaluate_and_write_findings", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan_service, "_generate_password_never_expires_findings", lambda *args, **kwargs: 0)
    monkeypatch.setattr(
        scan_service,
        "record_lifecycle_events",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("lifecycle broke")),
    )

    scan_service.run_target(db_session, target.id)
    db_session.commit()
    db_session.expire_all()

    stored_target = db_session.get(DiscoveryJobTarget, target.id)
    assert stored_target.status == JobStatus.success
    assert stored_target.stats["lifecycle_status"] == "failed"
    assert "lifecycle broke" in stored_target.stats["lifecycle_error"]
    assert db_session.query(Account).filter_by(account_name="persisted").count() == 1
    assert db_session.query(Notification).filter_by(kind="lifecycle.processing_failed").count() == 1


def test_lifecycle_failure_does_not_mutate_account_lifecycle_state(db_session, monkeypatch):
    asset = Asset(hostname="lifecycle-state-savepoint", platform=Platform.windows)
    account = Account(
        asset=asset,
        platform=Platform.windows,
        source_type="windows_local",
        account_name="alice",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        collection_mode="live",
        lifecycle_state="disappeared",
        native_id="SID-A",
        discovered_at=datetime.now(UTC),
    )
    job = DiscoveryJob(scope_description="one", scope={"credential_mode": "asset"})
    db_session.add_all([asset, account, job])
    db_session.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.commit()

    class SuccessfulCollector:
        def collect(self, target, credential):
            return CollectionResult(
                platform=Platform.windows,
                probes=[],
                accounts=[
                    NormalizedAccount(
                        account_name="alice",
                        source_type="windows_local",
                        auth_source=AuthSource.local,
                        principal_type=PrincipalType.human,
                        enabled_status=EnabledStatus.enabled,
                        native_id="SID-A",
                    )
                ],
            )

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: SuccessfulCollector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda db, asset: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})
    monkeypatch.setattr(scan_service, "_persist_raw", lambda *args, **kwargs: ["raw-ref"])
    monkeypatch.setattr(scan_service, "_evaluate_and_write_findings", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan_service, "_generate_password_never_expires_findings", lambda *args, **kwargs: 0)
    monkeypatch.setattr(
        scan_service,
        "get_settings",
        lambda: type("Settings", (), {"collector_mode": "live"})(),
    )
    monkeypatch.setattr(
        scan_service,
        "record_lifecycle_events",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("lifecycle broke")),
    )

    scan_service.run_target(db_session, target.id)
    db_session.commit()
    db_session.expire_all()

    assert db_session.get(Account, account.id).lifecycle_state == "disappeared"
