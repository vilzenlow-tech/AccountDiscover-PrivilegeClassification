"""Transaction-boundary regression coverage for target execution claims."""

from app.collectors.base import CollectionResult
from app.models.account import DiscoveryResultRaw
from app.models.asset import Asset
from app.models.enums import JobStatus, Platform
from app.models.job import DiscoveryJob, DiscoveryJobTarget
from app.services import scan_service


def test_failed_scan_keeps_outer_claim_and_rolls_back_only_savepoint(db_session, monkeypatch):
    asset = Asset(hostname="savepoint-failure", platform=Platform.windows)
    job = DiscoveryJob(scope_description="one", scope={"credential_mode": "asset"})
    db_session.add_all([asset, job])
    db_session.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.commit()

    nested_contexts = []
    real_begin_nested = db_session.begin_nested
    real_rollback = db_session.rollback
    rollback_calls = []

    class NestedTransaction:
        def __init__(self, transaction):
            self.transaction = transaction
            self.rolled_back = False

        @property
        def is_active(self):
            return self.transaction.is_active

        def commit(self):
            return self.transaction.commit()

        def rollback(self):
            self.rolled_back = True
            return self.transaction.rollback()

    def begin_nested():
        transaction = NestedTransaction(real_begin_nested())
        nested_contexts.append(transaction)
        return transaction

    def rollback():
        rollback_calls.append(1)
        return real_rollback()

    class FailingCollector:
        def collect(self, target, credential):
            raise RuntimeError("collector failed")

    monkeypatch.setattr(db_session, "begin_nested", begin_nested)
    monkeypatch.setattr(db_session, "rollback", rollback)
    monkeypatch.setattr(scan_service, "get_collector", lambda platform: FailingCollector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda db, asset: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})

    scan_service.run_target(db_session, target.id)

    assert len(nested_contexts) == 1
    assert nested_contexts[0].rolled_back is True
    assert rollback_calls == []
    assert db_session.get(DiscoveryJobTarget, target.id).status == JobStatus.failed

    db_session.commit()
    assert db_session.get(DiscoveryJobTarget, target.id).status == JobStatus.failed


def test_deactive_savepoint_is_cleaned_before_failed_status_flush(db_session, monkeypatch):
    asset = Asset(hostname="deactive-savepoint", platform=Platform.windows)
    job = DiscoveryJob(scope_description="one", scope={"credential_mode": "asset"})
    db_session.add_all([asset, job])
    db_session.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db_session.add(target)
    db_session.commit()

    nested_transactions = []
    real_begin_nested = db_session.begin_nested
    real_rollback = db_session.rollback
    rollback_calls = []

    class NestedTransaction:
        def __init__(self, transaction):
            self.transaction = transaction
            self.rolled_back = False

        @property
        def is_active(self):
            return self.transaction.is_active

        def commit(self):
            return self.transaction.commit()

        def rollback(self):
            self.rolled_back = True
            return self.transaction.rollback()

    def begin_nested():
        transaction = NestedTransaction(real_begin_nested())
        nested_transactions.append(transaction)
        return transaction

    def rollback():
        rollback_calls.append(1)
        return real_rollback()

    class SuccessfulCollector:
        def collect(self, target, credential):
            return CollectionResult(platform=Platform.windows, probes=[], accounts=[])

    def invalid_persist(db, job_target_id, result):
        db.add(
            DiscoveryResultRaw(
                job_target_id=job_target_id,
                probe_key="invalid",
                command="invalid",
                collected_at=None,
            )
        )
        db.flush()
        return []

    monkeypatch.setattr(db_session, "begin_nested", begin_nested)
    monkeypatch.setattr(db_session, "rollback", rollback)
    monkeypatch.setattr(scan_service, "get_collector", lambda platform: SuccessfulCollector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda db, asset: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda db, asset: {})
    monkeypatch.setattr(scan_service, "_persist_raw", invalid_persist)

    scan_service.run_target(db_session, target.id)

    assert nested_transactions[0].rolled_back is True
    assert rollback_calls == []
    assert db_session.get(DiscoveryJobTarget, target.id).status == JobStatus.failed

    db_session.commit()
    assert db_session.get(DiscoveryJobTarget, target.id).status == JobStatus.failed
