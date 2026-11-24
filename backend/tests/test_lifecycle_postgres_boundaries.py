"""PostgreSQL-only evidence for asset locks and lifecycle savepoint isolation."""

import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.collectors.base import CollectionResult
from app.models.account_lifecycle import AccountLifecycleEvent
from app.models.asset import Asset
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
from app.models.job import DiscoveryJob, DiscoveryJobTarget
from app.services import connector_result_ingestion, scan_service

URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
EXPECTED_DATABASE = "lifecycle_backfill_test"
BACKEND_DIR = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def postgres_url():
    url = os.environ.get(URL_ENV)
    if not url:
        pytest.skip(f"set {URL_ENV} to run PostgreSQL lifecycle boundary coverage")
    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql" or parsed.database != EXPECTED_DATABASE:
        pytest.fail(f"{URL_ENV} must target disposable database {EXPECTED_DATABASE!r}")
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND_DIR,
        env=os.environ | {"APP_ENV": "test", "DATABASE_URL": url},
        check=True,
        capture_output=True,
        text=True,
    )
    return url


@pytest.mark.integration
def test_asset_claim_serializes_different_targets_for_same_asset(postgres_url):
    engine = create_engine(postgres_url)
    Session = sessionmaker(bind=engine)
    seed = Session()
    asset = Asset(hostname=f"lock-{uuid.uuid4()}", platform=Platform.windows)
    seed.add(asset)
    seed.commit()
    asset_id = asset.id
    first = Session()
    second = Session()
    try:
        first.execute(scan_service._asset_claim_statement(asset_id)).scalar_one()
        second.connection().exec_driver_sql("SET LOCAL lock_timeout = '200ms'")
        with pytest.raises(OperationalError) as exc:
            second.execute(scan_service._asset_claim_statement(asset_id)).scalar_one()
        assert getattr(exc.value.orig, "sqlstate", None) == "55P03"
        second.rollback()
        first.commit()
        assert (
            second.execute(scan_service._asset_claim_statement(asset_id)).scalar_one().id
            == asset_id
        )
        second.rollback()
    finally:
        first.close()
        second.close()
        cleanup = Session()
        cleanup.query(Asset).filter(Asset.id == asset_id).delete()
        cleanup.commit()
        cleanup.close()
        seed.close()
        engine.dispose()


@pytest.mark.integration
def test_connector_fallback_identity_serializes_first_sighting(postgres_url):
    engine = create_engine(postgres_url)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    hostname = f"connector-fallback-{uuid.uuid4()}"
    target = {
        "hostname": hostname,
        "platform": "windows",
        "status": "success",
    }
    first = Session()
    second = Session()
    try:
        first_asset = connector_result_ingestion._claim_connector_targets(first, [target])[0][1]
        second.connection().exec_driver_sql("SET LOCAL lock_timeout = '200ms'")
        with pytest.raises(OperationalError) as exc:
            connector_result_ingestion._claim_connector_targets(second, [target])
        assert getattr(exc.value.orig, "sqlstate", None) == "55P03"
        second.rollback()

        first.commit()
        second_asset = connector_result_ingestion._claim_connector_targets(second, [target])[0][1]
        assert second_asset.id == first_asset.id
        second.commit()

        verify = Session()
        try:
            assert verify.query(Asset).filter_by(hostname=hostname).count() == 1
        finally:
            verify.query(Asset).filter_by(hostname=hostname).delete()
            verify.commit()
            verify.close()
    finally:
        first.close()
        second.close()
        engine.dispose()


@pytest.mark.integration
def test_postgres_lifecycle_constraint_failure_is_nonfatal(postgres_url, monkeypatch):
    engine = create_engine(postgres_url)
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    db = Session()
    asset = Asset(hostname=f"savepoint-{uuid.uuid4()}", platform=Platform.windows)
    job = DiscoveryJob(
        scope_description="pg lifecycle savepoint", scope={"credential_mode": "none"}
    )
    db.add_all([asset, job])
    db.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db.add(target)
    db.commit()

    class Collector:
        def collect(self, target, credential):
            return CollectionResult(
                platform=Platform.windows,
                probes=[],
                accounts=[],
                account_enumeration_complete=True,
            )

    def persist_inventory(session, claimed_asset, result, raw_evidence_refs=None):
        account_id = uuid.uuid4()
        session.execute(
            text(
                "INSERT INTO accounts_normalized ("
                "id, asset_id, platform, source_type, account_name, auth_source, "
                "principal_type, enabled_status, privilege_classification, discovered_at"
                ") VALUES ("
                ":id, :asset_id, 'windows', 'windows_local', :account_name, 'local', "
                "'human', 'enabled', 'non_privileged', :discovered_at)"
            ),
            {
                "id": account_id,
                "asset_id": claimed_asset.id,
                "account_name": "survives-lifecycle-error",
                "discovered_at": datetime.now(UTC),
            },
        )
        row = SimpleNamespace(
            id=account_id,
            account_name="survives-lifecycle-error",
            auth_source=AuthSource.local,
        )
        return [row], []

    def invalid_lifecycle(session, **kwargs):
        account = kwargs["accounts"][0]
        session.add(
            AccountLifecycleEvent(
                account_id=account.id,
                asset_id=asset.id,
                # Deliberately omit the non-null immutable asset snapshots.
                account_name=account.account_name,
                auth_source=AuthSource.local,
                platform=Platform.windows,
                event_type=LifecycleEventType.created,
                detected_at=datetime.now(UTC),
                privilege_classification_at_event=PrivilegeClass.non_privileged,
                is_privileged_at_event=False,
                principal_type_at_event=PrincipalType.human,
                enabled_status_at_event=EnabledStatus.enabled,
                risk_at_event=EventRisk.low,
                disposition=EventDisposition.pending,
            )
        )
        session.flush()

    monkeypatch.setattr(scan_service, "get_collector", lambda platform: Collector())
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda *args: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda *args: {})
    monkeypatch.setattr(scan_service, "_persist_raw", lambda *args: [])
    monkeypatch.setattr(scan_service, "_upsert_accounts", persist_inventory)
    monkeypatch.setattr(scan_service, "_evaluate_and_write_findings", lambda *args, **kwargs: None)
    monkeypatch.setattr(scan_service, "_generate_password_never_expires_findings", lambda *args, **kwargs: 0)
    monkeypatch.setattr(scan_service, "record_lifecycle_events", invalid_lifecycle)

    try:
        scan_service.run_target(db, target.id)
        db.commit()
        db.expire_all()
        assert db.get(DiscoveryJobTarget, target.id).status == JobStatus.success
        assert db.get(DiscoveryJobTarget, target.id).stats["lifecycle_status"] == "failed"
        assert (
            db.execute(
                text(
                    "SELECT count(*) FROM accounts_normalized "
                    "WHERE account_name = 'survives-lifecycle-error'"
                )
            ).scalar_one()
            == 1
        )
        assert (
            db.query(AccountLifecycleEvent)
            .filter_by(account_name="survives-lifecycle-error")
            .count()
            == 0
        )
    finally:
        db.query(Asset).filter(Asset.id == asset.id).delete()
        db.query(DiscoveryJob).filter(DiscoveryJob.id == job.id).delete()
        db.commit()
        db.close()
        engine.dispose()
