"""Incomplete central observations must not revoke established evidence."""
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

import app.models  # noqa: F401
from app.collectors.base import CollectionResult, NormalizedAccount, NormalizedEntitlement, ProbeResult
from app.db import Base
from app.models.account import Account, AccountEntitlement, DiscoveryResultRaw
from app.models.account_lifecycle import AccountLifecycleEvent
from app.models.asset import Asset
from app.models.enums import (AuthSource, EnabledStatus, EventDisposition, JobStatus, LifecycleEventType,
    Platform, PrincipalType, PrivilegeClass)
from app.models.finding import PrivilegeFinding
from app.models.job import DiscoveryJob, DiscoveryJobTarget
from app.models.notification import Notification
from app.models.password_policy import AccountPolicyException, PasswordPolicyFinding
from app.models.rule import ClassificationRule
from app.services import scan_persistence, scan_service


@pytest.fixture
def db():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine, expire_on_commit=False) as session:
        yield session
    engine.dispose()


def setup(db, platform=Platform.postgresql, scan_type="full_discovery"):
    asset = Asset(hostname="observed-host", platform=platform, tags={"scan_type": "wrong"})
    job = DiscoveryJob(scope_description="one", scope={"scan_type": scan_type})
    db.add_all([asset, job])
    db.flush()
    target = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=platform)
    rules = [ClassificationRule(rule_key=name, name=name, predicate={"entitlement_kind_is": name},
             classify_as=cls, confidence=90, explanation_template="{account}")
             for name, cls in (("admin", PrivilegeClass.full_admin), ("operator", PrivilegeClass.operator_high_impact))]
    db.add_all([target, *rules])
    db.flush()
    return asset, job, target


def old_account(db, asset):
    account = Account(asset_id=asset.id, platform=asset.platform, account_name="established",
        source_type="test", auth_source=AuthSource.local, principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled, owner="owner", password_never_expires=True,
        privilege_classification=PrivilegeClass.full_admin, privilege_confidence=99, risk_score=100,
        discovered_at=datetime.now(UTC), last_login=datetime.now(UTC),
        evidence_summary={"previous": True}, raw_evidence_refs=["previous-evidence"])
    db.add(account)
    db.flush()
    db.add(AccountEntitlement(account_id=account.id, kind="admin", name="prior-admin"))
    db.flush()
    return account


def observation(name="established", kind="operator", **kwargs):
    return NormalizedAccount(name, "test", auth_source=AuthSource.local,
        last_login=datetime.now(UTC), entitlements=[NormalizedEntitlement(kind, "observed")], **kwargs)


def run(db, target, monkeypatch, accounts, complete=False, enumeration_complete=False):
    probe = ProbeResult("observed", "read metadata", 0, None, {}, 0, datetime.now(UTC))
    result = CollectionResult(target.platform, [probe], accounts)
    # Assignment keeps the regression executable before the new dataclass field exists.
    result.entitlements_complete = complete
    result.account_enumeration_complete = enumeration_complete
    def collect(spec, credential):
        assert spec.options["scan_type"] == target.job.scope["scan_type"]
        return result
    collector = SimpleNamespace(collect=collect, account_enumeration_probes=("observed",))
    monkeypatch.setattr(scan_service, "get_collector", lambda platform: collector)
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda *args: None)
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda *args: {"scan_type": "also-wrong"})
    scan_service.run_target(db, target.id)


def test_partial_preserves_grants_fields_winners_and_hygiene(db, monkeypatch):
    asset, job, target = setup(db)
    account = old_account(db, asset)
    from app.services.scan_persistence import _generate_password_never_expires_findings
    _generate_password_never_expires_findings(db, asset, [account],
        [observation(password_never_expires=True, enabled_status=EnabledStatus.enabled)])
    old_policy_finding = db.query(PasswordPolicyFinding).one().id
    run(db, target, monkeypatch, [observation()])
    assert target.status == JobStatus.partial_success
    assert account.privilege_classification == PrivilegeClass.full_admin
    assert (account.privilege_confidence, account.risk_score) == (99, 100)
    assert account.enabled_status == EnabledStatus.enabled
    assert account.principal_type == PrincipalType.human
    assert account.owner == "owner" and account.password_never_expires is True
    assert account.evidence_summary["previous"] is True
    assert "previous-evidence" in account.raw_evidence_refs
    assert {row.kind for row in db.query(AccountEntitlement).filter_by(account_id=account.id)} == {"admin", "operator"}
    assert not db.query(PrivilegeFinding).filter_by(job_id=job.id, is_winning=True).all()
    assert db.get(PasswordPolicyFinding, old_policy_finding) is not None
    assert db.query(Notification).count() == 0


def test_partial_still_classifies_new_admin_and_updates_accounts_without_ungated_alert(db, monkeypatch):
    asset, job, target = setup(db)
    old = old_account(db, asset)
    run(db, target, monkeypatch, [observation(enabled_status=EnabledStatus.locked),
        observation("new-admin", "admin", enabled_status=EnabledStatus.enabled)])
    assert target.status == JobStatus.partial_success
    assert old.enabled_status == EnabledStatus.locked
    new = db.query(Account).filter_by(account_name="new-admin").one()
    assert new.privilege_classification == PrivilegeClass.full_admin
    assert db.query(PrivilegeFinding).filter_by(account_id=new.id, is_winning=True).one().classification == PrivilegeClass.full_admin
    # New-admin alerts come only from the gated lifecycle path (live scans after a
    # baseline); this mock-mode first scan must not raise the legacy ungated alert.
    assert db.query(Notification).count() == 0


def test_live_partial_scan_after_baseline_alerts_once_on_new_privileged_account(db, monkeypatch):
    live = SimpleNamespace(collector_mode="live")
    monkeypatch.setattr(scan_service, "get_settings", lambda: live)
    monkeypatch.setattr(scan_persistence, "get_settings", lambda: live)
    asset, job, target = setup(db)
    # A complete, authoritative live scan establishes the lifecycle baseline quietly.
    run(db, target, monkeypatch, [observation()], complete=True, enumeration_complete=True)
    assert target.status == JobStatus.success
    assert db.query(Notification).count() == 0

    second = DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform)
    db.add(second)
    db.flush()
    # Partial entitlements and incomplete enumeration: creations are still reported.
    run(db, second, monkeypatch, [observation(), observation("new-admin", "admin")])
    assert second.status == JobStatus.partial_success
    assert second.stats["lifecycle_status"] == "success"
    alert = db.query(Notification).one()
    assert alert.kind == "lifecycle.privileged_account_created"
    assert alert.context["account_name"] == "new-admin"
    created = db.query(AccountLifecycleEvent).filter_by(event_type=LifecycleEventType.created).one()
    assert (created.account_name, created.disposition) == ("new-admin", EventDisposition.pending)


def test_partial_preserves_false_defaults_but_accepts_numeric_zero_evidence(db, monkeypatch):
    asset, job, target = setup(db)
    account = old_account(db, asset)
    account.evidence_summary = {"uid": 1000, "sudo_broad": True}
    run(db, target, monkeypatch, [observation(evidence_summary={"uid": 0, "sudo_broad": False})])
    assert account.evidence_summary == {"uid": 0, "sudo_broad": True}


def test_complete_scan_replaces_grants_and_can_downgrade(db, monkeypatch):
    asset, job, target = setup(db)
    account = old_account(db, asset)
    run(db, target, monkeypatch, [observation()], complete=True)
    assert target.status == JobStatus.success
    assert account.privilege_classification == PrivilegeClass.operator_high_impact
    assert {row.kind for row in db.query(AccountEntitlement).filter_by(account_id=account.id)} == {"operator"}
    assert db.query(PrivilegeFinding).filter_by(job_id=job.id, is_winning=True).count() == 1
    assert db.query(AccountPolicyException).count() == 0


@pytest.mark.parametrize("statuses,expected", [
    ([JobStatus.success, JobStatus.partial_success, JobStatus.failed], JobStatus.partial_success),
    ([JobStatus.partial_success], JobStatus.partial_success),
    ([JobStatus.success], JobStatus.success),
])
def test_actual_worker_finalizes_partial_terminal_targets(db, monkeypatch, statuses, expected):
    from contextlib import nullcontext
    from app.workers import tasks
    asset, job, target = setup(db)
    target.status = statuses[0]
    for status in statuses[1:]:
        db.add(DiscoveryJobTarget(job_id=job.id, asset_id=asset.id, platform=asset.platform, status=status))
    db.commit()
    monkeypatch.setattr(tasks, "SessionLocal", lambda: nullcontext(db))
    monkeypatch.setattr(scan_service, "run_target", lambda *args: None)
    tasks.run_target_task.run(str(target.id))
    assert job.status == expected
    assert job.finished_at is not None
    assert job.totals == {"total": len(statuses), "success": statuses.count(JobStatus.success),
        "partial": statuses.count(JobStatus.partial_success), "failed": statuses.count(JobStatus.failed)}


@pytest.mark.parametrize("current_class", [None, PrivilegeClass.operator_high_impact, PrivilegeClass.non_privileged])
def test_partial_delta_does_not_infer_removed_or_downgraded_privilege(db, current_class):
    asset, baseline, target = setup(db)
    account = old_account(db, asset)
    current = DiscoveryJob(scope_description="partial", scope={})
    db.add(current)
    db.flush()
    db.add(DiscoveryJobTarget(job_id=current.id, asset_id=asset.id, platform=asset.platform, status=JobStatus.partial_success))
    rule = db.query(ClassificationRule).first()
    for job_id, cls in [(baseline.id, PrivilegeClass.full_admin), (current.id, current_class)]:
        if cls is not None:
            db.add(PrivilegeFinding(job_id=job_id, account_id=account.id, rule_id=rule.id,
                rule_key=rule.rule_key, rule_version=1, classification=cls, confidence=90, risk_score=90,
                is_winning=True, direct=True, explanation="test", evaluated_at=datetime.now(UTC)))
    db.flush()
    assert scan_service.compute_delta(db, baseline.id, current.id) == []


def test_linux_basic_adapter_never_authorizes_entitlement_replacement(monkeypatch):
    from app.collectors._portable import collect_live
    from app.collectors.base import Credential, Target
    from adpct_discovery import runtime
    from adpct_discovery.contracts import CollectionResult as SharedResult
    from adpct_discovery.enums import Platform as SharedPlatform
    from adpct_discovery.probes import probe
    shared = SharedResult(SharedPlatform.rhel,
        [probe(key, key, []) for key in ("getent_passwd", "getent_group")], [])
    monkeypatch.setattr(runtime, "collector_for", lambda *a: SimpleNamespace(collect_live=lambda *a: shared))
    result = collect_live(Target("id", "host", None, None, None, Platform.rhel,
        {"scan_type": "basic_discovery"}), Credential("audit", "password", "secret"))
    assert result.entitlements_complete is False
    assert CollectionResult(Platform.rhel, [], []).entitlements_complete is True


def test_failed_postgres_metadata_is_partial_through_real_adapter(db, monkeypatch):
    import sys
    from app.collectors.postgresql import PostgreSQLCollector
    asset, job, target = setup(db)
    account = old_account(db, asset)
    account.auth_source = AuthSource.db_native
    class Cursor:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def execute(self, query):
            if "pg_auth_members" in query: raise RuntimeError("permission denied")
        def fetchall(self): return [("established", False, True, False, False, True, False, False, -1, None)]
    class Connection:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def cursor(self): return Cursor()
    monkeypatch.setitem(sys.modules, "psycopg", SimpleNamespace(connect=lambda **kwargs: Connection()))
    monkeypatch.setattr(scan_service, "get_collector", lambda *args: SimpleNamespace(collect=PostgreSQLCollector().collect_live))
    from app.collectors.base import Credential
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda *args: Credential("audit", "password", "secret"))
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda *args: {})
    scan_service.run_target(db, target.id)
    assert target.status == JobStatus.partial_success
    assert account.privilege_classification == PrivilegeClass.full_admin
    assert db.query(AccountEntitlement).filter_by(account_id=account.id, kind="admin").count() == 1
    assert db.query(DiscoveryResultRaw).filter_by(job_target_id=target.id, probe_key="pg_auth_members").one().exit_code == 1


@pytest.mark.parametrize("scan_type", ["basic_discovery", "full_discovery"])
def test_linux_basic_and_nonroot_scans_update_accounts_without_revoking_grants(db, monkeypatch, scan_type):
    from app.collectors.rhel import RHELCollector
    from app.collectors.base import Credential
    from adpct_discovery.transports import ssh
    asset, job, target = setup(db, Platform.rhel, scan_type)
    account = old_account(db, asset)
    last_login = account.last_login
    commands = []
    class Runner:
        observed_fingerprint = None
        failures = []
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def run(self, command):
            commands.append(command)
            return {"getent passwd": "established:x:1000:1000::/home/established:/bin/bash\nnew-user:x:1001:1001::/home/new-user:/bin/bash",
                    "getent group": "observed-group:x:1000:established"}.get(command, "")
    monkeypatch.setattr(ssh, "SSHRunner", Runner)
    monkeypatch.setattr(scan_service, "get_collector", lambda *args: SimpleNamespace(collect=RHELCollector().collect_live))
    monkeypatch.setattr(scan_service, "_resolve_credential", lambda *args: Credential("audit", "password", "secret"))
    monkeypatch.setattr(scan_service, "_get_connector_options", lambda *args: {})
    scan_service.run_target(db, target.id)
    assert target.status == JobStatus.partial_success
    assert account.last_login == last_login
    assert account.enabled_status == EnabledStatus.enabled
    assert account.evidence_summary["uid"] == 1000
    assert account.privilege_classification == PrivilegeClass.full_admin
    assert db.query(Account).filter_by(account_name="new-user").one().principal_type == PrincipalType.human
    assert {e.kind for e in db.query(AccountEntitlement).filter_by(account_id=account.id)} == {"admin", "unix_group"}
    if scan_type == "basic_discovery":
        assert commands == ["getent passwd", "getent group"]


@pytest.mark.parametrize("missing,warning,failed,expected", [
    (False, False, False, True), (True, False, False, False),
    (False, True, False, False), (False, False, True, False),
])
def test_adapter_complete_only_with_all_required_and_supplemental_probes(monkeypatch, missing, warning, failed, expected):
    from app.collectors._portable import collect_live
    from app.collectors.base import Credential, Target
    from adpct_discovery import runtime
    from adpct_discovery.contracts import CollectionResult as SharedResult
    from adpct_discovery.enums import Platform as SharedPlatform
    from adpct_discovery.probes import probe
    probes = [probe("pg_roles", "roles", [])]
    if not missing: probes.append(probe("pg_auth_members", "members", []))
    if failed: probes.append(probe("supplemental", "supplemental", [], exit_code=1))
    shared = SharedResult(SharedPlatform.postgresql, probes, [], warnings=["partial"] if warning else [])
    monkeypatch.setattr(runtime, "collector_for", lambda *a: SimpleNamespace(collect_live=lambda *a: shared))
    result = collect_live(Target("id", "host", None, None, None, Platform.postgresql), Credential("audit", "password", "secret"))
    assert result.entitlements_complete is expected
