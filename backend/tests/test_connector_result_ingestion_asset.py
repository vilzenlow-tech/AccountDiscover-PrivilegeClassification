"""Agent result asset identity must survive duplicate hostnames.

Agent results produced by the shared discovery-core runtime carry
``account_enumeration_complete``; only a literal True may mark accounts removed.
"""
from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

import app.models  # noqa: F401 - register mapped tables
from app.db import Base
from app.models.account import Account
from app.models.account_lifecycle import AccountLifecycleEvent
from app.models.asset import Asset
from app.models.connector_agent import ConnectorAgent, ConnectorAgentJob, ConnectorAgentResult
from app.models.enums import ConnectorAgentStatus, LifecycleEventType, Platform
from app.services.connector_result_ingestion import (
    _claim_connector_targets,
    _upsert_asset,
    ingest_connector_result,
)

ROOT = "root:x:0:0:root:/root:/bin/bash"
SVC_OLD = "svc_old:x:1001:1001::/home/svc_old:/sbin/nologin"


def test_agent_result_uses_asset_id_when_hostname_is_ambiguous():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        first = Asset(hostname="192.168.7.130", platform=Platform.mongodb, discovery_enabled=True)
        rhel = Asset(hostname="192.168.7.130", platform=Platform.rhel, discovery_enabled=True)
        db.add_all([first, rhel])
        db.flush()

        # Resolution and payload application are split so the payload is only
        # applied to the claimed (row-locked) asset; exercise the claim path.
        [(_, chosen)] = _claim_connector_targets(db, [{
            "status": "success",
            "asset_id": str(rhel.id), "hostname": "192.168.7.130",
            "ip_address": "192.168.7.130", "platform": "rhel",
        }])

        assert chosen.id == rhel.id
        assert chosen.connection_type == "connector_agent"
        assert first.platform == Platform.mongodb
        assert first.connection_type is None
    engine.dispose()


def test_agent_result_rejects_invalid_or_mismatched_asset_id():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        rhel = Asset(hostname="192.168.7.130", platform=Platform.rhel, discovery_enabled=True)
        db.add(rhel)
        db.flush()

        with pytest.raises(ValueError, match="platform does not match"):
            _upsert_asset(db, {"asset_id": str(rhel.id), "hostname": rhel.hostname, "platform": "mongodb"})
        with pytest.raises(ValueError, match="unknown asset_id"):
            _upsert_asset(db, {"asset_id": str(uuid.uuid4()), "hostname": rhel.hostname, "platform": "rhel"})
    engine.dispose()


def _collect_agent_target(monkeypatch, asset, passwd, *, passwd_exit=0):
    """Run the real discovery-core agent runtime against an offline local runner."""
    from adpct_discovery import runtime
    from adpct_discovery.transports import local_unix

    outputs = {
        "getent passwd": (passwd + "\n", passwd_exit),
        "getent group": ("root:x:0:root\n", 0),
        "cat /etc/sudoers 2>/dev/null || true": ("root ALL=(ALL) ALL\n", 0),
        "lastlog 2>/dev/null || true": ("root pts/0 1.2.3.4 Mon Jan  1 00:00:00 +0000 2026\n", 0),
    }

    class Runner:
        observed_fingerprint = None

        def __init__(self, **kwargs):
            self.failures = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def run_result(self, command):
            if "/etc/shadow" in command:
                return SimpleNamespace(stdout="root:active:20000:90:\nsvc_old:active:20000:90:\n", exit_code=0)
            stdout, code = outputs.get(command, ("", 0))
            return SimpleNamespace(stdout=stdout, exit_code=code)

        def run(self, command):
            return self.run_result(command).stdout

    monkeypatch.setattr(local_unix, "validate_local_target", lambda spec: None)
    monkeypatch.setattr(local_unix, "LocalRunner", Runner)
    return runtime.collect_target(
        {"asset_id": str(asset.id), "hostname": "localhost", "platform": "rhel", "execution_mode": "local"},
        None,
        {"scan_type": "full_discovery"},
    )


def agent_result(db, agent, target):
    job = ConnectorAgentJob(agent_id=agent.id, payload={"targets": [{"asset_id": target["asset_id"]}]})
    db.add(job)
    db.flush()
    result = ConnectorAgentResult(
        agent_id=agent.id, job_id=job.id, is_complete=True,
        payload={"status": target["status"], "target_results": [target]},
    )
    db.add(result)
    db.flush()
    return result


def lifecycle_events(db, kind):
    return db.query(AccountLifecycleEvent).filter_by(event_type=kind).all()


@pytest.fixture
def asset_with_account(db_session, monkeypatch):
    """A live agent baseline (complete, full plan) holding root and svc_old."""
    asset = Asset(hostname="agent-lifecycle", platform=Platform.rhel)
    agent = ConnectorAgent(name="lifecycle-agent", status=ConnectorAgentStatus.approved)
    db_session.add_all([asset, agent])
    db_session.flush()
    baseline = _collect_agent_target(monkeypatch, asset, ROOT + "\n" + SVC_OLD)
    assert baseline["account_enumeration_complete"] is True
    assert baseline["full_enumeration"] is True
    ingest_connector_result(db_session, agent_result(db_session, agent, baseline))
    db_session.flush()
    assert len(lifecycle_events(db_session, LifecycleEventType.baseline)) == 2
    return SimpleNamespace(asset=asset, agent=agent)


def test_agent_result_without_flag_never_marks_removed(db_session, asset_with_account, monkeypatch):
    target = _collect_agent_target(monkeypatch, asset_with_account.asset, ROOT)
    del target["account_enumeration_complete"]  # an older agent omits the flag

    ingest_connector_result(db_session, agent_result(db_session, asset_with_account.agent, target))
    db_session.flush()

    assert lifecycle_events(db_session, LifecycleEventType.disappeared) == []
    assert db_session.query(Account).filter_by(account_name="svc_old").one().lifecycle_state == "present"


def test_agent_result_with_flag_marks_missing_account_removed(db_session, asset_with_account, monkeypatch):
    target = _collect_agent_target(monkeypatch, asset_with_account.asset, ROOT)
    assert target["account_enumeration_complete"] is True

    ingest_connector_result(db_session, agent_result(db_session, asset_with_account.agent, target))
    db_session.flush()

    assert [e.account_name for e in lifecycle_events(db_session, LifecycleEventType.disappeared)] == ["svc_old"]


@pytest.mark.parametrize("passwd_exit", [2, 124, 255], ids=["exit-2", "timeout", "transport"])
def test_agent_enumeration_failing_partway_never_marks_removed(
    db_session, asset_with_account, monkeypatch, passwd_exit
):
    # getent passwd printed part of the list and then failed (or timed out).
    target = _collect_agent_target(monkeypatch, asset_with_account.asset, ROOT, passwd_exit=passwd_exit)
    assert target["account_enumeration_complete"] is False
    assert target["status"] in {"success", "partial_success"}

    ingest_connector_result(db_session, agent_result(db_session, asset_with_account.agent, target))
    db_session.flush()

    assert lifecycle_events(db_session, LifecycleEventType.disappeared) == []
    assert db_session.query(Account).filter_by(account_name="svc_old").one().lifecycle_state == "present"
