"""Reference-only dispatch, job-bound credentials and verifiable result ingestion."""
import base64
import gzip
import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from tests.test_connector_agents import (
    engine, db, client, admin_token, auth, _make_approved_agent, _agent_headers,
)
from app.models.asset import Asset
from app.models.connector import Connector, Credential
from app.models.connector_agent import ConnectorAgentHeartbeat, ConnectorAgentJob, ConnectorAgentResult
from app.models.enums import Platform, ConnectorKind, VaultBackend, ConnectorAgentJobStatus


def setup_v2(db):
    agent, token = _make_approved_agent(db, str(uuid.uuid4()))
    credential = Credential(name=str(uuid.uuid4()), vault_backend=VaultBackend.local,
                            vault_ref="test-ref", username="reader", auth_method="password")
    db.add(credential)
    db.flush()
    connector = Connector(name=str(uuid.uuid4()), kind=ConnectorKind.oracle,
                          credential_id=credential.id, options={"service_name": "pdb"})
    db.add(connector)
    db.flush()
    asset = Asset(hostname="db-" + str(uuid.uuid4()), ip_address="192.0.2.20",
                  instance="pdb", port=1521, platform=Platform.oracle_db, connector_id=connector.id)
    db.add(asset)
    db.add(ConnectorAgentHeartbeat(agent_id=agent.id, received_at=datetime.now(UTC),
        payload={"discovery_schema_version": 2, "discovery_capabilities": [{
            "platform": "oracle_db", "modes": ["database"],
            "scan_types": ["credentialed_discovery", "full_discovery"], "available": True,
        }]}))
    db.commit()
    return agent, token, asset


def dispatch(client, auth, agent, asset, **overrides):
    payload = {"schema_version": 2, "scan_type": "credentialed_discovery",
               "scan_profile": "standard", "scan_mode": "safe", "collect_password_policy": False,
               "targets": [{"asset_id": str(asset.id), "execution_mode": "database"}]}
    payload.update(overrides)
    return client.post(f"/api/v1/connector-agents/{agent.id}/jobs",
                       json={"job_type": "discovery_credentialed", "payload": payload}, headers=auth)


def test_capabilities_and_authoritative_dispatch(client, db, auth):
    agent, token, asset = setup_v2(db)
    caps = client.get(f"/api/v1/connector-agents/{agent.id}/capabilities", headers=auth)
    assert caps.status_code == 200
    assert caps.json()["schema_version"] == 2
    response = dispatch(client, auth, agent, asset)
    assert response.status_code == 201, response.text
    queued = client.get(f"/api/v1/connector-agents/{agent.id}/jobs/pending", headers=_agent_headers(agent, token))
    target = queued.json()[0]["payload"]["targets"][0]
    assert target["hostname"] == asset.hostname
    assert target["instance"] == "pdb"
    assert target["credential_id"]
    assert "environment" in target
    assert target["tags"] == []
    assert "secret" not in json.dumps(response.json())


@pytest.mark.parametrize("override", [
    {"targets": [{"asset_id": "BAD", "execution_mode": "database"}]},
    {"secret": "never-store-me"}, {"scan_mode": "deep"}, {"scan_type": []}, {"scan_profile": {}},
])
def test_invalid_dispatch_rejected(client, db, auth, override):
    agent, token, asset = setup_v2(db)
    response = dispatch(client, auth, agent, asset, **override)
    assert response.status_code == 422
    assert db.query(ConnectorAgentJob).filter_by(agent_id=agent.id).count() == 0


def test_legacy_agent_cannot_receive_database_job(client, db, auth):
    agent, token, asset = setup_v2(db)
    db.query(ConnectorAgentHeartbeat).filter_by(agent_id=agent.id).delete()
    db.commit()
    assert dispatch(client, auth, agent, asset).status_code == 422


def test_capability_and_environment_policy_reject_dispatch(client, db, auth):
    agent, token, asset = setup_v2(db)
    assert dispatch(client, auth, agent, asset, targets=[{
        "asset_id": str(asset.id), "execution_mode": "local"}]).status_code == 422
    agent.settings.allowed_environments = ["production"]
    db.commit()
    assert dispatch(client, auth, agent, asset).status_code == 422


def test_scoped_credentials_require_active_job(client, db, auth, monkeypatch):
    from app.services import vault
    class TestVault:
        def resolve(self, ref):
            assert ref == "test-ref"
            return "transient-test-secret"
    monkeypatch.setattr(vault, "get_vault", lambda backend=None: TestVault())
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    url = f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/credentials/resolve"
    headers = _agent_headers(agent, token)
    assert client.post(url, json={"asset_id": str(asset.id)}, headers=headers).status_code == 409
    job = db.get(ConnectorAgentJob, uuid.UUID(job_id))
    job.status = ConnectorAgentJobStatus.accepted
    db.commit()
    response = client.post(url, json={"asset_id": str(asset.id)}, headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["secret"] == "transient-test-secret"
    assert response.headers["cache-control"] == "no-store"
    assert "transient-test-secret" not in json.dumps(job.payload)
    assert client.post(url, json={"asset_id": str(uuid.uuid4())}, headers=headers).status_code == 403
    job.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    db.commit()
    assert client.post(url, json={"asset_id": str(asset.id)}, headers=headers).status_code == 409


def upload(client, agent, token, job_id, payload):
    compressed = gzip.compress(json.dumps(payload).encode())
    checksum = hashlib.sha256(compressed).hexdigest()
    return client.post(f"/api/v1/connector-agents/{agent.id}/results", headers=_agent_headers(agent, token),
        json={"job_id": job_id, "chunk_index": 0, "chunk_count": 1,
              "data": base64.b64encode(compressed).decode(), "checksum": checksum, "total_checksum": checksum})


def target_result(asset, **overrides):
    target = {"asset_id": str(asset.id), "hostname": asset.hostname, "ip_address": asset.ip_address,
        "platform": "oracle_db", "instance": "pdb", "port": 1521, "execution_mode": "database",
        "status": "success", "coverage": {"accounts": "complete", "entitlements": "complete"},
        "accounts_discovered": 1, "accounts": [{"account_name": "ADMIN", "auth_source": "db_native", "enabled_status": "enabled",
            "evidence_summary": {"profile": "DEFAULT"}, "password_never_expires": True,
            "password_last_changed": "2026-01-01T00:00:00Z", "entitlements": [
                {"kind": "role", "name": "DBA", "scope": "pdb"}]}],
        "probes": [{"probe_key": "users", "exit_code": 0, "duration_ms": 1}], "password_policies": []}
    target.update(overrides)
    return target


def test_cross_agent_upload_rejected(client, db, auth):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    stranger, stranger_token = _make_approved_agent(db, str(uuid.uuid4()))
    assert upload(client, stranger, stranger_token, job_id, {"target_results": []}).status_code == 404


def test_success_requires_processed_complete_result(client, db, auth):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    url = f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/status"
    assert client.patch(url, headers=_agent_headers(agent, token), json={"status": "success"}).status_code == 409


@pytest.mark.parametrize("overrides", [{"instance": "other"}, {"port": 9999}, {"asset_id": str(uuid.uuid4())}])
def test_result_binding_rejects_injection(client, db, auth, overrides):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    response = upload(client, agent, token, job_id, {"schema_version": 2, "target_results": [target_result(asset, **overrides)]})
    assert response.status_code == 422


def test_result_ingests_lifecycle_and_is_idempotent(client, db, auth):
    from app.models.account import Account, AccountEntitlement
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    payload = {"schema_version": 2, "target_results": [target_result(asset)]}
    payload["target_results"][0]["probes"].extend({"probe_key": key, "exit_code": 0} for key in
        ["dba_users", "dba_sys_privs", "dba_role_privs", "dba_tab_privs", "dba_profiles"])
    first = upload(client, agent, token, job_id, payload)
    assert first.status_code == 202, first.text
    assert first.json()["validated_status"] == "success"
    second = upload(client, agent, token, job_id, payload)
    assert second.json()["result_id"] == first.json()["result_id"]
    account = db.query(Account).filter_by(asset_id=asset.id).one()
    assert account.password_last_changed.year == 2026
    assert db.query(AccountEntitlement).filter_by(account_id=account.id).count() == 1
    response = client.get(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/result", headers=auth)
    assert response.status_code == 200
    assert response.json()["payload"]["target_results"][0]["probes"][0]["probe_key"] == "users"
    finalized = client.patch(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/status",
        headers=_agent_headers(agent, token), json={"status": "success"})
    assert finalized.status_code == 200
    assert finalized.json()["targets_done"] == 1


def test_partial_result_preserves_entitlements_and_policy_provenance(client, db, auth):
    from app.models.account import Account, AccountEntitlement
    from app.models.password_policy import PasswordPolicy, AccountPolicyException
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    policy = {"policy_source": "database_native", "policy_scope": "database", "policy_name": "DEFAULT",
              "max_password_age_days": 90, "account_exceptions": [{
                  "account_name": "ADMIN", "exception_type": "password_never_expires", "evidence": {}}]}
    response = upload(client, agent, token, job_id, {"schema_version": 2,
        "target_results": [target_result(asset, password_policies=[policy])]})
    assert response.status_code == 202, response.text
    row = db.query(PasswordPolicy).filter_by(asset_id=asset.id).one()
    assert row.job_id is None
    assert str(row.connector_agent_job_id) == job_id
    assert row.max_password_age_days == 90
    assert db.query(AccountPolicyException).filter_by(policy_id=row.id).count() == 1
    second_id = dispatch(client, auth, agent, asset).json()["id"]
    partial = target_result(asset, status="partial_success", accounts=[{"account_name": "ADMIN", "auth_source": "db_native"}],
        coverage={"accounts": "complete", "entitlements": "unavailable"},
        password_policies=[{**policy, "max_password_age_days": None, "collection_error": "permission denied"}])
    assert upload(client, agent, token, second_id, {"schema_version": 2, "target_results": [partial]}).status_code == 202
    db.expire_all()
    account = db.query(Account).filter_by(asset_id=asset.id).one()
    assert account.enabled_status.value == "enabled"
    assert account.password_never_expires is True
    assert account.evidence_summary["profile"] == "DEFAULT"
    assert db.query(AccountEntitlement).filter_by(account_id=account.id).one().name == "DBA"
    assert db.query(PasswordPolicy).filter_by(asset_id=asset.id).one().max_password_age_days == 90
    status = client.patch(f"/api/v1/connector-agents/{agent.id}/jobs/{second_id}/status",
        headers=_agent_headers(agent, token), json={"status": "success"})
    assert status.status_code == 409


def test_missing_required_coverage_downgrades_success(client, db, auth):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset, scan_type="full_discovery", collect_password_policy=True).json()["id"]
    upload_response = upload(client, agent, token, job_id, {"schema_version": 2,
        "target_results": [target_result(asset)]})
    assert upload_response.status_code == 202
    assert upload_response.json()["validated_status"] == "partial_success"
    result = db.query(ConnectorAgentResult).filter_by(job_id=uuid.UUID(job_id)).one()
    assert result.payload["status"] == "partial_success"
    assert "password_policies" in result.payload["target_results"][0]["warnings"][0]


@pytest.mark.parametrize("override", [
    {"coverage": {"accounts": []}},
    {"accounts": [{"account_name": "ADMIN", "evidence_summary": "bad"}]},
    {"accounts": [{"account_name": "ADMIN", "password_last_changed": "invalid-date"}]},
    {"accounts": [{"account_name": "ADMIN", "win_interactive_confidence": "bad"}]},
    {"password_policies": [{"policy_name": "bad"}]},
    {"probes": [{"probe_key": "shadow", "output": "root:$6$salt$secrethash:1000:0:99999"}]},
])
def test_malformed_or_secret_evidence_rejected_atomically(client, db, auth, override):
    from app.models.account import Account
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    response = upload(client, agent, token, job_id, {"schema_version": 2,
        "target_results": [target_result(asset, **override)]})
    assert response.status_code == 422
    assert db.query(Account).filter_by(asset_id=asset.id).count() == 0


def test_credential_resolution_denies_changed_port(client, db, auth):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    job = db.get(ConnectorAgentJob, uuid.UUID(job_id))
    job.status = ConnectorAgentJobStatus.running
    asset.port = 1522
    db.commit()
    response = client.post(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/credentials/resolve",
        headers=_agent_headers(agent, token), json={"asset_id": str(asset.id)})
    assert response.status_code == 409


def test_claimed_complete_policy_requires_actual_evidence(client, db, auth):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset, collect_password_policy=True).json()["id"]
    response = upload(client, agent, token, job_id, {"schema_version": 2, "target_results": [target_result(asset,
        coverage={"accounts": "complete", "entitlements": "complete", "password_policies": "complete"})]})
    assert response.status_code == 202
    result = db.query(ConnectorAgentResult).filter_by(job_id=uuid.UUID(job_id)).one()
    assert result.payload["status"] == "partial_success"


def test_target_options_are_not_inferred_from_arbitrary_connector_options(client, db, auth):
    agent, token, asset = setup_v2(db)
    connector = db.get(Connector, asset.connector_id)
    connector.options = {"service_name": "pdb", "authSource": "other", "command": "arbitrary", "secret": "stored-but-never-dispatched"}
    db.commit()
    response = dispatch(client, auth, agent, asset)
    assert response.status_code == 201
    job = db.get(ConnectorAgentJob, uuid.UUID(response.json()["id"]))
    assert job.payload["targets"][0]["options"] == {"service_name": "pdb"}


def test_completed_job_cannot_be_reopened_for_credentials(client, db, auth):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    job = db.get(ConnectorAgentJob, uuid.UUID(job_id))
    job.status = ConnectorAgentJobStatus.failed
    db.commit()
    response = client.patch(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/status",
        headers=_agent_headers(agent, token), json={"status": "accepted"})
    assert response.status_code == 409
    assert db.get(ConnectorAgentJob, uuid.UUID(job_id)).status == ConnectorAgentJobStatus.failed


def test_result_view_sanitizes_legacy_secret_material(client, db, auth):
    agent, token = _make_approved_agent(db, str(uuid.uuid4()))
    response = client.post(f"/api/v1/connector-agents/{agent.id}/jobs", headers=auth, json={"payload": {}})
    job_id = response.json()["id"]
    job = db.get(ConnectorAgentJob, uuid.UUID(job_id))
    result = ConnectorAgentResult(agent_id=agent.id, job_id=job.id, is_complete=True,
        payload={"password": "must-not-show", "target_results": [{"probes": [
            {"probe_key": "legacy", "output": "root:$6$salt$hash:1:0"}]}]})
    db.add(result)
    db.flush()
    job.result_id = result.id
    db.commit()
    view = client.get(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/result", headers=auth)
    assert view.status_code == 200
    assert "must-not-show" not in view.text
    assert "$6$" not in view.text


def test_two_database_instances_keep_distinct_account_identity(client, db, auth):
    from app.models.account import Account
    agent, token, first = setup_v2(db)
    second = Asset(hostname=first.hostname, ip_address=first.ip_address, instance="pdb2",
                   port=1521, platform=Platform.oracle_db, connector_id=first.connector_id)
    db.add(second)
    db.commit()
    for asset in (first, second):
        job_id = dispatch(client, auth, agent, asset).json()["id"]
        response = upload(client, agent, token, job_id, {"schema_version": 2,
            "target_results": [target_result(asset, instance=asset.instance)]})
        assert response.status_code == 202, response.text
    accounts = db.query(Account).filter(Account.asset_id.in_([first.id, second.id])).all()
    assert len(accounts) == 2
    assert accounts[0].asset_id != accounts[1].asset_id


def test_credential_resolution_requires_tls_in_production_like_env(client, db, auth, monkeypatch):
    from types import SimpleNamespace
    from app.api.v1 import connector_discovery
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    monkeypatch.setattr(connector_discovery, "get_settings", lambda: SimpleNamespace(env="staging"))
    response = client.post(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/credentials/resolve",
        headers=_agent_headers(agent, token), json={"asset_id": str(asset.id)})
    assert response.status_code == 403
    assert "HTTPS" in response.json()["detail"]


def test_agent_reads_cancellation_without_mutating_job(client, db, auth):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    client.post(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/cancel", headers=auth)
    response = client.get(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/status", headers=_agent_headers(agent, token))
    assert response.status_code == 200
    assert response.json()["status"] == "cancelled"
    stranger, stranger_token = _make_approved_agent(db, str(uuid.uuid4()))
    denied = client.get(f"/api/v1/connector-agents/{stranger.id}/jobs/{job_id}/status", headers=_agent_headers(stranger, stranger_token))
    assert denied.status_code == 404


@pytest.mark.parametrize("platform,kind,options,expected", [
    ("mysql", "mysql", {"tls": True}, {"tls": True}),
    ("oracle_db", "oracle", {"tls": True, "service_name": "pdb"}, {"tls": True, "service_name": "pdb"}),
    ("mongodb", "mongodb", {"auth_database": "tenant", "tls": True}, {"auth_database": "tenant", "tls": True}),
    ("mssql", "mssql", {"tls": False}, {"tls": False}),
    ("redis", "redis", {"tls": True}, {"tls": True}),
    ("postgresql", "postgresql", {"dbname": "tenant", "sslmode": "verify-full"}, {"dbname": "tenant", "sslmode": "verify-full"}),
    ("mysql", "mysql", {"ssl": True}, {"tls": True}),
    ("redis", "redis", {"ssl": True}, {"tls": True}),
    ("mongodb", "mongodb", {"authSource": "tenant"}, {"auth_database": "tenant"}),
    ("mongodb", "mongodb", {"auth_source": "tenant"}, {"auth_database": "tenant"}),
])
def test_dispatch_preserves_database_transport_options(client, db, auth, platform, kind, options, expected):
    agent, token, asset = setup_v2(db)
    asset.platform = Platform(platform)
    connector = db.get(Connector, asset.connector_id)
    connector.kind = ConnectorKind(kind)
    connector.options = options
    heartbeat = db.query(ConnectorAgentHeartbeat).filter_by(agent_id=agent.id).one()
    report = {**heartbeat.payload["discovery_capabilities"][0], "platform": platform}
    heartbeat.payload = {"discovery_schema_version": 2, "discovery_capabilities": [report]}
    db.commit()
    response = dispatch(client, auth, agent, asset)
    assert response.status_code == 201, response.text
    job = db.get(ConnectorAgentJob, uuid.UUID(response.json()["id"]))
    assert job.payload["targets"][0]["options"] == expected


@pytest.mark.parametrize("options", [
    {"tls": "true"}, {"tls": True, "ssl_ca": "/private/customer-ca.pem"},
    {"wallet_location": "/private/wallet"}, {"tlsCAFile": "/private/customer-ca.pem"},
])
def test_invalid_transport_options_cannot_silently_downgrade_security(client, db, auth, options):
    agent, token, asset = setup_v2(db)
    connector = db.get(Connector, asset.connector_id)
    connector.options = options
    db.commit()
    response = dispatch(client, auth, agent, asset)
    assert response.status_code == 422
    assert "/private/" not in response.text
    assert db.query(ConnectorAgentJob).filter_by(agent_id=agent.id).count() == 0


def test_missing_required_platform_probes_prevents_complete_success(client, db, auth):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    response = upload(client, agent, token, job_id, {"schema_version": 2, "target_results": [target_result(asset)]})
    assert response.status_code == 202
    assert response.json()["validated_status"] == "partial_success"
    result = db.query(ConnectorAgentResult).filter_by(job_id=uuid.UUID(job_id)).one()
    assert result.payload["target_results"][0]["coverage"]["entitlements"] == "partial"
    response = client.patch(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/status",
        headers=_agent_headers(agent, token), json={"status": "partial_success", "targets_failed": 0})
    assert response.status_code == 200
    assert response.json()["targets_failed"] == 1
    assert response.json()["targets_total"] == 1


def test_pending_result_read_does_not_lock_nullable_result_join(client, db, auth):
    from sqlalchemy import event
    from sqlalchemy.dialects import postgresql
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    queries = []
    def capture(execution):
        if execution.is_select:
            queries.append(str(execution.statement.compile(dialect=postgresql.dialect())))
    event.listen(db, "do_orm_execute", capture)
    try:
        response = client.get(f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/result", headers=auth)
    finally:
        event.remove(db, "do_orm_execute", capture)
    assert response.status_code == 404
    assert not any("FOR UPDATE" in query for query in queries)
