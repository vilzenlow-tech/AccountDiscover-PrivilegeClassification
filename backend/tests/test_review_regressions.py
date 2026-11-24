"""Regression coverage for typed policy ingestion and the deployed proxy boundary."""
import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace
import uuid

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
import pytest
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.collectors.base import NormalizedPasswordPolicy
from app.models.enums import PolicyScope, PolicySource
from app.models.password_policy import PasswordPolicy, PasswordPolicyFinding
from tests.test_connector_v2 import (
    engine, db, client, admin_token, auth, setup_v2, dispatch, upload, target_result,
)

ROOT = Path(__file__).resolve().parents[2]


def complete_policy_payload(asset, policy):
    probes = [{"probe_key": key, "exit_code": 0} for key in
              ("dba_users", "dba_sys_privs", "dba_role_privs", "dba_tab_privs", "dba_profiles")]
    return {"schema_version": 2, "target_results": [target_result(
        asset, probes=probes, password_policies=[policy],
        coverage={"accounts": "complete", "entitlements": "complete", "password_policies": "complete"},
    )]}


@pytest.mark.parametrize("threshold,rule", [(0, "PWPOL-006"), ("0", "PWPOL-006"),
                                            (0.0, "PWPOL-006"), ("15", "PWPOL-007"),
                                            (15.0, "PWPOL-007")])
def test_complete_policy_upload_uses_typed_values(client, db, auth, threshold, rule):
    agent, token, asset = setup_v2(db)
    job_id = dispatch(client, auth, agent, asset, collect_password_policy=True).json()["id"]
    policy = {"policy_name": "DEFAULT", "policy_source": "database_native",
              "policy_scope": "database", "lockout_threshold": threshold,
              "complexity_enabled": "false"}
    response = upload(client, agent, token, job_id, complete_policy_payload(asset, policy))
    assert response.status_code == 202, response.text
    assert response.json()["validated_status"] == "success"
    row = db.query(PasswordPolicy).filter_by(asset_id=asset.id).one()
    assert row.policy_source is PolicySource.database_native
    assert row.policy_scope is PolicyScope.database
    assert type(row.lockout_threshold) is int
    assert row.complexity_enabled is False
    rules = {f.rule_key for f in db.query(PasswordPolicyFinding).filter_by(policy_id=row.id)}
    assert {rule, "PWPOL-003"} <= rules


def test_partial_agent_policy_keeps_known_values_and_findings(client, db, auth):
    agent, token, asset = setup_v2(db)
    policy = {"policy_name": "DEFAULT", "policy_source": "database_native",
              "policy_scope": "database", "lockout_threshold": 0, "complexity_enabled": False}
    first_id = dispatch(client, auth, agent, asset, collect_password_policy=True).json()["id"]
    assert upload(client, agent, token, first_id, complete_policy_payload(asset, policy)).status_code == 202
    row = db.query(PasswordPolicy).filter_by(asset_id=asset.id).one()
    findings = {f.id for f in db.query(PasswordPolicyFinding).filter_by(policy_id=row.id)}
    second_id = dispatch(client, auth, agent, asset, collect_password_policy=True).json()["id"]
    payload = complete_policy_payload(asset, {**policy, "lockout_threshold": None,
        "complexity_enabled": None, "collection_error": "Unavailable"})
    payload["target_results"][0]["status"] = "partial_success"
    assert upload(client, agent, token, second_id, payload).status_code == 202
    db.refresh(row)
    assert row.lockout_threshold == 0
    assert row.complexity_enabled is False
    assert {f.id for f in db.query(PasswordPolicyFinding).filter_by(policy_id=row.id)} == findings


@pytest.mark.parametrize("partial,error", [(True, None), (False, "Permission denied")])
def test_central_partial_policy_preserves_fields_and_findings(db, partial, error):
    from app.services.password_policy_ingestion import _upsert_password_policies
    _, _, asset = setup_v2(db)
    first = NormalizedPasswordPolicy("database_native", "database", "DEFAULT",
                                    lockout_threshold=0, complexity_enabled=False)
    complete = SimpleNamespace(password_policies=[first], entitlements_complete=True)
    assert _upsert_password_policies(db, asset, [], complete, job_id=None) == 1
    row = db.query(PasswordPolicy).filter_by(asset_id=asset.id).one()
    findings = {f.id for f in db.query(PasswordPolicyFinding).filter_by(policy_id=row.id)}
    assert findings
    missing = NormalizedPasswordPolicy("database_native", "database", "DEFAULT", collection_error=error)
    incomplete = SimpleNamespace(password_policies=[missing], entitlements_complete=not partial)
    assert _upsert_password_policies(db, asset, [], incomplete, job_id=None) == 1
    db.refresh(row)
    assert row.lockout_threshold == 0
    assert row.complexity_enabled is False
    assert {f.id for f in db.query(PasswordPolicyFinding).filter_by(policy_id=row.id)} == findings


@pytest.fixture(scope="module", params=[{}, {"ADPCT_PROXY_SUBNET": "172.30.249.0/29",
                                           "ADPCT_PROXY_IP": "172.30.249.2",
                                           "ADPCT_PROXY_BACKEND_IP": "172.30.249.3"}])
def proxy_config(request):
    docker = shutil.which("docker")
    if not docker:
        pytest.skip("Docker Compose is required to validate deployed proxy configuration")
    env = {key: value for key, value in os.environ.items()
           if key not in {"ADPCT_PROXY_SUBNET", "ADPCT_PROXY_IP", "ADPCT_PROXY_BACKEND_IP"}}
    completed = subprocess.run([docker, "compose", "--env-file", "/dev/null", "-f",
        str(ROOT / "docker-compose.yml"), "config", "--no-env-resolution", "--format", "json"],
        env={**env, **request.param}, capture_output=True, text=True, check=True)
    return json.loads(completed.stdout)


def proxy_allowlist(config):
    command = config["services"]["backend"]["command"]
    if "--forwarded-allow-ips" not in command:
        return "127.0.0.1"
    return command[command.index("--forwarded-allow-ips") + 1]


def test_compose_trust_is_bound_to_only_nginx(proxy_config):
    services = proxy_config["services"]
    assert "tls_proxy" in proxy_config["networks"]
    network = proxy_config["networks"]["tls_proxy"]
    assert network["internal"] is True
    address = services["nginx"]["networks"]["tls_proxy"]["ipv4_address"]
    # Backend starts first: reserve its own address so it cannot take nginx's IP.
    backend_address = services["backend"]["networks"]["tls_proxy"].get("ipv4_address")
    assert backend_address and backend_address != address
    assert proxy_allowlist(proxy_config) == address
    assert ipaddress.ip_address(address) in ipaddress.ip_network(network["ipam"]["config"][0]["subnet"])
    assert ipaddress.ip_address(backend_address) in ipaddress.ip_network(network["ipam"]["config"][0]["subnet"])
    assert "backend-proxy" in services["backend"]["networks"]["tls_proxy"]["aliases"]
    assert {name for name, service in services.items() if "tls_proxy" in service.get("networks", {})} == {"nginx", "backend"}
    assert not services["backend"].get("ports")
    nginx = (ROOT / "nginx/nginx.conf").read_text()
    assert "http://backend-proxy:8000" in nginx
    assert "X-Forwarded-For   $remote_addr;" in nginx


@pytest.mark.parametrize("peer,proto,expected", [("proxy", "https", 200),
    ("proxy", "http", 403), ("untrusted", "https", 403), ("untrusted", None, 403)])
def test_credential_https_gate_uses_trusted_proxy_only(monkeypatch, proxy_config, peer, proto, expected):
    from app.api.v1 import connector_agents, connector_discovery
    from app.db import get_db
    agent_id, job_id, asset_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    monkeypatch.setattr(connector_agents, "_authenticate_agent", lambda *args: SimpleNamespace(id=agent_id))
    monkeypatch.setattr(connector_discovery, "get_settings", lambda: SimpleNamespace(env="production"))
    monkeypatch.setattr(connector_discovery, "assigned_job", lambda *args, **kwargs: object())
    monkeypatch.setattr(connector_discovery, "resolve_credentials", lambda *args: {"username": "reader"})
    app = FastAPI()
    app.include_router(connector_discovery.router)
    app.dependency_overrides[get_db] = lambda: None
    trusted = proxy_allowlist(proxy_config)
    # The default reproduces the Docker peer even before the dedicated network exists.
    address = proxy_config["services"]["nginx"].get("networks", {}).get("tls_proxy", {}).get("ipv4_address", "172.30.250.2")
    client_ip = address if peer == "proxy" else "192.0.2.50"
    wrapped = ProxyHeadersMiddleware(app, trusted_hosts=trusted)
    headers = {"X-Forwarded-Proto": proto, "X-Forwarded-For": "198.51.100.44"} if proto else {}
    with TestClient(wrapped, client=(client_ip, 1234)) as browser:
        response = browser.post(f"/connector-agents/{agent_id}/jobs/{job_id}/credentials/resolve",
                                headers=headers, json={"asset_id": str(asset_id)})
    assert response.status_code == expected, response.text


def test_forwarded_client_address_is_only_accepted_from_proxy(proxy_config):
    app = FastAPI()

    @app.get("/")
    def endpoint(request: Request):
        return {"client": request.client.host}

    trusted = proxy_allowlist(proxy_config)
    wrapped = ProxyHeadersMiddleware(app, trusted_hosts=trusted)
    for peer, expected in [(trusted, "198.51.100.44"), ("192.0.2.50", "192.0.2.50")]:
        with TestClient(wrapped, client=(peer, 1234)) as browser:
            response = browser.get("/", headers={"X-Forwarded-For": "203.0.113.99, 198.51.100.44"})
            assert response.json()["client"] == expected
