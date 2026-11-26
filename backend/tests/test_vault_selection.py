"""Per-credential vault backends, production guards and startup validation."""
from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest

from app.config import Settings, validate_startup_settings
from app.models.connector import Connector, Credential
from app.models.enums import VaultBackend
from app.services import vault
from tests.test_connector_agents import (  # noqa: F401  (fixtures)
    admin_token,
    auth,
    client,
    db,
    engine,
    _agent_headers,
)
from tests.test_connector_v2 import dispatch, setup_v2

REF = "vault://secret/adpct/rhel-ssh"
PROD_LIKE = ["uat", "staging", "production"]
VAULT_ENV = [
    "VAULT_PROVIDER", "VAULT_ADDR", "VAULT_NAMESPACE", "VAULT_APPROLE_ROLE_ID_FILE",
    "VAULT_APPROLE_SECRET_ID_FILE", "VAULT_CACERT", "VAULT_TIMEOUT",
]


@pytest.fixture(autouse=True)
def clean_vault_env(monkeypatch):
    for name in VAULT_ENV:
        monkeypatch.delenv(name, raising=False)


class Spy:
    """Records which backend every resolve() went through."""

    def __init__(self):
        self.used: list[str] = []
        self.refs: list[str] = []
        self.missing = False


def install_backend_spies(monkeypatch, *, default="local", env="development") -> Spy:
    spy = Spy()

    def make(name):
        class SpyProvider:
            def resolve(self, vault_ref):
                spy.used.append(name)
                spy.refs.append(vault_ref)
                if spy.missing:
                    raise LookupError("missing")
                return f"{name}-secret"

        return SpyProvider

    monkeypatch.setattr(vault, "_PROVIDERS", {b: make(b.value) for b in VaultBackend})
    monkeypatch.setattr(vault, "_instances", {})
    monkeypatch.setattr(
        vault, "get_settings", lambda: SimpleNamespace(env=env, vault_provider=default)
    )
    return spy


def cred(vault_backend="local", vault_ref="local/x", name="cred-1") -> Credential:
    return Credential(
        name=name,
        vault_backend=VaultBackend(vault_backend),
        vault_ref=vault_ref,
        username="root",
        auth_method="password",
    )


def make_settings(**overrides) -> Settings:
    values = {
        "APP_ENV": "development",
        "APP_SECRET_KEY": "k" * 40,
        "COLLECTOR_MODE": "live",
        "VAULT_PROVIDER": "local",
    }
    values.update({k.upper(): v for k, v in overrides.items()})
    return Settings(**values)


# --------------------------------------------------------------------------
# get_vault / resolve_credential_secret
# --------------------------------------------------------------------------

def test_credential_resolves_through_its_own_backend(monkeypatch):
    spy = install_backend_spies(monkeypatch, default="local")
    secret = vault.resolve_credential_secret(cred(vault_backend="hashicorp", vault_ref=REF))
    assert secret == "hashicorp-secret"
    assert spy.used == ["hashicorp"]
    assert spy.refs == [REF]


def test_get_vault_caches_one_instance_per_backend(monkeypatch):
    install_backend_spies(monkeypatch, default="local")
    assert vault.get_vault("hashicorp") is vault.get_vault(VaultBackend.hashicorp)
    assert vault.get_vault("hashicorp") is not vault.get_vault("local")
    assert vault.get_vault() is vault.get_vault("local")


@pytest.mark.parametrize("env", PROD_LIKE)
def test_local_credentials_refused_in_production_like(env, monkeypatch):
    spy = install_backend_spies(monkeypatch, env=env)
    with pytest.raises(RuntimeError, match="local vault") as exc:
        vault.resolve_credential_secret(cred(vault_backend="local", name="prod-cred"))
    assert str(exc.value) == (
        f"Credential 'prod-cred' uses the local vault, which is not permitted when APP_ENV={env}"
    )
    assert spy.used == []


@pytest.mark.parametrize("env", PROD_LIKE)
def test_hashicorp_credentials_allowed_in_production_like(env, monkeypatch):
    spy = install_backend_spies(monkeypatch, env=env)
    assert vault.resolve_credential_secret(cred("hashicorp", REF)) == "hashicorp-secret"
    assert spy.used == ["hashicorp"]


def test_smtp_ref_resolves_through_default_provider(monkeypatch):
    """V1: SMTP password is a setting, not a Credential row; it keeps the default provider."""
    from app.services import report_delivery as delivery

    spy = install_backend_spies(monkeypatch, default="hashicorp")
    assert delivery.get_vault is vault.get_vault
    assert delivery.get_vault().resolve("vault://mail/password") == "hashicorp-secret"
    assert spy.used == ["hashicorp"]


@pytest.mark.parametrize("env", PROD_LIKE)
@pytest.mark.parametrize("backend", [None, "local", VaultBackend.local])
def test_get_vault_refuses_the_local_backend_in_production_like(env, backend, monkeypatch):
    """Runtime backstop for any process the startup guard did not cover."""
    install_backend_spies(monkeypatch, default="local", env=env)
    with pytest.raises(RuntimeError) as exc:
        vault.get_vault(backend)
    assert str(exc.value) == f"The local vault is not permitted when APP_ENV={env}"
    assert vault._instances == {}  # the local store was never opened


@pytest.mark.parametrize("env", ["development", "test"])
def test_get_vault_still_returns_the_local_backend_outside_production(env, monkeypatch):
    spy = install_backend_spies(monkeypatch, default="local", env=env)
    assert vault.get_vault().resolve("local/x") == "local-secret"
    assert vault.get_vault(VaultBackend.local).resolve("local/y") == "local-secret"
    assert spy.used == ["local", "local"]


@pytest.mark.parametrize("env", PROD_LIKE)
def test_get_vault_returns_hashicorp_in_production_like(env, monkeypatch):
    install_backend_spies(monkeypatch, default="hashicorp", env=env)
    assert vault.get_vault().resolve(REF) == "hashicorp-secret"


def test_smtp_password_is_never_read_from_the_local_store_in_production(monkeypatch):
    """A worker whose env says VAULT_PROVIDER=local in production sends no mail."""
    from app.services import report_delivery as delivery
    from tests.test_report_delivery_security import _artifact, _run, _Settings

    spy = install_backend_spies(monkeypatch, default="local", env="production")
    monkeypatch.setattr(
        delivery,
        "get_settings",
        lambda: _Settings(smtp_username="mailer", smtp_password_vault_ref="local/smtp"),
    )

    def no_connect(*_args, **_kwargs):
        raise AssertionError("SMTP must not connect without a password")

    monkeypatch.setattr(delivery.smtplib, "SMTP", no_connect)
    error = delivery.send_report_email(run=_run(), schedule_name="Weekly", artifact=_artifact())
    assert error == "SMTP credential retrieval failed; email delivery skipped."
    assert spy.used == []


# --------------------------------------------------------------------------
# Every call site goes through the credential's own backend
# --------------------------------------------------------------------------

def _hashicorp_asset(db):
    agent, token, asset = setup_v2(db)
    credential = db.get(Credential, db.get(Connector, asset.connector_id).credential_id)
    credential.vault_backend = VaultBackend.hashicorp
    credential.vault_ref = REF
    db.commit()
    return agent, token, asset, credential


def test_scan_service_uses_credential_backend(db, monkeypatch):
    from app.services import scan_service

    spy = install_backend_spies(monkeypatch, default="local")
    monkeypatch.setattr(scan_service, "get_settings", lambda: SimpleNamespace(collector_mode="live"))
    _, _, asset, _ = _hashicorp_asset(db)
    result = scan_service._resolve_credential(db, asset)
    assert result.secret == "hashicorp-secret"
    assert spy.used == ["hashicorp"]


def test_connector_job_credentials_use_credential_backend(client, db, auth, monkeypatch):
    from datetime import UTC, datetime, timedelta  # noqa: F401
    from app.models.connector_agent import ConnectorAgentJob
    from app.models.enums import ConnectorAgentJobStatus

    spy = install_backend_spies(monkeypatch, default="local")
    agent, token, asset, _ = _hashicorp_asset(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    job = db.get(ConnectorAgentJob, uuid.UUID(job_id))
    job.status = ConnectorAgentJobStatus.accepted
    db.commit()
    url = f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/credentials/resolve"
    response = client.post(url, json={"asset_id": str(asset.id)}, headers=_agent_headers(agent, token))
    assert response.status_code == 200, response.text
    assert response.json()["secret"] == "hashicorp-secret"
    assert spy.used == ["hashicorp"]


def test_connector_test_endpoint_uses_credential_backend(client, db, admin_token, monkeypatch):
    spy = install_backend_spies(monkeypatch, default="local")
    spy.missing = True
    monkeypatch.setattr(
        "app.api.v1.connectors.get_settings", lambda: SimpleNamespace(collector_mode="live")
    )
    _, _, asset, _ = _hashicorp_asset(db)
    r = client.post(
        "/api/v1/connectors/test",
        json={"asset_id": str(asset.id), "connector_id": str(asset.connector_id)},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert r.status_code == 200, r.text
    assert r.json()["success"] is False
    assert "not found in vault" in r.json()["message"]
    assert spy.used == ["hashicorp"]


def test_scan_launch_uses_credential_backend(client, db, admin_token, monkeypatch):
    spy = install_backend_spies(monkeypatch, default="local")
    spy.missing = True
    monkeypatch.setattr("app.api.v1.scans.get_settings", lambda: SimpleNamespace(collector_mode="live"))
    _hashicorp_asset(db)
    r = client.post(
        "/api/v1/scans",
        json={
            "name": "hashicorp scan",
            "scan_type": "credentialed_discovery",
            "selected_platforms": ["oracle_db"],
            "credential_mode": "asset",
            "all_enabled": True,
        },
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert r.status_code == 400, r.text
    assert "missing" in r.json()["detail"].lower() or "not found" in r.json()["detail"].lower()
    assert spy.used and set(spy.used) == {"hashicorp"}


# --------------------------------------------------------------------------
# Startup guards
# --------------------------------------------------------------------------

@pytest.mark.parametrize("env", PROD_LIKE)
def test_startup_refuses_local_provider(env):
    with pytest.raises(RuntimeError, match="VAULT_PROVIDER=local") as exc:
        validate_startup_settings(make_settings(app_env=env, vault_provider="local"))
    assert str(exc.value) == (
        f"VAULT_PROVIDER=local is not permitted when APP_ENV={env}. Set VAULT_PROVIDER=hashicorp."
    )


def test_startup_allows_local_provider_in_development():
    validate_startup_settings(make_settings(app_env="development", vault_provider="local"))


def _hashicorp_settings(tmp_path, **overrides):
    role = tmp_path / "role_id"
    secret = tmp_path / "secret_id"
    role.write_text("r")
    secret.write_text("s")
    values = {
        "app_env": "production",
        "vault_provider": "hashicorp",
        "vault_addr": "https://vault.example.com:8200",
        "vault_approle_role_id_file": str(role),
        "vault_approle_secret_id_file": str(secret),
    }
    values.update(overrides)
    return make_settings(**{k: v for k, v in values.items() if v is not None})


def test_startup_accepts_complete_hashicorp_config(tmp_path):
    validate_startup_settings(_hashicorp_settings(tmp_path))


def test_startup_names_missing_hashicorp_setting(tmp_path):
    with pytest.raises(RuntimeError, match="VAULT_ADDR") as exc:
        validate_startup_settings(_hashicorp_settings(tmp_path, vault_addr=None))
    assert str(exc.value) == "VAULT_PROVIDER=hashicorp requires VAULT_ADDR."


def test_startup_names_missing_role_id_file_setting(tmp_path):
    with pytest.raises(RuntimeError, match="VAULT_APPROLE_ROLE_ID_FILE"):
        validate_startup_settings(_hashicorp_settings(tmp_path, vault_approle_role_id_file=None))


def test_startup_names_missing_secret_id_file_setting(tmp_path):
    with pytest.raises(RuntimeError, match="VAULT_APPROLE_SECRET_ID_FILE"):
        validate_startup_settings(_hashicorp_settings(tmp_path, vault_approle_secret_id_file=None))


def test_startup_names_nonexistent_approle_file(tmp_path):
    with pytest.raises(RuntimeError, match="VAULT_APPROLE_SECRET_ID_FILE"):
        validate_startup_settings(
            _hashicorp_settings(tmp_path, vault_approle_secret_id_file=str(tmp_path / "nope"))
        )


@pytest.mark.parametrize("addr", ["http://vault.example.com:8200", "HTTP://vault.example.com", "vault.example.com"])
def test_startup_refuses_plain_http_vault_addr(tmp_path, addr):
    with pytest.raises(RuntimeError, match="https://") as exc:
        validate_startup_settings(_hashicorp_settings(tmp_path, vault_addr=addr))
    assert "VAULT_ADDR" in str(exc.value)


def test_startup_accepts_uppercase_https_scheme(tmp_path):
    validate_startup_settings(_hashicorp_settings(tmp_path, vault_addr="HTTPS://vault.example.com"))


def test_startup_does_not_require_hashicorp_settings_in_development():
    validate_startup_settings(make_settings(app_env="development", vault_provider="hashicorp"))


# --------------------------------------------------------------------------
# Credential create/update validation
# --------------------------------------------------------------------------

def _body(**overrides):
    body = {
        "name": f"cred-{uuid.uuid4()}",
        "vault_backend": "hashicorp",
        "vault_ref": REF,
        "username": "root",
        "auth_method": "password",
    }
    body.update(overrides)
    return body


def post_cred(client, token, **overrides):
    return client.post(
        "/api/v1/credentials", json=_body(**overrides), headers={"Authorization": f"Bearer {token}"}
    )


def test_create_hashicorp_credential_rejects_bad_ref_and_secret_material(client, admin_token):
    bad = post_cred(client, admin_token, vault_ref="vault:/x")
    assert bad.status_code == 422
    assert "vault_ref" in bad.json()["detail"]
    traversal = post_cred(client, admin_token, vault_ref="vault://secret/../x")
    assert traversal.status_code == 422
    with_secret = post_cred(client, admin_token, secret_material="x")
    assert with_secret.status_code == 400
    assert "secret_material" in with_secret.json()["detail"]
    assert "x" != with_secret.json()["detail"]


def test_create_hashicorp_credential_accepts_valid_ref(client, admin_token):
    ok = post_cred(client, admin_token, vault_ref="vault://kv/team/db#token")
    assert ok.status_code == 201, ok.text
    assert ok.json()["vault_backend"] == "hashicorp"
    assert ok.json()["vault_ref"] == "vault://kv/team/db#token"


@pytest.mark.parametrize("env", PROD_LIKE)
def test_create_local_credential_refused_in_production_like(env, client, admin_token, monkeypatch):
    monkeypatch.setattr("app.api.v1.credentials.get_settings", lambda: SimpleNamespace(env=env))
    r = post_cred(client, admin_token, vault_backend="local", vault_ref="local/x")
    assert r.status_code == 400
    assert "local vault" in r.json()["detail"]
    assert env in r.json()["detail"]


def test_update_validates_backend_rules(client, admin_token, monkeypatch):
    created = post_cred(client, admin_token)
    assert created.status_code == 201, created.text
    cid = created.json()["id"]
    headers = {"Authorization": f"Bearer {admin_token}"}
    url = f"/api/v1/credentials/{cid}"

    assert client.put(url, json=_body(vault_ref="vault:/x"), headers=headers).status_code == 422
    assert client.put(url, json=_body(secret_material="x"), headers=headers).status_code == 400
    monkeypatch.setattr("app.api.v1.credentials.get_settings", lambda: SimpleNamespace(env="production"))
    r = client.put(url, json=_body(vault_backend="local", vault_ref="local/x"), headers=headers)
    assert r.status_code == 400
    assert "local vault" in r.json()["detail"]


def test_create_local_credential_still_works_in_development(client, admin_token, monkeypatch):
    stored = []
    monkeypatch.setattr(
        vault, "get_vault", lambda backend=None: SimpleNamespace(store=lambda ref, s: stored.append(ref))
    )
    monkeypatch.setattr("app.api.v1.credentials.get_vault", vault.get_vault)
    r = post_cred(client, admin_token, vault_backend="local", vault_ref="local/dev-x", secret_material="pw")
    assert r.status_code == 201, r.text
    assert stored == ["local/dev-x"]


# --------------------------------------------------------------------------
# Fix round 1 (V5): unimplemented providers are refused in production-like envs
# --------------------------------------------------------------------------

STUBS = ["cyberark", "azure", "aws"]


@pytest.mark.parametrize("provider", STUBS)
@pytest.mark.parametrize("env", PROD_LIKE)
def test_startup_refuses_unimplemented_provider(env, provider):
    with pytest.raises(RuntimeError) as exc:
        validate_startup_settings(make_settings(app_env=env, vault_provider=provider))
    assert str(exc.value) == (
        f"VAULT_PROVIDER={provider} is not implemented; set VAULT_PROVIDER=hashicorp."
    )


@pytest.mark.parametrize("provider", STUBS)
def test_startup_allows_unimplemented_provider_in_development(provider):
    validate_startup_settings(make_settings(app_env="development", vault_provider=provider))


@pytest.mark.parametrize("backend", STUBS)
@pytest.mark.parametrize("env", PROD_LIKE)
def test_create_and_update_unimplemented_backend_refused_in_production_like(
    env, backend, client, admin_token, monkeypatch
):
    created = post_cred(client, admin_token)  # valid hashicorp credential (development)
    assert created.status_code == 201, created.text
    url = f"/api/v1/credentials/{created.json()['id']}"
    headers = {"Authorization": f"Bearer {admin_token}"}
    monkeypatch.setattr("app.api.v1.credentials.get_settings", lambda: SimpleNamespace(env=env))
    body = _body(vault_backend=backend, vault_ref=f"{backend}://x/y")
    r = client.post("/api/v1/credentials", json=body, headers=headers)
    assert r.status_code == 400
    assert backend in r.json()["detail"] and "not implemented" in r.json()["detail"]
    r = client.put(url, json=body, headers=headers)
    assert r.status_code == 400
    assert backend in r.json()["detail"] and "not implemented" in r.json()["detail"]


@pytest.mark.parametrize("backend", STUBS)
def test_create_unimplemented_backend_allowed_in_development(backend, client, admin_token):
    r = post_cred(client, admin_token, vault_backend=backend, vault_ref=f"{backend}://x/y")
    assert r.status_code == 201, r.text


def test_cyberark_stub_does_not_advise_local_provider():
    with pytest.raises(NotImplementedError) as exc:
        vault.CyberArkVaultProvider().resolve("cyberark://s/o")
    assert "VAULT_PROVIDER=hashicorp" in str(exc.value)
    assert "VAULT_PROVIDER=local for" not in str(exc.value)


# --------------------------------------------------------------------------
# Fix round 1 (V6): agent path names the offending local credential
# --------------------------------------------------------------------------

@pytest.mark.parametrize("env", PROD_LIKE)
def test_agent_dispatch_refuses_local_credential_in_production_like(env, client, db, auth, monkeypatch):
    install_backend_spies(monkeypatch, env=env)
    agent, token, asset = setup_v2(db)
    credential = db.get(Credential, db.get(Connector, asset.connector_id).credential_id)
    r = dispatch(client, auth, agent, asset)
    assert r.status_code == 422, r.text
    assert repr(credential.name) in r.json()["detail"]
    assert "local vault" in r.json()["detail"]


def test_agent_dispatch_accepts_hashicorp_credential_in_production_like(client, db, auth, monkeypatch):
    install_backend_spies(monkeypatch, env="production")
    agent, token, asset, _ = _hashicorp_asset(db)
    assert dispatch(client, auth, agent, asset).status_code == 201


def test_agent_resolve_logs_credential_name_but_response_stays_generic(client, db, auth, monkeypatch):
    from structlog.testing import capture_logs
    from app.models.connector_agent import ConnectorAgentJob
    from app.models.enums import ConnectorAgentJobStatus

    install_backend_spies(monkeypatch, env="development")
    agent, token, asset, credential = _hashicorp_asset(db)
    job_id = dispatch(client, auth, agent, asset).json()["id"]
    job = db.get(ConnectorAgentJob, uuid.UUID(job_id))
    job.status = ConnectorAgentJobStatus.accepted
    db.commit()
    # Credential moves to the local vault after dispatch; production now refuses it.
    credential.vault_backend = VaultBackend.local
    db.commit()
    install_backend_spies(monkeypatch, env="production")
    url = f"/api/v1/connector-agents/{agent.id}/jobs/{job_id}/credentials/resolve"
    with capture_logs() as logs:
        r = client.post(url, json={"asset_id": str(asset.id)}, headers=_agent_headers(agent, token))
    assert r.status_code == 503
    assert r.json() == {"detail": "Stored credential could not be resolved"}
    entries = [e for e in logs if e["event"] == "agent_credential_resolution_failed"]
    assert len(entries) == 1
    assert entries[0]["credential"] == credential.name
    assert "local vault" in entries[0]["reason"]
