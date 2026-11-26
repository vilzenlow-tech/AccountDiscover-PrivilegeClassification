"""Cutover script: local encrypted store -> HashiCorp Vault KV v2, fully offline."""
from __future__ import annotations

import json

import httpx
import pytest
from cryptography.fernet import Fernet

from app.api.v1.credentials import _validate_backend_rules
from app.cli.migrate_local_secrets_to_hashicorp import main
from app.config import Settings
from app.models import AuditLog, Credential
from app.models.enums import VaultBackend
from app.schemas.connector import CredentialIn
from app.services import vault as vault_module
from app.services.vault import LocalVaultProvider

MIG_TOKEN = "mig-token-value"
APPROLE_TOKEN = "approle-token-value"
ROLE_ID = "role-id-value"
SECRET_ID = "secret-id-value"
ARGS = ["--mount", "secret", "--prefix", "adpct/credentials"]
SECRETS = {"cred-a": "s3cr3t-a", "cred-b": "s3cr3t-b", "cred-c": "s3cr3t-c"}


class WritableVault:
    """KV v2 stand-in. Writes need the migration token, reads need the AppRole token."""

    def __init__(self, *, fail_write_on: int | None = None, blind_reads: bool = False):
        self.kv: dict[str, dict] = {}
        self.requests: list[httpx.Request] = []
        self.writes = 0
        self.fail_write_on = fail_write_on
        self.blind_reads = blind_reads
        self.transport = httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path == "/v1/auth/approle/login":
            return httpx.Response(
                200, json={"auth": {"client_token": APPROLE_TOKEN, "lease_duration": 3600}}
            )
        token = request.headers.get("X-Vault-Token")
        if request.method == "POST":
            if token != MIG_TOKEN:
                return httpx.Response(403, json={"errors": ["permission denied"]})
            self.writes += 1
            if self.fail_write_on == self.writes:
                return httpx.Response(500, json={"errors": ["BODY-LEAK s3cr3t-a s3cr3t-b"]})
            self.kv[path] = json.loads(request.content)["data"]
            return httpx.Response(204)
        if token != APPROLE_TOKEN:
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if self.blind_reads or path not in self.kv:
            return httpx.Response(404, json={"errors": []})
        return httpx.Response(200, json={"data": {"data": self.kv[path]}})

    @property
    def post_requests(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "POST" and "/data/" in r.url.path]


@pytest.fixture
def settings(tmp_path) -> Settings:
    role = tmp_path / "role_id"
    role.write_text(ROLE_ID + "\n")
    sid = tmp_path / "secret_id"
    sid.write_text(SECRET_ID + "\n")
    return Settings(
        APP_ENV="test",
        VAULT_ADDR="https://vault.test:8200",
        VAULT_APPROLE_ROLE_ID_FILE=str(role),
        VAULT_APPROLE_SECRET_ID_FILE=str(sid),
        VAULT_LOCAL_FERNET_KEY=Fernet.generate_key().decode(),
    )


@pytest.fixture
def token_file(tmp_path, monkeypatch):
    path = tmp_path / "migration_token"
    path.write_text(MIG_TOKEN + "\n")
    monkeypatch.setenv("VAULT_MIGRATION_TOKEN_FILE", str(path))
    return path


@pytest.fixture
def local_store(tmp_path, monkeypatch, settings):
    """A tmp_path local store; never the real /app/vault_data file."""
    store_path = tmp_path / "vault_data" / "local_vault.json"
    monkeypatch.setattr(vault_module, "_LOCAL_STORE_PATH", store_path)
    monkeypatch.setattr(vault_module, "get_settings", lambda: settings)
    return store_path


@pytest.fixture
def db_with_local_creds(db_session, local_store):
    provider = LocalVaultProvider()
    for name, secret in SECRETS.items():
        provider.store(f"local/{name}", secret)
        db_session.add(
            Credential(
                name=name,
                vault_backend=VaultBackend.local,
                vault_ref=f"local/{name}",
                username="svc",
                auth_method="password",
            )
        )
    db_session.add(
        Credential(
            name="already-hc",
            vault_backend=VaultBackend.hashicorp,
            vault_ref="vault://secret/adpct/already-hc",
            username="svc",
            auth_method="password",
        )
    )
    db_session.commit()
    return db_session


@pytest.fixture
def run(db_with_local_creds, settings, local_store):
    def _run(argv, vault: WritableVault | None = None):
        return main(
            argv,
            settings=settings,
            transport=vault.transport if vault else None,
            session=db_with_local_creds,
        )

    return _run


def creds(db):
    db.expire_all()
    return db.query(Credential).order_by(Credential.name).all()


def local_creds(db):
    return [c for c in creds(db) if c.vault_backend == VaultBackend.local]


def audit_actions(db):
    db.expire_all()
    return [a.action for a in db.query(AuditLog).all()]


def assert_no_secrets(text: str) -> None:
    for secret in SECRETS.values():
        assert secret not in text
    for material in (MIG_TOKEN, APPROLE_TOKEN, ROLE_ID, SECRET_ID, "BODY-LEAK"):
        assert material not in text


def test_dry_run_lists_planned_refs_and_never_prints_secrets(capsys, run, db_with_local_creds):
    assert run(ARGS) == 0
    captured = capsys.readouterr()
    assert "vault://secret/adpct/credentials/" in captured.out
    assert_no_secrets(captured.out + captured.err)
    assert len(local_creds(db_with_local_creds)) == 3
    assert "credential.migrated_to_vault" not in audit_actions(db_with_local_creds)


def test_dry_run_makes_no_vault_requests(run):
    vault = WritableVault()
    assert run(ARGS, vault) == 0
    assert vault.requests == []


def test_apply_writes_kv2_updates_rows_and_verifies(
    capsys, run, db_with_local_creds, token_file, settings, monkeypatch
):
    vault = WritableVault()
    assert run(["--apply", *ARGS], vault) == 0

    migrated = [c for c in creds(db_with_local_creds) if c.name in SECRETS]
    assert len(migrated) == 3
    for c in migrated:
        assert c.vault_backend == VaultBackend.hashicorp
        assert c.vault_ref == f"vault://secret/adpct/credentials/{c.id}#password"
        assert vault.kv[f"/v1/secret/data/adpct/credentials/{c.id}"] == {
            "password": SECRETS[c.name]
        }
    assert audit_actions(db_with_local_creds).count("credential.migrated_to_vault") == 3

    # Writes use the migration token; the AppRole token is only ever used to read.
    assert len(vault.post_requests) == 3
    assert all(r.headers["X-Vault-Token"] == MIG_TOKEN for r in vault.post_requests)
    reads = [r for r in vault.requests if r.method == "GET"]
    assert len(reads) == 3
    assert all(r.headers["X-Vault-Token"] == APPROLE_TOKEN for r in reads)

    # The result is a valid HashiCorp credential under the API's own rules in production.
    prod = settings.model_copy(update={"env": "production"})
    monkeypatch.setattr("app.api.v1.credentials.get_settings", lambda: prod)
    for c in migrated:
        _validate_backend_rules(
            CredentialIn(
                name=c.name,
                vault_backend=c.vault_backend,
                vault_ref=c.vault_ref,
                username=c.username,
                auth_method=c.auth_method,
            )
        )

    captured = capsys.readouterr()
    assert_no_secrets(captured.out + captured.err)
    # The cutover never deletes the local store.
    assert vault_module._LOCAL_STORE_PATH.exists()


def test_apply_without_token_file_env_refuses_before_any_request(run, monkeypatch, capsys):
    monkeypatch.delenv("VAULT_MIGRATION_TOKEN_FILE", raising=False)
    vault = WritableVault()
    assert run(["--apply", *ARGS], vault) == 2
    assert vault.requests == []
    assert "VAULT_MIGRATION_TOKEN_FILE" in capsys.readouterr().err


@pytest.mark.parametrize("content", [None, "   \n"])
def test_apply_with_unusable_token_file_refuses(run, tmp_path, monkeypatch, content, db_with_local_creds):
    path = tmp_path / "bad_token"
    if content is not None:
        path.write_text(content)
    monkeypatch.setenv("VAULT_MIGRATION_TOKEN_FILE", str(path))
    vault = WritableVault()
    assert run(["--apply", *ARGS], vault) == 2
    assert vault.requests == []
    assert len(local_creds(db_with_local_creds)) == 3


def test_apply_stops_on_first_write_failure_without_updating_that_row(
    capsys, run, db_with_local_creds, token_file
):
    vault = WritableVault(fail_write_on=2)  # cred-b
    assert run(["--apply", *ARGS], vault) != 0

    by_name = {c.name: c for c in creds(db_with_local_creds)}
    assert by_name["cred-a"].vault_backend == VaultBackend.hashicorp
    assert by_name["cred-b"].vault_backend == VaultBackend.local
    assert by_name["cred-b"].vault_ref == "local/cred-b"
    assert by_name["cred-c"].vault_backend == VaultBackend.local
    # Stopped: cred-c was never written.
    assert len(vault.post_requests) == 2
    assert audit_actions(db_with_local_creds).count("credential.migrated_to_vault") == 1

    captured = capsys.readouterr()
    assert_no_secrets(captured.out + captured.err)
    assert "cred-b" in captured.err


def test_apply_does_not_update_row_when_approle_cannot_read_the_secret(
    capsys, run, db_with_local_creds, token_file
):
    vault = WritableVault(blind_reads=True)  # write succeeds, AppRole policy cannot see it
    assert run(["--apply", *ARGS], vault) != 0

    assert len(local_creds(db_with_local_creds)) == 3
    assert "credential.migrated_to_vault" not in audit_actions(db_with_local_creds)
    assert len(vault.post_requests) == 1  # stopped at the first credential
    captured = capsys.readouterr()
    assert_no_secrets(captured.out + captured.err)


def test_apply_does_not_update_row_when_readback_differs(run, db_with_local_creds, token_file):
    vault = WritableVault()
    original = vault._handle

    def corrupt(request):
        resp = original(request)
        if request.method == "GET" and resp.status_code == 200:
            return httpx.Response(200, json={"data": {"data": {"password": "different"}}})
        return resp

    vault.transport = httpx.MockTransport(corrupt)
    assert run(["--apply", *ARGS], vault) != 0
    assert len(local_creds(db_with_local_creds)) == 3


def test_rerun_is_idempotent_and_skips_migrated_rows(run, db_with_local_creds, token_file):
    first = WritableVault()
    assert run(["--apply", *ARGS], first) == 0
    refs = {c.name: c.vault_ref for c in creds(db_with_local_creds)}

    second = WritableVault()
    assert run(["--apply", *ARGS], second) == 0
    assert second.requests == []
    assert {c.name: c.vault_ref for c in creds(db_with_local_creds)} == refs
    assert audit_actions(db_with_local_creds).count("credential.migrated_to_vault") == 3


def test_rerun_after_failure_migrates_only_the_remainder(run, db_with_local_creds, token_file):
    assert run(["--apply", *ARGS], WritableVault(fail_write_on=2)) != 0
    resumed = WritableVault()
    assert run(["--apply", *ARGS], resumed) == 0
    assert len(resumed.post_requests) == 2  # cred-b and cred-c only
    assert local_creds(db_with_local_creds) == []
    assert audit_actions(db_with_local_creds).count("credential.migrated_to_vault") == 3


def test_missing_local_secret_stops_without_writing(run, db_with_local_creds, token_file, capsys):
    db_with_local_creds.add(
        Credential(
            name="cred-0-orphan",
            vault_backend=VaultBackend.local,
            vault_ref="local/never-stored",
            username="svc",
            auth_method="password",
        )
    )
    db_with_local_creds.commit()
    vault = WritableVault()
    assert run(["--apply", *ARGS], vault) != 0
    assert vault.post_requests == []
    assert len(local_creds(db_with_local_creds)) == 4
    assert_no_secrets(capsys.readouterr().err)


@pytest.mark.parametrize(
    "argv",
    [
        ["--mount", "secret", "--prefix", "adpct/../sys"],
        ["--mount", "secret", "--prefix", "adpct/credentials/"],
        ["--mount", "secret", "--prefix", "/adpct"],
        ["--mount", "sec ret", "--prefix", "adpct"],
        ["--mount", "..", "--prefix", "adpct"],
        ["--mount", "secret", "--prefix", "adpct?x=1"],
        ["--mount", "secret", "--prefix", ""],
        ["--mount", "secret", "--prefix", "adpct#x"],
        ["--mount", "secret", "--prefix", "adpct#"],
        ["--mount", "secret/foo", "--prefix", "adpct"],
    ],
)
def test_invalid_mount_or_prefix_is_rejected_before_any_write(
    argv, run, db_with_local_creds, token_file
):
    vault = WritableVault()
    assert run(["--apply", *argv], vault) == 2
    assert vault.requests == []
    assert len(local_creds(db_with_local_creds)) == 3


def test_write_client_requires_https_in_production(
    run, settings, db_with_local_creds, token_file, local_store, capsys
):
    bad = settings.model_copy(update={"env": "production", "vault_addr": "http://vault.test:8200"})
    vault = WritableVault()
    code = main(
        ["--apply", *ARGS], settings=bad, transport=vault.transport, session=db_with_local_creds
    )
    assert code == 2
    assert vault.requests == []
    assert "https" in capsys.readouterr().err


def test_production_env_still_reads_the_local_store(
    settings, db_with_local_creds, token_file, local_store, monkeypatch
):
    """The cutover is the one sanctioned reader of the local store in production."""
    prod = settings.model_copy(update={"env": "production"})
    monkeypatch.setattr(vault_module, "get_settings", lambda: prod)
    monkeypatch.setattr(vault_module, "_instances", {})
    # The application's own path to the local store is closed here...
    with pytest.raises(RuntimeError, match="local vault is not permitted when APP_ENV=production"):
        vault_module.get_vault(VaultBackend.local)
    vault = WritableVault()
    # ...and the script, building its own LocalVaultProvider, still migrates every row.
    code = main(
        ["--apply", *ARGS],
        settings=prod,
        transport=vault.transport,
        session=db_with_local_creds,
    )
    assert code == 0
    assert len(local_creds(db_with_local_creds)) == 0
    assert sorted(entry["password"] for entry in vault.kv.values()) == sorted(SECRETS.values())
