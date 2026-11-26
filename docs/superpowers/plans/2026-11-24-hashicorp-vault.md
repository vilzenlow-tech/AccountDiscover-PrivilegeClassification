# HashiCorp Vault Secret Store (Blocker B1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Scan credentials can live in HashiCorp Vault (KV v2, AppRole login), each credential resolves through its own backend, and production-like environments refuse the local file vault.

**Architecture:** Implement `HashiCorpVaultProvider.resolve` with `httpx`, which is already a dependency, against the KV v2 HTTP API. It logs in with AppRole and keeps the client token in memory until shortly before it expires. Replace the single global provider with per-backend providers, chosen by each credential's existing `vault_backend` column, behind one `resolve_credential_secret(credential)` helper. ADPCT only reads from Vault: secrets are written by Vault operators, or once by the cutover script with a separate write token.

**Tech Stack:** FastAPI, httpx, pydantic-settings, pytest with `httpx.MockTransport`, React.

**Spec:** `docs/PRODUCTION_READINESS_2026-08-14.md` §2 B1. Decision taken 2026-11-24: HashiCorp Vault first. CyberArk, Azure and AWS stay stubs.

**Order:** Plan 4 of 4. Requires `2026-11-24-merge-lifecycle-branch.md` (call sites may move in the merge). Independent of plans 2 and 3.

## Global Constraints

- `vault_ref` format for HashiCorp: `vault://<mount>/<path>#<key>`. `#<key>` is optional and defaults to `password`. Example: `vault://secret/adpct/rhel-ssh#password`.
- New settings (in `backend/app/config.py`, with these aliases): `vault_addr` (`VAULT_ADDR`), `vault_namespace` (`VAULT_NAMESPACE`, optional), `vault_approle_role_id_file` (`VAULT_APPROLE_ROLE_ID_FILE`), `vault_approle_secret_id_file` (`VAULT_APPROLE_SECRET_ID_FILE`), `vault_cacert` (`VAULT_CACERT`, optional CA bundle path), `vault_timeout_seconds` (`VAULT_TIMEOUT`, default `10`). AppRole ids come from files (Docker secrets), never inline env values.
- Production-like means `PRODUCTION_LIKE_ENVS = {"uat", "staging", "production"}` (`config.py:11`). There, `VAULT_PROVIDER=local` and any credential with `vault_backend=local` are refused.
- No exception message, log line or API response may contain secret material or a raw Vault response body. Messages name the `vault_ref` only.
- The app's AppRole needs only `read` on the KV paths it uses. The app never writes to Vault.

## Review Focus

- The Vault token expires during a long scan batch: the next resolve logs in again instead of failing every target.
- Vault is unreachable when a scan starts: each target fails with "HashiCorp Vault unreachable", and no secret or response body appears in logs or job notes.
- A malformed `vault_ref` (no mount, empty path, `vault:/x`, trailing `#`) is rejected with `422` when the credential is created, not at scan time.
- After cutover, a credential still on `local` in production fails with a message naming it, rather than silently reading the old file.
- A `403` from Vault (policy revoked) shows as a permission error distinct from "not found".

---

### Task 1: HashiCorp KV v2 provider

**Files:**
- Modify: `backend/app/services/vault.py:151-160` (`HashiCorpVaultProvider`)
- Modify: `backend/app/config.py` (settings in Global Constraints)
- Test: `backend/tests/test_vault_hashicorp.py` (new)

**Interfaces:**
- Produces:
  - `parse_hashicorp_ref(vault_ref: str) -> tuple[str, str, str]` returns `(mount, path, key)` and raises `ValueError` on malformed refs.
  - `HashiCorpVaultProvider(settings: Settings | None = None, transport: httpx.BaseTransport | None = None)`.
  - `.resolve(vault_ref: str) -> str` raises `LookupError` (path or key missing), `PermissionError` (403 after one re-login) or `ConnectionError("HashiCorp Vault unreachable")`.

- [ ] **Step 1: Write the failing tests**

```python
@pytest.mark.parametrize("ref,expected", [
    ("vault://secret/adpct/rhel-ssh", ("secret", "adpct/rhel-ssh", "password")),
    ("vault://kv/team/db#token", ("kv", "team/db", "token")),
])
def test_parse_valid_refs(ref, expected):
    assert parse_hashicorp_ref(ref) == expected

@pytest.mark.parametrize("ref", ["vault://secret", "vault://secret/", "vault:/secret/x", "vault://secret/x#", "local/x"])
def test_parse_rejects_malformed(ref):
    with pytest.raises(ValueError):
        parse_hashicorp_ref(ref)

def test_resolve_logs_in_with_approle_and_reads_kv2(mock_vault):
    assert provider(mock_vault).resolve("vault://secret/adpct/rhel-ssh") == "s3cr3t"
    assert mock_vault.calls == ["POST /v1/auth/approle/login", "GET /v1/secret/data/adpct/rhel-ssh"]

def test_token_reused_until_near_expiry_then_renewed(mock_vault, clock):
    p = provider(mock_vault, lease_seconds=120)
    p.resolve(REF); clock.advance(30); p.resolve(REF)
    assert mock_vault.login_count == 1
    clock.advance(40); p.resolve(REF)   # within 60 s of expiry
    assert mock_vault.login_count == 2

def test_403_relogs_once_then_permission_error(mock_vault_always_403):
    with pytest.raises(PermissionError, match="vault://secret/adpct/rhel-ssh"):
        provider(mock_vault_always_403).resolve(REF)
    assert mock_vault_always_403.login_count == 2

def test_missing_path_and_missing_key_are_lookup_errors(mock_vault):
    with pytest.raises(LookupError): provider(mock_vault).resolve("vault://secret/nope")
    with pytest.raises(LookupError): provider(mock_vault).resolve("vault://secret/adpct/rhel-ssh#nokey")

def test_errors_never_contain_secret_or_body(mock_vault_500_with_body):
    with pytest.raises(Exception) as exc:
        provider(mock_vault_500_with_body).resolve(REF)
    assert "s3cr3t" not in str(exc.value) and "body" not in str(exc.value)

@pytest.mark.integration
def test_real_dev_server_roundtrip(vault_dev_server):   # needs VAULT_TEST_ADDR; excluded from default runs
    ...
```

- [ ] **Step 2: Run them to see them fail**

Run: `… pytest -q backend/tests/test_vault_hashicorp.py -m "not integration"`
Expected: FAIL (`NotImplementedError` or missing names).

- [ ] **Step 3: Implement**

Login with `POST {addr}/v1/auth/approle/login` and JSON `{role_id, secret_id}`, both read from the configured files. Keep `auth.client_token` until `now + auth.lease_duration - 60s`. Read with `GET {addr}/v1/{mount}/data/{path}`, using headers `X-Vault-Token` and `X-Vault-Namespace` when set; the value is `data.data[key]`. Use `verify=settings.vault_cacert or True` and `timeout=settings.vault_timeout_seconds`. The `clock` fixture patches the provider's time source; a `_now()` method is the seam.

- [ ] **Step 4: Run them to see them pass**

Expected: all non-integration tests pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/vault.py backend/app/config.py backend/tests/test_vault_hashicorp.py
git commit -m "feat(vault): resolve credentials from HashiCorp Vault KV v2 via AppRole"
```

### Task 2: Per-credential backends and production guards

**Files:**
- Modify: `backend/app/services/vault.py` (`get_vault`, new `resolve_credential_secret`)
- Modify: `backend/app/config.py:81` (`validate_startup_settings`)
- Modify: every `get_vault().resolve(` call site. Today they are `api/v1/connectors.py:183`, `api/v1/scans.py:88`, `services/connector_job_credentials.py:43` and `services/scan_service.py:99`; re-run `grep -rn "get_vault().resolve(" backend/app` after the merge.
- Modify: `backend/app/api/v1/credentials.py:36-60` and the update handler (create/update validation)
- Test: `backend/tests/test_vault_selection.py` (new; holds the startup-guard tests too)

**Interfaces:**
- Consumes: `HashiCorpVaultProvider`, `parse_hashicorp_ref` (Task 1).
- Produces:
  - `get_vault(backend: VaultBackend | str | None = None) -> VaultProvider` (`None` means `settings.vault_provider`; one cached instance per backend).
  - `resolve_credential_secret(credential: Credential) -> str` raises `RuntimeError(f"Credential {credential.name!r} uses the local vault, which is not permitted when APP_ENV={env}")` in production-like environments.

- [ ] **Step 1: Write the failing tests**

```python
def test_credential_resolves_through_its_own_backend(monkeypatch):
    spy = install_backend_spies(monkeypatch)
    resolve_credential_secret(cred(vault_backend="hashicorp", vault_ref=REF))
    assert spy.used == ["hashicorp"]

@pytest.mark.parametrize("env", ["uat", "staging", "production"])
def test_local_credentials_refused_in_production_like(env, monkeypatch):
    set_env(monkeypatch, env)
    with pytest.raises(RuntimeError, match="local vault"):
        resolve_credential_secret(cred(vault_backend="local"))

@pytest.mark.parametrize("env", ["uat", "staging", "production"])
def test_startup_refuses_local_provider(env):
    with pytest.raises(RuntimeError, match="VAULT_PROVIDER=local"):
        validate_startup_settings(settings(env=env, vault_provider="local"))

def test_startup_names_missing_hashicorp_setting():
    with pytest.raises(RuntimeError, match="VAULT_ADDR"):
        validate_startup_settings(settings(env="production", vault_provider="hashicorp", vault_addr=None))

def test_create_hashicorp_credential_rejects_bad_ref_and_secret_material(client_admin):
    assert post_cred(client_admin, vault_backend="hashicorp", vault_ref="vault:/x").status_code == 422
    assert post_cred(client_admin, vault_backend="hashicorp", vault_ref=REF, secret_material="x").status_code == 400

def test_create_local_credential_refused_in_production_like(client_admin_uat):
    assert post_cred(client_admin_uat, vault_backend="local", vault_ref="local/x").status_code == 400
```

- [ ] **Step 2: Run them to see them fail**

Expected: FAIL.

- [ ] **Step 3: Implement**

Add the helper and guards, and switch every call site to `resolve_credential_secret(cred)`. Startup guard messages:
- `"VAULT_PROVIDER=local is not permitted when APP_ENV={env}. Set VAULT_PROVIDER=hashicorp."`
- For a missing HashiCorp setting: `"VAULT_PROVIDER=hashicorp requires {SETTING}."`, naming the first missing of `VAULT_ADDR`, `VAULT_APPROLE_ROLE_ID_FILE`, `VAULT_APPROLE_SECRET_ID_FILE`, or that file not existing.

- [ ] **Step 4: Run the new tests and the full backend suite**

Expected: all pass. Existing tests run with `APP_ENV=development` and `local`, so they stay green.

- [ ] **Step 5: Commit**

```bash
git add backend/app backend/tests/test_vault_selection.py
git commit -m "feat(vault): resolve each credential through its own backend; refuse local vault in production"
```

### Task 3: Credential form understands HashiCorp

**Files:**
- Modify: `frontend/src/pages/connectors/ConnectorsAgents.tsx` (credential form, around the `Vault ref` and `Secret material` fields; restore-secret panel)
- Test: `frontend/src/pages/connectors/CredentialForm.test.tsx` (new)

**Interfaces:**
- Consumes: `GET /api/v1/status` (`env`), and the credential create/update validation from Task 2.

- [ ] **Step 1: Write the failing tests**

```tsx
it('offers Local and HashiCorp Vault backends only', ...)          // options: "Local (development only)", "HashiCorp Vault"
it('defaults to HashiCorp outside development', ...)                // status.env = 'uat'
it('hides secret material and shows the ref format for HashiCorp', ...) // hint: "Format vault://mount/path#key — the secret stays in Vault"
it('hides the restore-secret action for HashiCorp credentials', ...)
```

- [ ] **Step 2: Run them to see them fail**

Run: `cd frontend && npx vitest run src/pages/connectors/CredentialForm.test.tsx`. Expected: FAIL.

- [ ] **Step 3: Implement**

Add a `NativeSelect` bound to `credForm.vault_backend`, with placeholder ref `vault://secret/adpct/<name>#password` for HashiCorp.

- [ ] **Step 4: Run them, then `npx tsc --noEmit && npm run build && npx vitest run`**

Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/pages/connectors
git commit -m "feat(frontend): choose HashiCorp Vault for credentials"
```

### Task 4: Cutover script for existing local credentials

**Files:**
- Create: `backend/app/cli/migrate_local_secrets_to_hashicorp.py`
- Test: `backend/tests/test_migrate_local_secrets.py` (new)
- Modify: `docs/ADMIN_GUIDE.md` (cutover runbook)

**Interfaces:**
- Consumes: `LocalVaultProvider.resolve`, `HashiCorpVaultProvider` (Task 1), `parse_hashicorp_ref`.
- Produces: CLI `python -m app.cli.migrate_local_secrets_to_hashicorp [--apply] --mount secret --prefix adpct/credentials`. Dry run is the default. `--apply` needs `VAULT_MIGRATION_TOKEN_FILE`, a one-time write-capable token that is not the app's AppRole.

- [ ] **Step 1: Write the failing tests**

```python
def test_dry_run_lists_planned_refs_and_never_prints_secrets(capsys, db_with_local_creds):
    main(["--mount", "secret", "--prefix", "adpct/credentials"])
    out = capsys.readouterr().out
    assert "vault://secret/adpct/credentials/" in out and "s3cr3t" not in out
    assert all(c.vault_backend == "local" for c in creds(db_with_local_creds))

def test_apply_writes_kv2_updates_rows_and_verifies(mock_vault_writable, db_with_local_creds, token_file):
    main(["--apply", "--mount", "secret", "--prefix", "adpct/credentials"])
    for c in creds(db_with_local_creds):
        assert c.vault_backend == "hashicorp"
        assert c.vault_ref == f"vault://secret/adpct/credentials/{c.id}#password"
    assert audit_actions(db_with_local_creds).count("credential.migrated_to_vault") == len(creds(db_with_local_creds))

def test_apply_stops_on_first_write_failure_without_updating_that_row(...):
    ...
```

- [ ] **Step 2: Run them to see them fail**

Expected: FAIL.

- [ ] **Step 3: Implement**

For each local credential, in order:
1. Read the secret through `LocalVaultProvider`.
2. Write it with `POST {addr}/v1/{mount}/data/{prefix}/{credential_id}` and body `{"data": {"password": secret}}`, using the migration token.
3. Re-read it through the app's AppRole provider to prove the app's policy can see it.
4. Only then update the row and write the audit entry.

It never deletes `local_vault.json`; the runbook tells the operator to remove it after a successful scan.

- [ ] **Step 4: Run them to see them pass, then the full backend suite**

Expected: all pass.

- [ ] **Step 5: Write the runbook and commit**

In `docs/ADMIN_GUIDE.md`, describe: the AppRole policy (read-only on `{mount}/data/{prefix}/*`), the Docker secrets for the role and secret ids, dry run, apply, a test scan, then removal of the local store and the migration token.

```bash
git add backend/app/cli/migrate_local_secrets_to_hashicorp.py backend/tests/test_migrate_local_secrets.py docs/ADMIN_GUIDE.md
git commit -m "feat(vault): cutover script from the local store to HashiCorp Vault"
```
