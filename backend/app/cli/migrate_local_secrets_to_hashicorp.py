"""Move credentials from the local encrypted store into HashiCorp Vault KV v2.

Production refuses ``vault_backend=local`` credentials. An install that already
holds scan credentials in the local store runs this once to cut them over:

    python -m app.cli.migrate_local_secrets_to_hashicorp \\
        --mount secret --prefix adpct/credentials            # dry run (default)
    VAULT_MIGRATION_TOKEN_FILE=/run/secrets/vault_migration_token \\
    python -m app.cli.migrate_local_secrets_to_hashicorp --apply \\
        --mount secret --prefix adpct/credentials

For each credential whose backend is ``local``, in name order, ``--apply``:

1. reads the secret from the local store (``LocalVaultProvider`` directly);
2. writes it to ``POST {VAULT_ADDR}/v1/{mount}/data/{prefix}/{credential_id}``
   with body ``{"data": {"password": <secret>}}`` using the one-time migration
   token from ``VAULT_MIGRATION_TOKEN_FILE``;
3. re-reads it through the application's own AppRole provider, proving the
   app's read-only policy can see exactly what was written;
4. only then points the row at ``vault://{mount}/{prefix}/{id}#password``
   with ``vault_backend=hashicorp`` and writes the audit entry
   ``credential.migrated_to_vault``.

Step 1 deliberately bypasses ``resolve_credential_secret`` and ``get_vault``:
both refuse the local backend in production-like environments, and this
cutover is the one sanctioned reader of the local store there.

Only Credential rows move. The SMTP password (``SMTP_PASSWORD_VAULT_REF``) is a
setting, not a row: the runbook moves it into Vault by hand before clean-up.

The first failure stops the run. That row stays ``local`` and rows already
migrated stay migrated; a rerun skips them because they are no longer
``local``, so the script is safe to repeat. ``local_vault.json`` is never
deleted: the runbook removes it after a successful test scan.

This is the only code that writes to Vault. The migration token is separate
from the application's AppRole, which only needs ``read``. No secret, token or
raw Vault response body is ever printed or placed in an error message.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import httpx
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.connector import Credential
from app.models.enums import VaultBackend
from app.services.audit import log_action
from app.services.vault import (
    HashiCorpVaultProvider,
    LocalVaultProvider,
    VaultProvider,
    _build_verify,
    kv2_data_url,
    parse_hashicorp_ref,
    require_https_vault_addr,
)

TOKEN_FILE_ENV = "VAULT_MIGRATION_TOKEN_FILE"
AUDIT_ACTION = "credential.migrated_to_vault"
AUDIT_ACTOR = "cli:migrate_local_secrets_to_hashicorp"

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2

# Exception types whose messages come from our own code and the vault service,
# which name a vault_ref or credential only. Anything else prints its type name.
_SAFE_MESSAGE_ERRORS = (RuntimeError, ConnectionError, PermissionError, LookupError, ValueError)


class UsageError(Exception):
    """Bad arguments or configuration, detected before any secret is touched."""


class KvWriteClient:
    """The one Vault writer: KV v2 ``POST`` with the one-time migration token."""

    def __init__(
        self,
        settings: Settings,
        token: str,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        addr = require_https_vault_addr(settings)
        if not addr:
            raise RuntimeError("HashiCorp Vault not configured (VAULT_ADDR unset)")
        self._token = token
        self._client = httpx.Client(
            base_url=addr.rstrip("/"),
            transport=transport,
            verify=_build_verify(settings),
            timeout=settings.vault_timeout_seconds,
        )

    def close(self) -> None:
        self._client.close()

    def write_password(self, mount: str, path: str, secret: str, vault_ref: str) -> None:
        headers = {"X-Vault-Token": self._token}
        if self._settings.vault_namespace:
            headers["X-Vault-Namespace"] = self._settings.vault_namespace
        try:
            resp = self._client.post(
                kv2_data_url(mount, path), json={"data": {"password": secret}}, headers=headers
            )
        except httpx.HTTPError as e:
            raise ConnectionError(f"HashiCorp Vault unreachable: {vault_ref}") from e
        if resp.status_code in (401, 403):
            raise PermissionError(f"HashiCorp Vault denied the migration write for {vault_ref}")
        if resp.status_code not in (200, 204):
            raise ConnectionError(
                f"HashiCorp Vault write failed (HTTP {resp.status_code}) for {vault_ref}"
            )


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="migrate_local_secrets_to_hashicorp",
        description="Move local-vault credentials into HashiCorp Vault KV v2 (dry run by default).",
    )
    parser.add_argument("--apply", action="store_true", help="write to Vault and update rows")
    parser.add_argument("--mount", required=True, help="KV v2 mount, e.g. secret")
    parser.add_argument("--prefix", required=True, help="path prefix, e.g. adpct/credentials")
    return parser.parse_args(argv)


def planned_ref(mount: str, prefix: str, credential_id: object) -> str:
    """Build the target ref and validate it exactly as the app will on read."""
    ref = f"vault://{mount}/{prefix}/{credential_id}#password"
    try:
        parsed = parse_hashicorp_ref(ref)
    except ValueError:
        raise UsageError("--mount/--prefix produce an invalid vault_ref") from None
    # Round trip: the ref must parse back to exactly the mount and path we write to,
    # so a '#' in the prefix or a '/' in the mount can never redirect the write.
    if parsed != (mount, f"{prefix}/{credential_id}", "password"):
        raise UsageError("--mount/--prefix do not round-trip through the vault_ref")
    return ref


def _read_migration_token() -> str:
    path = os.environ.get(TOKEN_FILE_ENV)
    if not path:
        raise UsageError(f"--apply requires {TOKEN_FILE_ENV} (a one-time write-capable token file)")
    try:
        token = Path(path).read_text().strip()
    except OSError:
        raise UsageError(f"{TOKEN_FILE_ENV} is unreadable") from None
    if not token:
        raise UsageError(f"{TOKEN_FILE_ENV} is empty")
    return token


def _preflight_approle(settings: Settings) -> None:
    for name, value in (
        ("VAULT_APPROLE_ROLE_ID_FILE", settings.vault_approle_role_id_file),
        ("VAULT_APPROLE_SECRET_ID_FILE", settings.vault_approle_secret_id_file),
    ):
        if not value or not Path(value).is_file():
            raise UsageError(f"{name} must name an existing file (the app's AppRole)")


def _reason(exc: Exception) -> str:
    return str(exc) if isinstance(exc, _SAFE_MESSAGE_ERRORS) else type(exc).__name__


def _local_credentials(db: Session) -> list[Credential]:
    return (
        db.query(Credential)
        .filter(Credential.vault_backend == VaultBackend.local)
        .order_by(Credential.name)
        .all()
    )


def _dry_run(
    creds: list[Credential], local: VaultProvider, mount: str, prefix: str
) -> int:
    unreadable = 0
    print(f"Dry run: {len(creds)} local credential(s) would move to {mount}/{prefix}/<id>")
    for c in creds:
        ref = planned_ref(mount, prefix, c.id)
        try:
            local.resolve(c.vault_ref)
            state = "local secret readable"
        except Exception as exc:  # noqa: BLE001 - reported by type/name only
            unreadable += 1
            state = f"LOCAL SECRET UNREADABLE ({_reason(exc)})"
        print(f"  {c.name}: {c.vault_ref} -> {ref}  [{state}]")
    if unreadable:
        print(f"{unreadable} credential(s) cannot be read from the local store.", file=sys.stderr)
        return EXIT_FAILED
    print("Nothing written. Re-run with --apply to migrate.")
    return EXIT_OK


def _apply(
    db: Session,
    creds: list[Credential],
    local: VaultProvider,
    writer: KvWriteClient,
    reader: VaultProvider,
    mount: str,
    prefix: str,
) -> int:
    migrated = 0
    for c in creds:
        ref = planned_ref(mount, prefix, c.id)
        ref_mount, path, _ = parse_hashicorp_ref(ref)
        try:
            secret = local.resolve(c.vault_ref)  # 1. read local
            writer.write_password(ref_mount, path, secret, ref)  # 2. write with migration token
            if reader.resolve(ref) != secret:  # 3. re-read through the app's AppRole
                raise RuntimeError(f"read-back through the app's AppRole did not match: {ref}")
            c.vault_backend = VaultBackend.hashicorp  # 4. only now repoint the row
            c.vault_ref = ref
            log_action(
                db,
                AUDIT_ACTION,
                actor_email=AUDIT_ACTOR,
                subject_type="credential",
                subject_id=str(c.id),
                context={"vault_ref": ref, "previous_backend": "local"},
            )
            db.commit()
        except Exception as exc:  # noqa: BLE001 - reported by name/ref only
            db.rollback()
            print(
                f"FAILED {c.name} ({ref}): {_reason(exc)}. Stopped; this credential is unchanged.",
                file=sys.stderr,
            )
            print(f"{migrated} credential(s) migrated before the failure.", file=sys.stderr)
            return EXIT_FAILED
        migrated += 1
        print(f"migrated {c.name} -> {ref}")
    print(f"Done: {migrated} credential(s) migrated. local_vault.json was not touched.")
    return EXIT_OK


def main(
    argv: list[str] | None = None,
    *,
    settings: Settings | None = None,
    transport: httpx.BaseTransport | None = None,
    session: Session | None = None,
    local_provider: VaultProvider | None = None,
) -> int:
    args = _parse_args(argv)
    owns_session = session is None
    writer: KvWriteClient | None = None
    db = session
    try:
        # Validate --mount/--prefix with a placeholder id before touching anything.
        planned_ref(args.mount, args.prefix, "00000000-0000-0000-0000-000000000000")
        if settings is None:
            from app.config import get_settings

            settings = get_settings()

        reader: VaultProvider | None = None
        if args.apply:
            token = _read_migration_token()
            if not settings.vault_addr:
                raise UsageError("--apply requires VAULT_ADDR")
            _preflight_approle(settings)
            try:
                writer = KvWriteClient(settings, token, transport)
                reader = HashiCorpVaultProvider(settings, transport)
            except RuntimeError as exc:
                raise UsageError(str(exc)) from None

        if db is None:
            from app.db import SessionLocal

            db = SessionLocal()
        local = local_provider or LocalVaultProvider()
        creds = _local_credentials(db)
        if not args.apply:
            return _dry_run(creds, local, args.mount, args.prefix)
        assert writer is not None and reader is not None
        return _apply(db, creds, local, writer, reader, args.mount, args.prefix)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    finally:
        if writer is not None:
            writer.close()
        if owns_session and db is not None:
            db.close()


if __name__ == "__main__":
    raise SystemExit(main())
