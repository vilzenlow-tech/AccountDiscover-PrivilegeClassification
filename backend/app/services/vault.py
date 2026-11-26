"""Credential vault service.

Retrieves secret material at scan launch time. Secrets are NEVER cached in
memory beyond the scan task lifetime and NEVER serialised to disk, logs, or
API responses.

Provider adapters
-----------------
- local     : Fernet-encrypted local store (dev / pilot only)
- cyberark  : CyberArk Central Credential Provider (stub, ready for SDK wiring)
- hashicorp : HashiCorp Vault KV v2 via AppRole (httpx)
- azure     : Azure Key Vault (stub, ready for azure-keyvault-secrets wiring)
- aws       : AWS Secrets Manager (stub, ready for boto3 wiring)

All providers implement the same interface: `resolve(vault_ref) -> str`.
"""
from __future__ import annotations

import base64
import json
import os
import ssl
import threading
import time
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

import httpx
from cryptography.fernet import Fernet, InvalidToken

from app.config import PRODUCTION_LIKE_ENVS, Settings, get_settings
from app.models.enums import VaultBackend


# ---------------------------------------------------------------------------
# Provider interface
# ---------------------------------------------------------------------------

class VaultProvider(ABC):
    @abstractmethod
    def resolve(self, vault_ref: str) -> str:
        """Return the secret material for *vault_ref*. Never returns None."""


# ---------------------------------------------------------------------------
# Local encrypted store (dev / pilot only)
# ---------------------------------------------------------------------------

_LOCAL_STORE_PATH = Path("/app/vault_data/local_vault.json")  # shared across all containers via the ./backend:/app mount


class LocalVaultProvider(VaultProvider):
    """AES-128-CBC via Fernet. Key must be set via VAULT_LOCAL_FERNET_KEY.

    If the key is absent we generate a random one at startup and warn loudly.
    Never use this in production.
    """

    def __init__(self) -> None:
        settings = get_settings()
        raw = self._load_key(settings)
        if raw:
            self._fernet = Fernet(raw.encode() if isinstance(raw, str) else raw)
        else:
            key = Fernet.generate_key()
            self._fernet = Fernet(key)
            import warnings
            warnings.warn(
                "VAULT_LOCAL_FERNET_KEY not set — generated ephemeral key. "
                "Secrets stored in this session will be unreadable after restart. "
                "Set VAULT_LOCAL_FERNET_KEY in .env or mount a Docker secret at "
                "/run/secrets/vault_fernet_key for persistent local vault.",
                stacklevel=2,
            )

    @staticmethod
    def _load_key(settings) -> str | None:
        """Load the Fernet key with this priority order:
        1. /run/secrets/vault_fernet_key  (Docker secrets mount)
        2. VAULT_LOCAL_FERNET_KEY_FILE    (explicit file path env var)
        3. VAULT_LOCAL_FERNET_KEY         (inline env var — legacy / dev)
        """
        # 1. Docker secrets
        docker_secret = Path("/run/secrets/vault_fernet_key")
        if docker_secret.exists():
            try:
                key = docker_secret.read_text().strip()
                if key:
                    return key
            except OSError:
                pass

        # 2. Explicit file path env var
        if settings.vault_local_fernet_key_file:
            key_path = Path(settings.vault_local_fernet_key_file)
            if key_path.exists():
                try:
                    key = key_path.read_text().strip()
                    if key:
                        return key
                except OSError:
                    pass

        # 3. Inline env var (dev / fallback)
        return settings.vault_local_fernet_key

    def _load_store(self) -> dict:
        if _LOCAL_STORE_PATH.exists():
            return json.loads(_LOCAL_STORE_PATH.read_bytes())
        return {}

    def _save_store(self, store: dict) -> None:
        _LOCAL_STORE_PATH.parent.mkdir(parents=True, exist_ok=True)
        _LOCAL_STORE_PATH.write_bytes(json.dumps(store).encode())
        _LOCAL_STORE_PATH.chmod(0o600)

    def store(self, vault_ref: str, secret: str) -> None:
        store = self._load_store()
        encrypted = self._fernet.encrypt(secret.encode()).decode()
        store[vault_ref] = {"encrypted": encrypted, "stored_at": datetime.now(UTC).isoformat()}
        self._save_store(store)

    def resolve(self, vault_ref: str) -> str:
        store = self._load_store()
        entry = store.get(vault_ref)
        if not entry:
            raise LookupError(f"vault_ref not found in local store: {vault_ref}")
        try:
            return self._fernet.decrypt(entry["encrypted"].encode()).decode()
        except InvalidToken as e:
            raise ValueError(f"Decryption failed for {vault_ref} — key mismatch?") from e


# ---------------------------------------------------------------------------
# Provider stubs (wired to real clients in production)
# ---------------------------------------------------------------------------

class CyberArkVaultProvider(VaultProvider):
    """CyberArk Central Credential Provider (CCP) via REST.

    Production wiring: install `py-conjur` or call the AIM CCP endpoint with
    the AppID, Safe, and Object query. This stub is contract-ready.
    """

    def resolve(self, vault_ref: str) -> str:
        # vault_ref format: cyberark://Safe/Object
        # In production: call CCP /AIMWebService/api/Accounts?AppID=...&Safe=...&Object=...
        raise NotImplementedError(
            "CyberArk CCP provider not yet wired. "
            "Set VAULT_PROVIDER=hashicorp (or local in development only)."
        )


def parse_hashicorp_ref(vault_ref: str) -> tuple[str, str, str]:
    """Parse ``vault://<mount>/<path>[#<key>]`` into ``(mount, path, key)``.

    ``key`` defaults to ``password``. Raises ValueError on malformed refs.
    """
    prefix = "vault://"
    if not isinstance(vault_ref, str) or not vault_ref.startswith(prefix):
        raise ValueError(f"Malformed HashiCorp vault_ref: {vault_ref!r}")
    rest = vault_ref[len(prefix):]
    key = "password"
    if "#" in rest:
        rest, key = rest.split("#", 1)
        if not key:
            raise ValueError(f"Malformed HashiCorp vault_ref (empty key): {vault_ref!r}")
    mount, sep, path = rest.partition("/")
    if not mount or not sep or not path:
        raise ValueError(f"Malformed HashiCorp vault_ref (need mount and path): {vault_ref!r}")
    # Every segment must be a plain name: no traversal, no URL syntax, no whitespace.
    for segment in [mount, *path.split("/")]:
        if (
            segment in ("", ".", "..")
            or any(c in "%?#" for c in segment)
            or any(c.isspace() or not c.isprintable() for c in segment)
        ):
            raise ValueError(f"Malformed HashiCorp vault_ref (invalid segment): {vault_ref!r}")
    return mount, path, key


def _build_verify(settings: Settings) -> ssl.SSLContext | bool:
    if not settings.vault_cacert:
        return True
    try:
        return ssl.create_default_context(cafile=settings.vault_cacert)
    except (OSError, ssl.SSLError) as e:
        raise RuntimeError("HashiCorp Vault CA bundle unusable (check VAULT_CACERT)") from e


def require_https_vault_addr(settings: Settings) -> str:
    """Return the configured VAULT_ADDR, refusing non-https in production-like envs."""
    addr = settings.vault_addr or ""
    if settings.env in PRODUCTION_LIKE_ENVS and not addr.lower().startswith("https://"):
        raise RuntimeError(
            f"HashiCorp Vault requires an https:// VAULT_ADDR in {settings.env} environments"
        )
    return addr


def kv2_data_url(mount: str, path: str) -> str:
    """``/v1/<mount>/data/<path>`` with every segment percent-encoded."""
    return "/v1/{}/data/{}".format(
        quote(mount, safe=""), "/".join(quote(s, safe="") for s in path.split("/"))
    )


class HashiCorpVaultProvider(VaultProvider):
    """HashiCorp Vault KV v2 via AppRole login and plain HTTPS (httpx).

    vault_ref format: ``vault://<mount>/<path>#<key>`` (``#<key>`` defaults to
    ``password``). The AppRole only needs ``read`` on the KV paths; this class
    never writes to Vault. Errors name the vault_ref only, never secret
    material or raw Vault response bodies.
    """

    _RENEW_MARGIN_SECONDS = 60

    def __init__(
        self,
        settings: Settings | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        addr = require_https_vault_addr(self._settings)
        self._client = httpx.Client(
            base_url=addr.rstrip("/"),
            transport=transport,
            verify=_build_verify(self._settings),
            timeout=self._settings.vault_timeout_seconds,
        )
        self._lock = threading.Lock()
        self._token: str | None = None
        self._token_expires_at: float = 0.0

    def _now(self) -> float:
        """Time source (seam for tests)."""
        return time.time()

    def _headers(self, token: str | None = None) -> dict[str, str]:
        headers: dict[str, str] = {}
        if token:
            headers["X-Vault-Token"] = token
        if self._settings.vault_namespace:
            headers["X-Vault-Namespace"] = self._settings.vault_namespace
        return headers

    def _read_id_file(self, path: str | None, setting: str, vault_ref: str) -> str:
        if not path:
            raise RuntimeError(f"HashiCorp Vault not configured ({setting} unset) for {vault_ref}")
        try:
            value = Path(path).read_text().strip()
        except OSError as e:
            raise RuntimeError(
                f"HashiCorp Vault AppRole file unreadable ({setting}) for {vault_ref}"
            ) from e
        if not value:
            raise RuntimeError(f"HashiCorp Vault AppRole file empty ({setting}) for {vault_ref}")
        return value

    def _login(self, vault_ref: str) -> str:
        s = self._settings
        if not s.vault_addr:
            raise RuntimeError(f"HashiCorp Vault not configured (VAULT_ADDR unset) for {vault_ref}")
        role_id = self._read_id_file(s.vault_approle_role_id_file, "VAULT_APPROLE_ROLE_ID_FILE", vault_ref)
        secret_id = self._read_id_file(
            s.vault_approle_secret_id_file, "VAULT_APPROLE_SECRET_ID_FILE", vault_ref
        )
        try:
            resp = self._client.post(
                "/v1/auth/approle/login",
                json={"role_id": role_id, "secret_id": secret_id},
                headers=self._headers(),
            )
        except httpx.HTTPError as e:
            raise ConnectionError(f"HashiCorp Vault unreachable: {vault_ref}") from e
        if resp.status_code in (400, 401, 403):
            raise PermissionError(f"HashiCorp Vault AppRole login rejected for {vault_ref}")
        if resp.status_code != 200:
            raise ConnectionError(
                f"HashiCorp Vault login failed (HTTP {resp.status_code}) for {vault_ref}"
            )
        try:
            auth = resp.json()["auth"]
            token = auth["client_token"]
            lease = float(auth.get("lease_duration", 0))
        except (ValueError, KeyError, TypeError) as e:
            raise ConnectionError(f"HashiCorp Vault login response invalid for {vault_ref}") from e
        self._token = token
        self._token_expires_at = self._now() + lease - self._RENEW_MARGIN_SECONDS
        return token

    def _get_token(self, vault_ref: str, *, force: bool = False) -> str:
        with self._lock:
            if force or self._token is None or self._now() >= self._token_expires_at:
                return self._login(vault_ref)
            return self._token

    def _read(self, token: str, mount: str, path: str, vault_ref: str) -> httpx.Response:
        try:
            url = kv2_data_url(mount, path)
            return self._client.get(url, headers=self._headers(token))
        except httpx.HTTPError as e:
            raise ConnectionError(f"HashiCorp Vault unreachable: {vault_ref}") from e

    def resolve(self, vault_ref: str) -> str:
        mount, path, key = parse_hashicorp_ref(vault_ref)
        resp = self._read(self._get_token(vault_ref), mount, path, vault_ref)
        if resp.status_code == 403:
            # Token may have been revoked or expired early: log in once more, retry once.
            resp = self._read(self._get_token(vault_ref, force=True), mount, path, vault_ref)
            if resp.status_code == 403:
                raise PermissionError(f"HashiCorp Vault denied read access for {vault_ref}")
        if resp.status_code == 404:
            raise LookupError(f"vault_ref not found in HashiCorp Vault: {vault_ref}")
        if resp.status_code != 200:
            raise ConnectionError(
                f"HashiCorp Vault read failed (HTTP {resp.status_code}) for {vault_ref}"
            )
        try:
            value = resp.json()["data"]["data"][key]
        except (ValueError, KeyError, TypeError) as e:
            raise LookupError(f"key not found in HashiCorp Vault secret: {vault_ref}") from e
        if not isinstance(value, str):
            raise LookupError(f"key is not a string value in HashiCorp Vault secret: {vault_ref}")
        return value


class AzureKeyVaultProvider(VaultProvider):
    """Azure Key Vault via azure-keyvault-secrets SDK.

    vault_ref format: ``azure://vault-name/secret-name``
    """

    def resolve(self, vault_ref: str) -> str:
        raise NotImplementedError("Azure Key Vault provider not yet wired.")


class AWSSecretsManagerProvider(VaultProvider):
    """AWS Secrets Manager via boto3.

    vault_ref format: ``aws://region/secret-name``
    """

    def resolve(self, vault_ref: str) -> str:
        raise NotImplementedError("AWS Secrets Manager provider not yet wired.")


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

_PROVIDERS: dict[VaultBackend, type[VaultProvider]] = {
    VaultBackend.local: LocalVaultProvider,
    VaultBackend.cyberark: CyberArkVaultProvider,
    VaultBackend.hashicorp: HashiCorpVaultProvider,
    VaultBackend.azure: AzureKeyVaultProvider,
    VaultBackend.aws: AWSSecretsManagerProvider,
}

_instances: dict[VaultBackend, VaultProvider] = {}
_instances_lock = threading.Lock()


def get_vault(backend: VaultBackend | str | None = None) -> VaultProvider:
    """Return the cached provider for *backend* (default: ``settings.vault_provider``).

    Refuses the local backend in production-like environments, whatever the
    caller: a backstop for any process whose startup guard did not run. The
    cutover script reads the local store through ``LocalVaultProvider`` itself.
    """
    settings = get_settings()
    selected = VaultBackend(backend if backend is not None else settings.vault_provider)
    if selected == VaultBackend.local and settings.env in PRODUCTION_LIKE_ENVS:
        raise RuntimeError(f"The local vault is not permitted when APP_ENV={settings.env}")
    with _instances_lock:
        instance = _instances.get(selected)
        if instance is None:
            instance = _PROVIDERS[selected]()
            _instances[selected] = instance
        return instance


def assert_credential_backend_permitted(credential) -> VaultBackend:
    """Raise RuntimeError when the credential's backend is refused in this environment."""
    backend = VaultBackend(credential.vault_backend)
    env = get_settings().env
    if backend == VaultBackend.local and env in PRODUCTION_LIKE_ENVS:
        raise RuntimeError(
            f"Credential {credential.name!r} uses the local vault, "
            f"which is not permitted when APP_ENV={env}"
        )
    return backend


def resolve_credential_secret(credential) -> str:
    """Resolve a Credential row's secret through the backend named on the row."""
    backend = assert_credential_backend_permitted(credential)
    return get_vault(backend).resolve(credential.vault_ref)
