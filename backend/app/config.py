"""Application configuration loaded from environment variables."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

AppEnv = Literal["development", "test", "uat", "staging", "production"]
PRODUCTION_LIKE_ENVS = {"uat", "staging", "production"}
PRODUCTION_SECRET_SENTINELS = {
    "dev-only-change-me",
    "change-me-please-to-a-long-random-string",
    "secret",
    "changeme",
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_", env_file=".env", extra="ignore")

    name: str = Field(default="adpct", alias="APP_NAME")
    env: AppEnv = Field(alias="APP_ENV")
    secret_key: str = Field(default="dev-only-change-me", alias="APP_SECRET_KEY")
    jwt_alg: str = Field(default="HS256", alias="APP_JWT_ALG")
    access_token_ttl_min: int = Field(default=60, alias="APP_ACCESS_TOKEN_TTL_MIN")
    refresh_token_ttl_min: int = Field(default=720, alias="APP_REFRESH_TOKEN_TTL_MIN")
    cors_origins: str = Field(default="http://localhost:5173", alias="APP_CORS_ORIGINS")
    rate_limit_login_per_min: int = Field(default=5, alias="APP_RATE_LIMIT_LOGIN_PER_MIN")
    webauthn_rp_id: str | None = Field(default=None, alias="APP_WEBAUTHN_RP_ID")
    webauthn_origin: str | None = Field(default=None, alias="APP_WEBAUTHN_ORIGIN")
    # Inactivity tiering thresholds (days). Governance defaults: 30 warn / 90 critical.
    inactivity_warn_days: int = Field(default=30, alias="INACTIVITY_WARN_DAYS")
    inactivity_critical_days: int = Field(default=90, alias="INACTIVITY_CRITICAL_DAYS")
    lifecycle_coverage_sla_days: int = Field(
        default=7, ge=0, alias="LIFECYCLE_COVERAGE_SLA_DAYS"
    )
    # Optional email delivery. Store only a vault reference; resolve the
    # password at send time and never place secret material in settings.
    smtp_host: str | None = Field(default=None, alias="SMTP_HOST")
    smtp_port: int = Field(default=587, alias="SMTP_PORT")
    smtp_username: str | None = Field(default=None, alias="SMTP_USERNAME")
    smtp_password_vault_ref: str | None = Field(
        default=None, alias="SMTP_PASSWORD_VAULT_REF"
    )
    smtp_use_tls: bool = Field(default=True, alias="SMTP_USE_TLS")
    smtp_from: str | None = Field(default=None, alias="SMTP_FROM")

    database_url: str = Field(
        default="postgresql+psycopg://adpct:adpct@postgres:5432/adpct",
        alias="DATABASE_URL",
    )
    redis_url: str = Field(default="redis://redis:6379/0", alias="REDIS_URL")
    celery_broker_url: str = Field(default="redis://redis:6379/1", alias="CELERY_BROKER_URL")
    celery_result_backend: str = Field(default="redis://redis:6379/2", alias="CELERY_RESULT_BACKEND")

    demo_mode: bool = Field(default=False, alias="DEMO_MODE")
    demo_seed_enabled: bool = Field(default=False, alias="DEMO_SEED_ENABLED")

    collector_mode: Literal["mock", "live"] = Field(default="live", alias="COLLECTOR_MODE")
    collector_ssh_timeout: int = Field(default=30, alias="COLLECTOR_SSH_TIMEOUT")
    collector_winrm_timeout: int = Field(default=30, alias="COLLECTOR_WINRM_TIMEOUT")
    collector_db_timeout: int = Field(default=20, alias="COLLECTOR_DB_TIMEOUT")

    vault_provider: Literal["local", "cyberark", "hashicorp", "azure", "aws"] = Field(
        default="local", alias="VAULT_PROVIDER"
    )
    vault_local_fernet_key: str | None = Field(default=None, alias="VAULT_LOCAL_FERNET_KEY")
    # Path to a file containing the Fernet key (Docker secrets mount or plain file).
    # Takes precedence over VAULT_LOCAL_FERNET_KEY when set.
    vault_local_fernet_key_file: str | None = Field(default=None, alias="VAULT_LOCAL_FERNET_KEY_FILE")

    # HashiCorp Vault (KV v2 via AppRole). AppRole ids come from files (Docker
    # secrets), never inline env values.
    vault_addr: str | None = Field(default=None, alias="VAULT_ADDR")
    vault_namespace: str | None = Field(default=None, alias="VAULT_NAMESPACE")
    vault_approle_role_id_file: str | None = Field(default=None, alias="VAULT_APPROLE_ROLE_ID_FILE")
    vault_approle_secret_id_file: str | None = Field(
        default=None, alias="VAULT_APPROLE_SECRET_ID_FILE"
    )
    vault_cacert: str | None = Field(default=None, alias="VAULT_CACERT")
    vault_timeout_seconds: float = Field(default=10, alias="VAULT_TIMEOUT")

    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    log_json: bool = Field(default=True, alias="LOG_JSON")

    # AI Assistant (optional — feature is disabled when key is absent or blank)
    anthropic_api_key: str | None = Field(default=None, alias="ANTHROPIC_API_KEY")

    @field_validator("env", mode="before")
    @classmethod
    def normalize_env(cls, value: str) -> str:
        if value == "dev":
            return "development"
        if value == "prod":
            return "production"
        return value

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


def _validate_hashicorp_settings(settings: Settings) -> None:
    """Name the first missing HashiCorp setting; never echo values."""
    if not settings.vault_addr:
        raise RuntimeError("VAULT_PROVIDER=hashicorp requires VAULT_ADDR.")
    if not settings.vault_addr.lower().startswith("https://"):
        raise RuntimeError(
            f"VAULT_ADDR must use https:// when APP_ENV={settings.env} "
            "and VAULT_PROVIDER=hashicorp."
        )
    for name, path in (
        ("VAULT_APPROLE_ROLE_ID_FILE", settings.vault_approle_role_id_file),
        ("VAULT_APPROLE_SECRET_ID_FILE", settings.vault_approle_secret_id_file),
    ):
        if not path:
            raise RuntimeError(f"VAULT_PROVIDER=hashicorp requires {name}.")
        if not Path(path).is_file():
            raise RuntimeError(
                f"VAULT_PROVIDER=hashicorp requires {name} to name an existing file."
            )


def validate_startup_settings(settings: Settings) -> None:
    """Fail closed when a production-like environment is configured unsafely."""
    smtp_username = getattr(settings, "smtp_username", None)
    smtp_vault_ref = getattr(settings, "smtp_password_vault_ref", None)
    has_smtp_username = isinstance(smtp_username, str) and bool(smtp_username.strip())
    has_smtp_vault_ref = isinstance(smtp_vault_ref, str) and bool(smtp_vault_ref.strip())
    if has_smtp_username != has_smtp_vault_ref:
        raise RuntimeError(
            "SMTP_USERNAME and SMTP_PASSWORD_VAULT_REF must be configured together."
        )
    if has_smtp_vault_ref and settings.vault_provider == "hashicorp":
        # The SMTP password resolves through the default provider, so with
        # HashiCorp it must be a vault:// ref; a left-over local-store key would
        # only fail later, at the first report email.
        from app.services.vault import parse_hashicorp_ref

        try:
            parse_hashicorp_ref(smtp_vault_ref.strip())
        except ValueError:
            raise RuntimeError(
                "SMTP_PASSWORD_VAULT_REF must be a vault://<mount>/<path>#<key> reference "
                "when VAULT_PROVIDER=hashicorp."
            ) from None

    smtp_host = getattr(settings, "smtp_host", None)
    smtp_from = getattr(settings, "smtp_from", None)
    smtp_is_configured = any(
        isinstance(value, str) and bool(value.strip())
        for value in (smtp_host, smtp_from)
    )
    if (
        settings.env in PRODUCTION_LIKE_ENVS
        and smtp_is_configured
        and getattr(settings, "smtp_use_tls", True) is not True
    ):
        raise RuntimeError(
            "SMTP_USE_TLS=true is required when SMTP is configured in UAT, staging, "
            "or production."
        )

    if settings.env in PRODUCTION_LIKE_ENVS and settings.demo_mode:
        raise RuntimeError(
            f"DEMO_MODE=true is not permitted when APP_ENV={settings.env}. "
            "Disable demo mode before starting UAT, staging, or production."
        )

    if settings.env in PRODUCTION_LIKE_ENVS and settings.collector_mode == "mock":
        raise RuntimeError(
            f"COLLECTOR_MODE=mock is not permitted when APP_ENV={settings.env}. "
            "Mock collectors fabricate discovery data; set COLLECTOR_MODE=live."
        )

    if settings.env == "production":
        if (
            settings.secret_key in PRODUCTION_SECRET_SENTINELS
            or len(settings.secret_key) < 32
        ):
            raise RuntimeError(
                "APP_SECRET_KEY must be a cryptographically random string of at least 32 "
                "characters in production. Generate one with: "
                "python -c \"import secrets; print(secrets.token_hex(32))\""
            )
        if settings.demo_seed_enabled:
            raise RuntimeError(
                "DEMO_SEED_ENABLED=true is not permitted when APP_ENV=production. "
                "Production startup must not seed demo/sample data."
            )

    if settings.env in PRODUCTION_LIKE_ENVS:
        if settings.vault_provider == "local":
            raise RuntimeError(
                f"VAULT_PROVIDER=local is not permitted when APP_ENV={settings.env}. "
                "Set VAULT_PROVIDER=hashicorp."
            )
        elif settings.vault_provider != "hashicorp":
            raise RuntimeError(
                f"VAULT_PROVIDER={settings.vault_provider} is not implemented; "
                "set VAULT_PROVIDER=hashicorp."
            )
        else:
            _validate_hashicorp_settings(settings)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
