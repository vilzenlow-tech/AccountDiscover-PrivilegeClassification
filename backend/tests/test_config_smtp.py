"""SMTP startup guardrails."""

import pytest

from app.config import Settings, validate_startup_settings


def _settings(env="production", **overrides):
    values = {
        "APP_ENV": env,
        "APP_SECRET_KEY": "x" * 64,
        "COLLECTOR_MODE": "live",
        "SMTP_HOST": "smtp.example.com",
        "SMTP_FROM": "reports@example.com",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.mark.parametrize("env", ["uat", "staging", "production"])
def test_production_like_startup_rejects_configured_smtp_without_tls(env):
    with pytest.raises(RuntimeError, match="SMTP_USE_TLS"):
        validate_startup_settings(_settings(env, SMTP_USE_TLS=False))


@pytest.mark.parametrize(
    ("username", "vault_ref"),
    [("mailer", None), (None, "vault://mail/password")],
)
@pytest.mark.parametrize("env", ["development", "production"])
def test_startup_rejects_partial_smtp_auth_in_every_environment(
    env, username, vault_ref
):
    with pytest.raises(RuntimeError, match="SMTP_USERNAME.*SMTP_PASSWORD_VAULT_REF"):
        validate_startup_settings(
            _settings(
                env,
                SMTP_USERNAME=username,
                SMTP_PASSWORD_VAULT_REF=vault_ref,
            )
        )


def test_development_startup_allows_tls_off_but_runtime_delivery_remains_disabled():
    validate_startup_settings(_settings("development", SMTP_USE_TLS=False))
