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


SMTP_REF_ERROR = (
    "SMTP_PASSWORD_VAULT_REF must be a vault://<mount>/<path>#<key> reference "
    "when VAULT_PROVIDER=hashicorp."
)


def _hashicorp(tmp_path, env="production", **overrides):
    role = tmp_path / "role_id"
    secret = tmp_path / "secret_id"
    role.write_text("r")
    secret.write_text("s")
    values = {
        "VAULT_PROVIDER": "hashicorp",
        "VAULT_ADDR": "https://vault.example.com:8200",
        "VAULT_APPROLE_ROLE_ID_FILE": str(role),
        "VAULT_APPROLE_SECRET_ID_FILE": str(secret),
        "SMTP_USERNAME": "mailer",
    }
    values.update(overrides)
    return _settings(env, **values)


@pytest.mark.parametrize(
    "ref",
    [
        "local/smtp",  # a local-store key, left over from before the cutover
        "secret/adpct/credentials/smtp#password",  # missing the vault:// scheme
        "vault://secret",  # no path
        "vault://secret/adpct/../smtp#password",  # traversal
    ],
)
@pytest.mark.parametrize("env", ["development", "production"])
def test_hashicorp_startup_refuses_an_smtp_ref_that_is_not_a_vault_ref(tmp_path, env, ref):
    with pytest.raises(RuntimeError) as exc:
        validate_startup_settings(_hashicorp(tmp_path, env, SMTP_PASSWORD_VAULT_REF=ref))
    assert str(exc.value) == SMTP_REF_ERROR


@pytest.mark.parametrize(
    "ref",
    [
        "vault://secret/adpct/credentials/smtp#password",
        " vault://secret/adpct/credentials/smtp ",  # delivery strips the ref before use
    ],
)
def test_hashicorp_startup_accepts_a_vault_smtp_ref(tmp_path, ref):
    validate_startup_settings(_hashicorp(tmp_path, SMTP_PASSWORD_VAULT_REF=ref))


def test_hashicorp_startup_without_smtp_auth_needs_no_ref(tmp_path):
    validate_startup_settings(_hashicorp(tmp_path, SMTP_USERNAME=None))


def test_local_provider_keeps_local_smtp_refs_in_development():
    validate_startup_settings(
        _settings("development", SMTP_USERNAME="mailer", SMTP_PASSWORD_VAULT_REF="local/smtp")
    )
