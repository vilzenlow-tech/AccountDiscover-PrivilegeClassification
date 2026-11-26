"""The Celery worker runs the API's startup guard and refuses to start when it fails.

Celery's Signal.send logs and swallows any Exception a receiver raises, so the
hook must turn a refusal into SystemExit for the worker to stop.
"""
from __future__ import annotations

import pytest
from celery.signals import worker_init

from app.config import Settings
from app.workers import celery_app as worker_module


def _production(**overrides) -> Settings:
    values = {
        "APP_ENV": "production",
        "APP_SECRET_KEY": "x" * 64,
        "COLLECTOR_MODE": "live",
        "VAULT_PROVIDER": "local",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def test_real_worker_construction_runs_the_startup_guard(monkeypatch):
    seen = []

    def guard(settings):
        seen.append(settings)
        raise RuntimeError("guard refused")

    monkeypatch.setattr(worker_module, "validate_startup_settings", guard)
    with pytest.raises(SystemExit) as exc:
        worker_module.celery.WorkController(pool_cls="solo", concurrency=1)
    assert seen == [worker_module.get_settings()]
    assert exc.value.code == "adpct worker refused to start: guard refused"


def test_worker_refuses_to_start_with_the_local_vault_in_production(monkeypatch):
    monkeypatch.setattr(worker_module, "get_settings", lambda: _production())
    with pytest.raises(SystemExit) as exc:
        worker_init.send(sender=None)
    assert exc.value.code == (
        "adpct worker refused to start: VAULT_PROVIDER=local is not permitted when "
        "APP_ENV=production. Set VAULT_PROVIDER=hashicorp."
    )


def test_worker_refuses_a_non_vault_smtp_ref_with_hashicorp(monkeypatch, tmp_path):
    role = tmp_path / "role_id"
    secret = tmp_path / "secret_id"
    role.write_text("r")
    secret.write_text("s")
    unsafe = _production(
        VAULT_PROVIDER="hashicorp",
        VAULT_ADDR="https://vault.example.com:8200",
        VAULT_APPROLE_ROLE_ID_FILE=str(role),
        VAULT_APPROLE_SECRET_ID_FILE=str(secret),
        SMTP_USERNAME="mailer",
        SMTP_PASSWORD_VAULT_REF="local/smtp",
    )
    monkeypatch.setattr(worker_module, "get_settings", lambda: unsafe)
    with pytest.raises(SystemExit) as exc:
        worker_init.send(sender=None)
    assert "SMTP_PASSWORD_VAULT_REF" in exc.value.code


def test_worker_starts_with_safe_settings(monkeypatch):
    safe = Settings(_env_file=None, APP_ENV="development", COLLECTOR_MODE="mock")
    monkeypatch.setattr(worker_module, "get_settings", lambda: safe)
    assert worker_module.refuse_unsafe_worker_settings() is None
