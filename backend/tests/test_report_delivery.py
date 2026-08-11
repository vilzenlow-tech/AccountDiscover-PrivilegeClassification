"""Report delivery always notifies and treats SMTP as a nonfatal channel."""

from __future__ import annotations

import gzip
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.config import Settings
from app.models.notification import Notification
from app.services import report_delivery as delivery
from app.services.reports import ReportArtifact


class _Settings:
    smtp_host = "smtp.example.com"
    smtp_port = 587
    smtp_username = None
    smtp_password_vault_ref = None
    smtp_use_tls = True
    smtp_from = "reports@example.com"

    def __init__(self, **overrides):
        self.__dict__.update(overrides)


class _DB:
    def __init__(self):
        self.added = []

    def add(self, value):
        self.added.append(value)


class _SMTP:
    def __init__(self, host, port, timeout):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.tls_context = None
        self.login_args = None
        self.message = None
        self.from_addr = None
        self.to_addrs = None
        self.login_error = None
        self.send_error = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def starttls(self, *, context):
        self.tls_context = context

    def login(self, username, password):
        self.login_args = (username, password)
        if self.login_error:
            raise self.login_error

    def send_message(self, message, *, from_addr, to_addrs):
        self.message = message
        self.from_addr = from_addr
        self.to_addrs = to_addrs
        if self.send_error:
            raise self.send_error


def _run(recipients=None):
    parameters = {} if recipients is None else {"_email_recipients": recipients}
    return SimpleNamespace(
        id=uuid.UUID(int=41),
        parameters=parameters,
        window_start=datetime(2026, 8, 1, tzinfo=UTC),
        window_end=datetime(2026, 8, 8, tzinfo=UTC),
    )


def _artifact(filename="account_lifecycle.csv", raw=b"account_name\nalice\n"):
    return ReportArtifact(
        rows=[{"account_name": "alice"}, {"account_name": "bob"}],
        gzipped=gzip.compress(raw, mtime=0),
        filename=filename,
        coverage={"coverage_pct": 87.5, "assets_stale": 3, "assets_total": 24},
    )


def _install_smtp(monkeypatch, settings=None, *, on_connect=None):
    created = []

    def connect(host, port, timeout):
        if on_connect:
            on_connect()
        server = _SMTP(host, port, timeout)
        created.append(server)
        return server

    monkeypatch.setattr(delivery, "get_settings", lambda: settings or _Settings())
    monkeypatch.setattr(delivery.smtplib, "SMTP", connect)
    return created


def _notification(db):
    assert len(db.added) == 1
    assert isinstance(db.added[0], Notification)
    return db.added[0]


@pytest.mark.parametrize(
    ("host", "sender", "expected"),
    [
        (None, "a@b.com", False),
        ("smtp.example.com", None, False),
        ("  ", "a@b.com", False),
        ("smtp.example.com", "  ", False),
        (" smtp.example.com ", " a@b.com ", True),
        ("smtp.example.com\r\ninvalid", "a@b.com", False),
        ("smtp.example.com", "a@b.com\r\nBcc: x@y.com", False),
    ],
)
def test_smtp_configured_requires_safe_nonblank_host_and_sender(host, sender, expected):
    assert delivery.smtp_configured(_Settings(smtp_host=host, smtp_from=sender)) is expected


def test_settings_store_only_smtp_vault_reference():
    settings = Settings(
        _env_file=None,
        APP_ENV="test",
        SMTP_HOST="smtp.example.com",
        SMTP_PORT=2525,
        SMTP_USERNAME="mailer",
        SMTP_PASSWORD_VAULT_REF="vault://mail/password",
        SMTP_USE_TLS=False,
        SMTP_FROM="reports@example.com",
    )

    assert settings.smtp_port == 2525
    assert settings.smtp_password_vault_ref == "vault://mail/password"
    assert settings.smtp_use_tls is False
    assert "smtp_password" not in Settings.model_fields


@pytest.mark.parametrize("recipients", [None, []])
def test_no_recipients_adds_complete_notification_without_reading_smtp(
    monkeypatch, recipients
):
    db = _DB()

    def settings_must_not_be_read():
        raise AssertionError("SMTP settings read without recipients")

    monkeypatch.setattr(delivery, "get_settings", settings_must_not_be_read)

    assert (
        delivery.deliver_report(
            db,
            run=_run(recipients),
            schedule_name="Weekly lifecycle",
            artifact=_artifact(),
        )
        is None
    )
    notification = _notification(db)
    assert notification.kind == "report.ready"
    assert notification.severity == "info"
    assert notification.title == "Report ready: Weekly lifecycle"
    assert notification.body == "2 rows. Coverage 87.5% (3 assets stale)."
    assert notification.context == {
        "report_run_id": str(uuid.UUID(int=41)),
        "filename": "account_lifecycle.csv",
    }


def test_missing_smtp_configuration_is_stable_and_nonfatal(monkeypatch):
    db = _DB()
    created = _install_smtp(monkeypatch, _Settings(smtp_host="   "))

    error = delivery.deliver_report(
        db,
        run=_run(["audit@example.com"]),
        schedule_name="Weekly lifecycle",
        artifact=_artifact(),
    )

    assert error == "SMTP is not configured; email delivery skipped."
    assert created == []
    assert _notification(db).kind == "report.ready"


@pytest.mark.parametrize(
    "recipients",
    [
        "audit@example.com",
        [True],
        ["not-an-email"],
        ["audit@example.com\r\nBcc: victim@example.com"],
    ],
)
def test_invalid_recipients_return_stable_error_without_connecting(
    monkeypatch, recipients
):
    db = _DB()
    created = _install_smtp(monkeypatch)

    error = delivery.deliver_report(
        db,
        run=_run(recipients),
        schedule_name="Weekly lifecycle",
        artifact=_artifact(),
    )

    assert error == "Invalid email recipients; email delivery skipped."
    assert created == []
    assert _notification(db).kind == "report.ready"


def test_notification_exists_before_smtp_connect(monkeypatch):
    db = _DB()

    def assert_notification_added():
        assert _notification(db).kind == "report.ready"

    _install_smtp(monkeypatch, on_connect=assert_notification_added)

    assert (
        delivery.deliver_report(
            db,
            run=_run(["audit@example.com"]),
            schedule_name="Weekly lifecycle",
            artifact=_artifact(),
        )
        is None
    )


@pytest.mark.parametrize(
    ("filename", "raw", "content_type"),
    [
        ("lifecycle.csv", b"name\nalice\n", "text/csv"),
        (
            "lifecycle.xlsx",
            b"PK\x03\x04fake-workbook",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
    ],
)
def test_email_uses_tls_hidden_envelope_recipients_and_decompressed_attachment(
    monkeypatch, filename, raw, content_type
):
    db = _DB()
    settings = _Settings(
        smtp_host=" smtp.example.com ", smtp_from=" reports@example.com "
    )
    created = _install_smtp(monkeypatch, settings)
    tls_context = object()
    monkeypatch.setattr(delivery.ssl, "create_default_context", lambda: tls_context)

    error = delivery.deliver_report(
        db,
        run=_run(
            [" alice@example.com ", "ALICE@example.com", "bob@example.com"]
        ),
        schedule_name="Weekly lifecycle",
        artifact=_artifact(filename=filename, raw=raw),
    )

    assert error is None
    server = created[0]
    assert (server.host, server.port, server.timeout) == (
        "smtp.example.com",
        587,
        30,
    )
    assert server.tls_context is tls_context
    assert server.login_args is None
    assert server.from_addr == "reports@example.com"
    assert server.to_addrs == ["alice@example.com", "bob@example.com"]
    assert server.message["To"] == "reports@example.com"
    assert server.message["Bcc"] is None
    serialized = server.message.as_string()
    assert "alice@example.com" not in serialized
    assert "bob@example.com" not in serialized
    attachment = next(server.message.iter_attachments())
    assert attachment.get_filename() == filename
    assert attachment.get_content_type() == content_type
    assert attachment.get_payload(decode=True) == raw


@pytest.mark.parametrize(
    ("username", "vault_ref"),
    [(None, None), ("mailer", None), (None, "vault://mail/password")],
)
def test_vault_and_login_are_skipped_without_complete_auth_pair(
    monkeypatch, username, vault_ref
):
    settings = _Settings(
        smtp_username=username,
        smtp_password_vault_ref=vault_ref,
        smtp_use_tls=False,
    )
    created = _install_smtp(monkeypatch, settings)

    def vault_must_not_be_read():
        raise AssertionError("vault read without username and reference")

    monkeypatch.setattr(delivery, "get_vault", vault_must_not_be_read)
    monkeypatch.setattr(
        delivery.ssl,
        "create_default_context",
        lambda: (_ for _ in ()).throw(AssertionError("TLS context built when disabled")),
    )

    assert (
        delivery.deliver_report(
            _DB(),
            run=_run(["audit@example.com"]),
            schedule_name="Weekly lifecycle",
            artifact=_artifact(),
        )
        is None
    )
    assert created[0].login_args is None
    assert created[0].tls_context is None


def test_vault_resolves_at_send_time_and_login_uses_secret(monkeypatch):
    settings = _Settings(
        smtp_username=" mailer ",
        smtp_password_vault_ref=" vault://mail/password ",
    )
    created = _install_smtp(monkeypatch, settings)
    calls = []
    vault = SimpleNamespace(resolve=lambda ref: calls.append(ref) or "smtp-secret")
    monkeypatch.setattr(delivery, "get_vault", lambda: vault)

    assert delivery.smtp_configured(settings) is True
    assert calls == []

    assert (
        delivery.deliver_report(
            _DB(),
            run=_run(["audit@example.com"]),
            schedule_name="Weekly lifecycle",
            artifact=_artifact(),
        )
        is None
    )
    assert calls == ["vault://mail/password"]
    assert created[0].login_args == ("mailer", "smtp-secret")


def test_header_inputs_are_normalized_without_recipient_disclosure(monkeypatch):
    created = _install_smtp(monkeypatch)
    injected_name = "Monthly\r\nBcc: victim@example.com"
    injected_filename = "report.csv\r\nBcc: victim@example.com"

    assert (
        delivery.deliver_report(
            _DB(),
            run=_run(["audit@example.com"]),
            schedule_name=injected_name,
            artifact=_artifact(filename=injected_filename),
        )
        is None
    )

    message = created[0].message
    assert "\r" not in str(message["Subject"])
    assert "\n" not in str(message["Subject"])
    assert message["Bcc"] is None
    attachment = next(message.iter_attachments())
    assert "\r" not in attachment.get_filename()
    assert "\n" not in attachment.get_filename()


def test_vault_and_smtp_failures_are_nonfatal_truncated_and_secret_safe(monkeypatch):
    secret = "smtp-super-secret"
    settings = _Settings(
        smtp_username="mailer",
        smtp_password_vault_ref="vault://mail/password",
    )
    created = _install_smtp(monkeypatch, settings)
    vault = SimpleNamespace(resolve=lambda _ref: secret)
    monkeypatch.setattr(delivery, "get_vault", lambda: vault)
    safe_logs = []
    monkeypatch.setattr(
        delivery.log,
        "warning",
        lambda event, **values: safe_logs.append((event, values)),
    )

    def fail_login(username, password):
        created[0].login_args = (username, password)
        raise RuntimeError(f"{secret}\r\n" + "X" * 2_000)

    def connect_with_failure(host, port, timeout):
        server = _SMTP(host, port, timeout)
        created.append(server)
        server.login = fail_login
        return server

    created.clear()
    monkeypatch.setattr(delivery.smtplib, "SMTP", connect_with_failure)
    db = _DB()

    error = delivery.deliver_report(
        db,
        run=_run(["audit@example.com"]),
        schedule_name="Weekly lifecycle",
        artifact=_artifact(),
    )

    assert len(error) == 1_024
    assert secret not in error
    assert "\r" not in error and "\n" not in error
    assert secret not in repr(safe_logs)
    assert _notification(db).kind == "report.ready"


def test_vault_failure_returns_error_without_connecting(monkeypatch):
    settings = _Settings(
        smtp_username="mailer",
        smtp_password_vault_ref="vault://mail/password",
    )
    created = _install_smtp(monkeypatch, settings)
    vault = SimpleNamespace(
        resolve=lambda _ref: (_ for _ in ()).throw(LookupError("vault unavailable"))
    )
    monkeypatch.setattr(delivery, "get_vault", lambda: vault)

    error = delivery.deliver_report(
        _DB(),
        run=_run(["audit@example.com"]),
        schedule_name="Weekly lifecycle",
        artifact=_artifact(),
    )

    assert error == "LookupError: vault unavailable"
    assert created == []
