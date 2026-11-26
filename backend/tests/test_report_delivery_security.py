"""Fail-closed SMTP transport, authentication, and error-boundary tests."""

from __future__ import annotations

import gzip
import smtplib
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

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

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def starttls(self, *, context):
        return None

    def login(self, username, password):
        return None

    def send_message(self, message, *, from_addr, to_addrs):
        return None


def _run():
    return SimpleNamespace(
        id=uuid.UUID(int=51),
        parameters={"_email_recipients": ["private@example.com"]},
        window_start=datetime(2026, 8, 1, tzinfo=UTC),
        window_end=datetime(2026, 8, 8, tzinfo=UTC),
    )


def _artifact(gzipped=None):
    return ReportArtifact(
        rows=[{"account_name": "alice"}],
        gzipped=gzip.compress(b"account_name\nalice\n", mtime=0)
        if gzipped is None
        else gzipped,
        filename="account_lifecycle.csv",
        coverage={"coverage_pct": 100, "assets_stale": 0, "assets_total": 1},
    )


def _deliver(monkeypatch, settings, smtp_factory, *, artifact=None):
    monkeypatch.setattr(delivery, "get_settings", lambda: settings)
    monkeypatch.setattr(delivery.smtplib, "SMTP", smtp_factory)
    return delivery.deliver_report(
        _DB(),
        run=_run(),
        schedule_name="Weekly lifecycle",
        artifact=artifact or _artifact(),
    )


@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        (
            _Settings(smtp_use_tls=False),
            "SMTP TLS is required; email delivery skipped.",
        ),
        (
            _Settings(smtp_use_tls=None),
            "SMTP TLS is required; email delivery skipped.",
        ),
        (
            _Settings(
                smtp_use_tls=False,
                smtp_username="mailer",
                smtp_password_vault_ref="vault://mail/password",
            ),
            "SMTP TLS is required; email delivery skipped.",
        ),
        (
            _Settings(smtp_username="mailer", smtp_password_vault_ref=None),
            "SMTP authentication is incomplete; email delivery skipped.",
        ),
        (
            _Settings(
                smtp_username=None,
                smtp_password_vault_ref="vault://mail/password",
            ),
            "SMTP authentication is incomplete; email delivery skipped.",
        ),
    ],
)
def test_insecure_or_partial_auth_configuration_never_reads_vault_or_connects(
    monkeypatch, settings, expected
):
    def forbidden():
        raise AssertionError("vault must not be accessed")

    def forbidden_connect(*_args, **_kwargs):
        raise AssertionError("SMTP must not connect")

    monkeypatch.setattr(delivery, "get_vault", forbidden)

    assert _deliver(monkeypatch, settings, forbidden_connect) == expected


@pytest.mark.parametrize(
    ("second_settings", "expected"),
    [
        (
            _Settings(smtp_use_tls=False),
            "SMTP TLS is required; email delivery skipped.",
        ),
        (
            _Settings(smtp_username="mailer", smtp_password_vault_ref=None),
            "SMTP authentication is incomplete; email delivery skipped.",
        ),
        (
            _Settings(smtp_host="   "),
            "SMTP is not configured; email delivery skipped.",
        ),
    ],
)
def test_settings_are_revalidated_immediately_before_smtp_connect(
    monkeypatch, second_settings, expected
):
    settings_reads = iter([_Settings(), second_settings])
    monkeypatch.setattr(delivery, "get_settings", lambda: next(settings_reads))
    monkeypatch.setattr(
        delivery.smtplib,
        "SMTP",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("invalid second settings read must stop SMTP")
        ),
    )

    error = delivery.deliver_report(
        _DB(), run=_run(), schedule_name="Weekly lifecycle", artifact=_artifact()
    )

    assert error == expected


@pytest.mark.parametrize("failure_read", [1, 2])
def test_settings_provider_exception_is_nonfatal_and_never_persisted(
    monkeypatch, failure_read
):
    reads = 0

    def settings():
        nonlocal reads
        reads += 1
        if reads == failure_read:
            raise _SecretError()
        return _Settings()

    monkeypatch.setattr(delivery, "get_settings", settings)
    monkeypatch.setattr(
        delivery.smtplib,
        "SMTP",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("settings failure must stop SMTP")
        ),
    )
    logs = []
    monkeypatch.setattr(
        delivery.log, "warning", lambda event, **values: logs.append((event, values))
    )

    error = delivery.deliver_report(
        _DB(), run=_run(), schedule_name="Weekly lifecycle", artifact=_artifact()
    )

    assert error == "SMTP is not configured; email delivery skipped."
    assert "smtp-secret" not in repr((error, logs))
    assert "stolen@example.com" not in repr((error, logs))
    assert logs == [
        (
            "report.email_failed",
            {"category": "configuration", "error_type": "_SecretError"},
        )
    ]


class _SecretError(Exception):
    def __str__(self):
        return "smtp-secret\r\nBcc: stolen@example.com"

    def __repr__(self):
        return "SecretError('smtp-secret\\r\\nBcc: stolen@example.com')"


@pytest.mark.parametrize(
    ("failure_point", "expected", "error_type"),
    [
        ("connect", "SMTP connection failed; email delivery skipped.", "OSError"),
        ("tls", "SMTP TLS negotiation failed; email delivery skipped.", "_SecretError"),
        (
            "auth",
            "SMTP authentication failed; email delivery skipped.",
            "SMTPAuthenticationError",
        ),
        (
            "recipients",
            "SMTP rejected report recipients; email delivery skipped.",
            "SMTPRecipientsRefused",
        ),
        ("delivery", "SMTP delivery failed; email delivery skipped.", "_SecretError"),
    ],
)
def test_smtp_exception_details_are_never_returned_or_logged(
    monkeypatch, failure_point, expected, error_type
):
    settings = _Settings(
        smtp_username="mailer",
        smtp_password_vault_ref="vault://mail/password",
    )
    secret = "smtp-secret"
    monkeypatch.setattr(
        delivery, "get_vault", lambda: SimpleNamespace(resolve=lambda _ref: secret)
    )
    logs = []
    monkeypatch.setattr(
        delivery.log, "warning", lambda event, **values: logs.append((event, values))
    )

    class FailingSMTP(_SMTP):
        def starttls(self, *, context):
            if failure_point == "tls":
                raise _SecretError()

        def login(self, username, password):
            if failure_point == "auth":
                raise smtplib.SMTPAuthenticationError(535, repr(_SecretError()))

        def send_message(self, message, *, from_addr, to_addrs):
            if failure_point == "recipients":
                raise smtplib.SMTPRecipientsRefused(
                    {"private@example.com": (550, b"private@example.com denied")}
                )
            if failure_point == "delivery":
                raise _SecretError()

    def connect(host, port, timeout):
        if failure_point == "connect":
            raise OSError(str(_SecretError()))
        return FailingSMTP(host, port, timeout)

    error = _deliver(monkeypatch, settings, connect)

    assert error == expected
    combined = repr((error, logs))
    assert secret not in combined
    assert "private@example.com" not in combined
    assert "stolen@example.com" not in combined
    assert len(error) <= 1_024
    assert logs == [
        (
            "report.email_failed",
            {
                "category": failure_point,
                "error_type": error_type,
            },
        )
    ]


def test_vault_exception_details_are_never_returned_or_logged(monkeypatch):
    settings = _Settings(
        smtp_username="mailer",
        smtp_password_vault_ref="vault://private/mail-password",
    )
    monkeypatch.setattr(
        delivery,
        "get_vault",
        lambda: SimpleNamespace(
            resolve=lambda _ref: (_ for _ in ()).throw(_SecretError())
        ),
    )
    logs = []
    monkeypatch.setattr(
        delivery.log, "warning", lambda event, **values: logs.append((event, values))
    )
    connected = []

    error = _deliver(
        monkeypatch,
        settings,
        lambda *_args, **_kwargs: connected.append(True) or _SMTP(*_args, **_kwargs),
    )

    assert error == "SMTP credential retrieval failed; email delivery skipped."
    assert connected == []
    combined = repr((error, logs))
    assert "smtp-secret" not in combined
    assert "stolen@example.com" not in combined
    assert "vault://private/mail-password" not in combined
    assert logs == [
        (
            "report.email_failed",
            {"category": "vault", "error_type": "_SecretError"},
        )
    ]


def test_decompression_exception_details_are_never_returned_or_logged(monkeypatch):
    logs = []
    monkeypatch.setattr(
        delivery.log, "warning", lambda event, **values: logs.append((event, values))
    )
    connected = []

    error = _deliver(
        monkeypatch,
        _Settings(),
        lambda *_args, **_kwargs: connected.append(True) or _SMTP(*_args, **_kwargs),
        artifact=_artifact(gzipped=b"not-gzip private@example.com"),
    )

    assert error == "Report attachment preparation failed; email delivery skipped."
    assert connected == []
    assert "private@example.com" not in repr((error, logs))
    assert logs == [
        (
            "report.email_failed",
            {"category": "attachment", "error_type": "BadGzipFile"},
        )
    ]


def test_unexpected_exception_details_are_never_returned_or_logged(monkeypatch):
    monkeypatch.setattr(delivery, "get_settings", lambda: _Settings())
    monkeypatch.setattr(
        delivery,
        "_send_email",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(_SecretError()),
    )
    logs = []
    monkeypatch.setattr(
        delivery.log, "warning", lambda event, **values: logs.append((event, values))
    )

    error = delivery.deliver_report(
        _DB(), run=_run(), schedule_name="Weekly lifecycle", artifact=_artifact()
    )

    assert error == "SMTP delivery failed; email delivery skipped."
    assert "smtp-secret" not in repr((error, logs))
    assert "stolen@example.com" not in repr((error, logs))
    assert logs == [
        (
            "report.email_failed",
            {"category": "unexpected", "error_type": "_SecretError"},
        )
    ]
