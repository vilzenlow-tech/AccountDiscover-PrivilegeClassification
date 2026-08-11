"""In-app report notification with optional, nonfatal SMTP delivery."""

from __future__ import annotations

import gzip
import smtplib
import ssl
import unicodedata
import uuid
from email.headerregistry import Address
from email.message import EmailMessage
from typing import Any

import structlog
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.notification import Notification
from app.services.vault import get_vault

log = structlog.get_logger()

_INVALID_RECIPIENTS = "Invalid email recipients; email delivery skipped."
_MISSING_SMTP = "SMTP is not configured; email delivery skipped."
_TLS_REQUIRED = "SMTP TLS is required; email delivery skipped."
_INCOMPLETE_AUTH = "SMTP authentication is incomplete; email delivery skipped."
_VAULT_FAILED = "SMTP credential retrieval failed; email delivery skipped."
_ATTACHMENT_FAILED = "Report attachment preparation failed; email delivery skipped."
_CONNECT_FAILED = "SMTP connection failed; email delivery skipped."
_TLS_FAILED = "SMTP TLS negotiation failed; email delivery skipped."
_AUTH_FAILED = "SMTP authentication failed; email delivery skipped."
_RECIPIENTS_REJECTED = "SMTP rejected report recipients; email delivery skipped."
_DELIVERY_FAILED = "SMTP delivery failed; email delivery skipped."


class _EmailSendFailure(Exception):
    """An email failure whose text is safe to persist on a report run."""

    def __init__(self, message: str, *, category: str, error_type: str) -> None:
        super().__init__(message)
        self.category = category
        self.error_type = error_type


def _contains_header_control(value: str) -> bool:
    return any(unicodedata.category(character) in {"Cc", "Cf"} for character in value)


def _email_address(value: Any, *, name: str) -> str:
    if type(value) is not str:
        raise ValueError(f"{name} must be an email address")
    candidate = value.strip()
    if not candidate or _contains_header_control(candidate):
        raise ValueError(f"{name} must be an email address")
    try:
        address = Address(addr_spec=candidate)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be an email address") from exc
    if not address.username or not address.domain:
        raise ValueError(f"{name} must be an email address")
    return address.addr_spec


def _smtp_host(value: Any) -> str:
    if type(value) is not str:
        return ""
    host = value.strip()
    if not host or _contains_header_control(host):
        return ""
    return host


def smtp_configured(settings: Any | None = None) -> bool:
    """Return whether a safe nonblank SMTP endpoint and sender exist."""
    current = settings or get_settings()
    if not _smtp_host(current.smtp_host):
        return False
    try:
        _email_address(current.smtp_from, name="SMTP_FROM")
    except ValueError:
        return False
    return True


def _header_text(value: Any, *, fallback: str, limit: int) -> str:
    if type(value) is not str:
        return fallback
    cleaned = "".join(
        " " if unicodedata.category(character) in {"Cc", "Cf"} else character
        for character in value
    )
    cleaned = " ".join(cleaned.split())
    return (cleaned or fallback)[:limit]


def _filename(value: Any) -> str:
    filename = _header_text(value, fallback="report", limit=255)
    return filename.replace("/", "_").replace("\\", "_")


def _normalize_recipients(value: Any) -> list[str]:
    if value is None:
        return []
    if type(value) is not list:
        raise ValueError(_INVALID_RECIPIENTS)
    recipients: list[str] = []
    seen: set[str] = set()
    for raw in value:
        try:
            recipient = _email_address(raw, name="recipient")
        except ValueError as exc:
            raise ValueError(_INVALID_RECIPIENTS) from exc
        key = recipient.casefold()
        if key not in seen:
            recipients.append(recipient)
            seen.add(key)
    return recipients


def _attachment_type(filename: str) -> tuple[str, str]:
    lower = filename.casefold()
    if lower.endswith(".csv"):
        return "text", "csv"
    if lower.endswith(".xlsx"):
        return (
            "application",
            "vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    return "application", "octet-stream"


def _failure(
    message: str, *, category: str, exc: Exception | None = None
) -> _EmailSendFailure:
    return _EmailSendFailure(
        message,
        category=category,
        error_type=type(exc).__name__ if exc is not None else "ConfigurationError",
    )


def _auth_value(value: Any) -> str:
    if value is None:
        return ""
    if type(value) is not str or _contains_header_control(value):
        raise _failure(_INCOMPLETE_AUTH, category="configuration")
    return value.strip()


def _send_email(
    recipients: list[str],
    *,
    subject: str,
    body: str,
    attachment: bytes,
    filename: str,
    message_id: str,
) -> None:
    try:
        settings = get_settings()
    except Exception as exc:
        raise _failure(_MISSING_SMTP, category="configuration", exc=exc) from None
    try:
        host = _smtp_host(settings.smtp_host)
        sender = _email_address(settings.smtp_from, name="SMTP_FROM")
    except (AttributeError, ValueError) as exc:
        raise _failure(_MISSING_SMTP, category="configuration", exc=exc) from None
    if not host:
        raise _failure(_MISSING_SMTP, category="configuration")
    if getattr(settings, "smtp_use_tls", None) is not True:
        raise _failure(_TLS_REQUIRED, category="configuration")

    username = _auth_value(getattr(settings, "smtp_username", None))
    vault_ref = _auth_value(getattr(settings, "smtp_password_vault_ref", None))
    if bool(username) != bool(vault_ref):
        raise _failure(_INCOMPLETE_AUTH, category="configuration")

    try:
        payload = gzip.decompress(attachment)
        maintype, subtype = _attachment_type(filename)
        message = EmailMessage()
        message["From"] = sender
        # Envelope recipients are explicit and never copied into visible headers.
        message["To"] = sender
        message["Subject"] = subject
        message["Message-ID"] = message_id
        message.set_content(body)
        message.add_attachment(
            payload,
            maintype=maintype,
            subtype=subtype,
            filename=filename,
        )
    except Exception as exc:
        raise _failure(_ATTACHMENT_FAILED, category="attachment", exc=exc) from None

    password: str | None = None
    if username:
        try:
            password = get_vault().resolve(vault_ref)
        except Exception as exc:
            raise _failure(_VAULT_FAILED, category="vault", exc=exc) from None

    phase = "connect"
    try:
        with smtplib.SMTP(host, settings.smtp_port, timeout=30) as server:
            phase = "tls"
            server.starttls(context=ssl.create_default_context())
            if username:
                phase = "auth"
                server.login(username, password)
            phase = "delivery"
            server.send_message(message, from_addr=sender, to_addrs=recipients)
    except smtplib.SMTPRecipientsRefused as exc:
        raise _failure(_RECIPIENTS_REJECTED, category="recipients", exc=exc) from None
    except Exception as exc:
        if phase == "connect":
            raise _failure(_CONNECT_FAILED, category="connect", exc=exc) from None
        if phase == "tls":
            raise _failure(_TLS_FAILED, category="tls", exc=exc) from None
        if phase == "auth":
            raise _failure(_AUTH_FAILED, category="auth", exc=exc) from None
        raise _failure(_DELIVERY_FAILED, category="delivery", exc=exc) from None


def email_delivery_requested(parameters: Any) -> bool:
    """Return whether a frozen run requested any email delivery."""
    if type(parameters) is not dict:
        return False
    recipients = parameters.get("_email_recipients")
    return recipients is not None and recipients != []


def stage_report_notification(
    db: Session, *, run, schedule_name: str, artifact
) -> None:
    """Add the in-app ready notification without external side effects."""
    safe_name = _header_text(schedule_name, fallback="Ad-hoc report", limit=220)
    safe_filename = _filename(artifact.filename)
    coverage = artifact.coverage if type(artifact.coverage) is dict else {}
    db.add(
        Notification(
            kind="report.ready",
            severity="info",
            title=f"Report ready: {safe_name}"[:255],
            body=(
                f"{len(artifact.rows)} rows. "
                f"Coverage {coverage.get('coverage_pct', 0)}% "
                f"({coverage.get('assets_stale', 0)} assets stale)."
            ),
            context={"report_run_id": str(run.id), "filename": safe_filename},
        )
    )


def _message_id(run_id: Any) -> str:
    stable_id = uuid.UUID(str(run_id)).hex
    return f"<report-run-{stable_id}@adpct.invalid>"


def send_report_email(*, run, schedule_name: str, artifact=None) -> str | None:
    """Attempt email from a durable run snapshot without touching the database."""
    parameters = run.parameters if type(run.parameters) is dict else {}
    try:
        recipients = _normalize_recipients(parameters.get("_email_recipients"))
    except ValueError:
        return _INVALID_RECIPIENTS
    if not recipients:
        return None
    try:
        configured = smtp_configured()
    except Exception as exc:
        log.warning(
            "report.email_failed",
            category="configuration",
            error_type=type(exc).__name__,
        )
        return _MISSING_SMTP
    if not configured:
        return _MISSING_SMTP

    if artifact is None:
        row_count = run.row_count or 0
        coverage = (
            run.coverage_snapshot if type(run.coverage_snapshot) is dict else {}
        )
        attachment = run.artifact_gzip
        safe_filename = _filename(run.artifact_filename)
    else:
        row_count = len(artifact.rows)
        coverage = artifact.coverage if type(artifact.coverage) is dict else {}
        attachment = artifact.gzipped
        safe_filename = _filename(artifact.filename)
    safe_name = _header_text(schedule_name, fallback="Ad-hoc report", limit=220)

    try:
        _send_email(
            recipients,
            subject=f"[ADPCT] {safe_name}",
            body=(
                f"{row_count} rows for window "
                f"{run.window_start.isoformat()} to {run.window_end.isoformat()}.\n"
                f"Coverage {coverage.get('coverage_pct', 0)}% of "
                f"{coverage.get('assets_total', 0)} assets."
            ),
            attachment=attachment,
            filename=safe_filename,
            message_id=_message_id(run.id),
        )
        return None
    except _EmailSendFailure as exc:
        error = str(exc)[:1_024]
        log.warning(
            "report.email_failed",
            category=exc.category,
            error_type=exc.error_type,
        )
        return error
    except Exception as exc:
        log.warning(
            "report.email_failed",
            category="unexpected",
            error_type=type(exc).__name__,
        )
        return _DELIVERY_FAILED


def deliver_report(
    db: Session, *, run, schedule_name: str, artifact
) -> str | None:
    """Compatibility wrapper for callers that still combine staging and email."""
    stage_report_notification(
        db,
        run=run,
        schedule_name=schedule_name,
        artifact=artifact,
    )
    return send_report_email(
        run=run,
        schedule_name=schedule_name,
        artifact=artifact,
    )
