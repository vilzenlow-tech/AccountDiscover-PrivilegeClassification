"""In-app report notification with optional, nonfatal SMTP delivery."""

from __future__ import annotations

import gzip
import smtplib
import ssl
import unicodedata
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


class _EmailSendFailure(Exception):
    """An email failure whose text is safe to persist on a report run."""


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


def _safe_error(exc: Exception, *, secrets: tuple[str | None, ...] = ()) -> str:
    detail = str(exc)
    for secret in secrets:
        if secret:
            detail = detail.replace(secret, "[REDACTED]")
    detail = _header_text(detail, fallback="delivery failed", limit=2_048)
    return f"{type(exc).__name__}: {detail}"[:1_024]


def _send_email(
    recipients: list[str],
    *,
    subject: str,
    body: str,
    attachment: bytes,
    filename: str,
) -> None:
    settings = get_settings()
    password: str | None = None
    try:
        host = _smtp_host(settings.smtp_host)
        sender = _email_address(settings.smtp_from, name="SMTP_FROM")
        username = (settings.smtp_username or "").strip()
        vault_ref = (settings.smtp_password_vault_ref or "").strip()
        if username and vault_ref:
            password = get_vault().resolve(vault_ref)

        message = EmailMessage()
        message["From"] = sender
        # Envelope recipients are explicit and never copied into visible headers.
        message["To"] = sender
        message["Subject"] = subject
        message.set_content(body)
        maintype, subtype = _attachment_type(filename)
        message.add_attachment(
            gzip.decompress(attachment),
            maintype=maintype,
            subtype=subtype,
            filename=filename,
        )

        with smtplib.SMTP(host, settings.smtp_port, timeout=30) as server:
            if settings.smtp_use_tls:
                server.starttls(context=ssl.create_default_context())
            if username and vault_ref:
                server.login(username, password)
            server.send_message(message, from_addr=sender, to_addrs=recipients)
    except Exception as exc:
        raise _EmailSendFailure(_safe_error(exc, secrets=(password,))) from None


def deliver_report(
    db: Session, *, run, schedule_name: str, artifact
) -> str | None:
    """Add the ready notification, then attempt optional nonfatal email."""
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

    parameters = run.parameters if type(run.parameters) is dict else {}
    try:
        recipients = _normalize_recipients(parameters.get("_email_recipients"))
    except ValueError:
        return _INVALID_RECIPIENTS
    if not recipients:
        return None
    if not smtp_configured():
        return _MISSING_SMTP

    try:
        _send_email(
            recipients,
            subject=f"[ADPCT] {safe_name}",
            body=(
                f"{len(artifact.rows)} rows for window "
                f"{run.window_start.isoformat()} to {run.window_end.isoformat()}.\n"
                f"Coverage {coverage.get('coverage_pct', 0)}% of "
                f"{coverage.get('assets_total', 0)} assets."
            ),
            attachment=artifact.gzipped,
            filename=safe_filename,
        )
        return None
    except _EmailSendFailure as exc:
        error = str(exc)[:1_024]
        log.warning("report.email_failed", error_type="email_send_failure")
        return error
    except Exception as exc:
        log.warning("report.email_failed", error_type=type(exc).__name__)
        return f"{type(exc).__name__}: email delivery failed"[:1_024]
