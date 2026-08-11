"""Lifecycle report generation: evidence rows, safe rendering, and compression."""

from __future__ import annotations

import csv
import gzip
import io
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.account_lifecycle import AccountLifecycleEvent
from app.models.enums import PLATFORM_SCOPE, EventRisk, LifecycleEventType, ReportType
from app.services.lifecycle_coverage import compute_coverage

# Stable column order: a report whose columns move between runs is not evidence.
LIFECYCLE_COLUMNS: tuple[str, ...] = (
    "detected_at",
    "event_type",
    "hostname",
    "ip_address",
    "platform",
    "scope",
    "account_name",
    "previous_account_name",
    "auth_source",
    "classification",
    "privilege_class_at_event",
    "principal_type_at_event",
    "enabled_status_at_event",
    "risk_at_event",
    "asset_criticality_at_event",
    "asset_environment_at_event",
    "disposition",
    "disposition_by",
    "disposition_at",
    "ticket_reference",
    "collection_mode",
)

_COLUMN_WIDTHS: tuple[float, ...] = (
    24,
    16,
    28,
    18,
    16,
    10,
    28,
    28,
    16,
    14,
    26,
    22,
    22,
    16,
    26,
    28,
    24,
    24,
    24,
    22,
    18,
)
_DANGEROUS_SPREADSHEET_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_RISK_ORDER = {
    EventRisk.critical: 0,
    EventRisk.high: 1,
    EventRisk.medium: 2,
    EventRisk.low: 3,
}


@dataclass(frozen=True)
class ReportArtifact:
    rows: list[dict]
    gzipped: bytes
    filename: str
    coverage: dict


def gzip_bytes(raw: bytes) -> bytes:
    """Compress report bytes for immutable storage."""
    return gzip.compress(raw)


def _as_utc(value: datetime, *, name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")
    return value.astimezone(UTC)


def _validated_bounds(start: datetime, end: datetime) -> tuple[datetime, datetime]:
    start_utc = _as_utc(start, name="start")
    end_utc = _as_utc(end, name="end")
    if start_utc > end_utc:
        raise ValueError("start must be on or before end")
    return start_utc, end_utc


def _enum_value(value: Any) -> Any:
    return getattr(value, "value", value)


def _iso_utc(value: datetime | None) -> str:
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def lifecycle_rows(
    db: Session, *, start: datetime, end: datetime, parameters: dict
) -> list[dict]:
    """Return stable evidence rows for lifecycle events in the half-open `[start, end)` range."""
    start, end = _validated_bounds(start, end)
    query = db.query(AccountLifecycleEvent).filter(
        AccountLifecycleEvent.detected_at >= start,
        AccountLifecycleEvent.detected_at < end,
        AccountLifecycleEvent.collection_mode.is_distinct_from("mock"),
    )

    event_types = parameters.get("event_types") or [LifecycleEventType.created.value]
    query = query.filter(AccountLifecycleEvent.event_type.in_(event_types))

    if parameters.get("only_privileged"):
        query = query.filter(AccountLifecycleEvent.is_privileged_at_event.is_(True))

    scope = parameters.get("scope")
    if scope in ("os", "db"):
        wanted_platforms = [platform for platform, value in PLATFORM_SCOPE.items() if value == scope]
        query = query.filter(AccountLifecycleEvent.platform.in_(wanted_platforms))

    min_risk = parameters.get("min_risk")
    if min_risk:
        threshold = _RISK_ORDER[EventRisk(min_risk)]
        allowed_risks = [risk for risk, order in _RISK_ORDER.items() if order <= threshold]
        query = query.filter(AccountLifecycleEvent.risk_at_event.in_(allowed_risks))

    events = query.order_by(
        AccountLifecycleEvent.detected_at.desc(),
        AccountLifecycleEvent.id.asc(),
    ).all()
    return [
        {
            "detected_at": _iso_utc(event.detected_at),
            "event_type": _enum_value(event.event_type),
            "hostname": event.asset_hostname_at_event,
            "ip_address": event.asset_ip_address_at_event or "",
            "platform": _enum_value(event.platform),
            "scope": PLATFORM_SCOPE.get(event.platform, ""),
            "account_name": event.account_name,
            "previous_account_name": event.previous_account_name or "",
            "auth_source": _enum_value(event.auth_source),
            "classification": "PID" if event.is_privileged_at_event else "Normal",
            "privilege_class_at_event": _enum_value(
                event.privilege_classification_at_event
            ),
            "principal_type_at_event": _enum_value(event.principal_type_at_event),
            "enabled_status_at_event": _enum_value(event.enabled_status_at_event),
            "risk_at_event": _enum_value(event.risk_at_event),
            "asset_criticality_at_event": event.asset_criticality_at_event or "",
            "asset_environment_at_event": event.asset_environment_at_event or "",
            "disposition": _enum_value(event.disposition),
            "disposition_by": event.disposition_by or "",
            "disposition_at": _iso_utc(event.disposition_at),
            "ticket_reference": event.ticket_reference or "",
            "collection_mode": event.collection_mode or "",
        }
        for event in events
    ]


def _safe_spreadsheet_value(value: Any) -> Any:
    if isinstance(value, str) and value.startswith(_DANGEROUS_SPREADSHEET_PREFIXES):
        return f"'{value}"
    return value


def _render_csv(rows: list[dict]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(
        buffer,
        fieldnames=list(LIFECYCLE_COLUMNS),
        lineterminator="\n",
    )
    writer.writeheader()
    for row in rows:
        writer.writerow(
            {
                column: _safe_spreadsheet_value(row.get(column, ""))
                for column in LIFECYCLE_COLUMNS
            }
        )
    return buffer.getvalue().encode("utf-8")


def _xlsx_value(value: Any) -> Any:
    value = _safe_spreadsheet_value(value)
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.astimezone(UTC).replace(tzinfo=None)
    return value


def _set_xlsx_number_format(cell, value: Any) -> None:
    if isinstance(value, datetime):
        cell.number_format = "yyyy-mm-dd hh:mm:ss"
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        cell.number_format = "#,##0.###"
    elif isinstance(value, str):
        cell.number_format = "@"
    else:
        cell.number_format = "General"


def _render_xlsx(rows: list[dict]) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Lifecycle"
    sheet.sheet_view.showGridLines = False
    sheet.freeze_panes = "A2"

    sheet.append(list(LIFECYCLE_COLUMNS))
    header_fill = PatternFill(fill_type="solid", fgColor="1F4E78")
    for cell in sheet[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
    sheet.row_dimensions[1].height = 30

    for row_index, row in enumerate(rows, start=2):
        for column_index, column in enumerate(LIFECYCLE_COLUMNS, start=1):
            value = _xlsx_value(row.get(column, ""))
            cell = sheet.cell(row=row_index, column=column_index, value=value)
            _set_xlsx_number_format(cell, value)
            cell.alignment = Alignment(vertical="top")

    for index, width in enumerate(_COLUMN_WIDTHS, start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    last_column = get_column_letter(len(LIFECYCLE_COLUMNS))
    sheet.auto_filter.ref = f"A1:{last_column}{max(sheet.max_row, 1)}"

    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def render_rows(rows: list[dict], fmt: str) -> tuple[bytes, str]:
    """Render rows; unknown formats fall back to CSV without failing a scheduled run."""
    if fmt == "xlsx":
        return _render_xlsx(rows), "xlsx"
    return _render_csv(rows), "csv"


def generate_report(
    db: Session,
    *,
    report_type: ReportType,
    parameters: dict,
    start: datetime,
    end: datetime,
    fmt: str,
) -> ReportArtifact:
    """Generate the supported report family and freeze its compressed artifact."""
    if report_type is not ReportType.account_lifecycle:
        value = _enum_value(report_type)
        raise ValueError(f"unsupported report type: {value}")
    start, end = _validated_bounds(start, end)
    rows = lifecycle_rows(db, start=start, end=end, parameters=parameters)
    raw, extension = render_rows(rows, fmt)
    return ReportArtifact(
        rows=rows,
        gzipped=gzip_bytes(raw),
        filename=f"{report_type.value}_{end.strftime('%Y%m%d_%H%M%S')}.{extension}",
        coverage=compute_coverage(db),
    )
