"""Lifecycle report generation: evidence rows, safe rendering, and compression."""

from __future__ import annotations

import csv
import gzip
import io
import unicodedata
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.models.account_lifecycle import AccountLifecycleEvent
from app.models.enums import PLATFORM_SCOPE, EventRisk, LifecycleEventType, ReportType
from app.services.lifecycle_coverage import compute_coverage

MAX_REPORT_ROWS = 50_000
MAX_RAW_ARTIFACT_BYTES = 25 * 1024 * 1024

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
_DANGEROUS_FORMULA_PREFIXES = frozenset("=+-@")
_VALID_EVENT_TYPES = frozenset(value.value for value in LifecycleEventType)
_VALID_RISKS = frozenset(value.value for value in EventRisk)
_RISK_ORDER = {
    EventRisk.critical: 0,
    EventRisk.high: 1,
    EventRisk.medium: 2,
    EventRisk.low: 3,
}


class ReportSizeLimitExceeded(ValueError):
    """A report exceeded a supported materialization or artifact boundary."""


@dataclass(frozen=True)
class ReportArtifact:
    rows: list[dict]
    gzipped: bytes
    filename: str
    coverage: dict


def gzip_bytes(raw: bytes) -> bytes:
    """Compress report bytes for immutable storage."""
    return gzip.compress(raw, mtime=0)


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


def _validated_parameters(parameters: dict) -> tuple[list[str], bool, str | None, str | None]:
    if type(parameters) is not dict:
        raise ValueError("parameters must be a dictionary")

    raw_event_types = parameters.get("event_types")
    if raw_event_types is None or (type(raw_event_types) is list and not raw_event_types):
        event_types = [LifecycleEventType.created.value]
    elif type(raw_event_types) is not list or not all(
        type(value) is str and value in _VALID_EVENT_TYPES for value in raw_event_types
    ):
        raise ValueError(
            "parameters.event_types must be a list of valid lifecycle event types"
        )
    else:
        event_types = raw_event_types

    only_privileged = parameters.get("only_privileged", False)
    if "only_privileged" in parameters and type(only_privileged) is not bool:
        raise ValueError("parameters.only_privileged must be a boolean")

    scope = parameters.get("scope")
    if scope is not None and (type(scope) is not str or scope not in {"os", "db"}):
        raise ValueError("parameters.scope must be one of: os, db")

    min_risk = parameters.get("min_risk")
    if min_risk is not None and (
        type(min_risk) is not str or min_risk not in _VALID_RISKS
    ):
        raise ValueError("parameters.min_risk must be one of: critical, high, medium, low")

    return event_types, only_privileged, scope, min_risk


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
    event_types, only_privileged, scope, min_risk = _validated_parameters(parameters)
    query = db.query(AccountLifecycleEvent).filter(
        AccountLifecycleEvent.detected_at >= start,
        AccountLifecycleEvent.detected_at < end,
        AccountLifecycleEvent.collection_mode.is_distinct_from("mock"),
    )

    query = query.filter(AccountLifecycleEvent.event_type.in_(event_types))

    if only_privileged:
        query = query.filter(AccountLifecycleEvent.is_privileged_at_event.is_(True))

    if scope in ("os", "db"):
        wanted_platforms = [platform for platform, value in PLATFORM_SCOPE.items() if value == scope]
        query = query.filter(AccountLifecycleEvent.platform.in_(wanted_platforms))

    if min_risk is not None:
        threshold = _RISK_ORDER[EventRisk(min_risk)]
        allowed_risks = [risk for risk, order in _RISK_ORDER.items() if order <= threshold]
        query = query.filter(AccountLifecycleEvent.risk_at_event.in_(allowed_risks))

    events = query.order_by(
        AccountLifecycleEvent.detected_at.desc(),
        AccountLifecycleEvent.id.asc(),
    ).limit(MAX_REPORT_ROWS + 1).all()
    if len(events) > MAX_REPORT_ROWS:
        raise ReportSizeLimitExceeded(
            f"report exceeds maximum row count of {MAX_REPORT_ROWS}"
        )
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


def _is_ignorable_formula_prefix(value: str) -> bool:
    return value.isspace() or unicodedata.category(value) in {"Cc", "Cf"}


def _starts_spreadsheet_formula(value: str) -> bool:
    for character in value:
        if _is_ignorable_formula_prefix(character):
            continue
        return character in _DANGEROUS_FORMULA_PREFIXES
    return False


def _is_xml_legal(codepoint: int) -> bool:
    return (
        codepoint in {0x09, 0x0A, 0x0D}
        or 0x20 <= codepoint <= 0xD7FF
        or 0xE000 <= codepoint <= 0xFFFD
        or 0x10000 <= codepoint <= 0x10FFFF
    )


def _visible_xml_safe(value: str) -> str:
    result: list[str] = []
    for character in value:
        codepoint = ord(character)
        if character == "\\":
            result.append("\\\\")
        elif _is_xml_legal(codepoint):
            result.append(character)
        elif codepoint <= 0xFF:
            result.append(f"\\x{codepoint:02X}")
        else:
            result.append(f"\\u{codepoint:04X}")
    return "".join(result)


def _safe_spreadsheet_value(value: Any) -> Any:
    if isinstance(value, str):
        is_formula = _starts_spreadsheet_formula(value)
        value = _visible_xml_safe(value)
        if is_formula:
            return f"'{value}"
    return value


def _enforce_row_limit(rows: list[dict]) -> None:
    if len(rows) > MAX_REPORT_ROWS:
        raise ReportSizeLimitExceeded(
            f"report exceeds maximum row count of {MAX_REPORT_ROWS}"
        )


def _enforce_raw_size(raw: bytes) -> bytes:
    if len(raw) > MAX_RAW_ARTIFACT_BYTES:
        raise ReportSizeLimitExceeded(
            f"report artifact exceeds maximum raw size of {MAX_RAW_ARTIFACT_BYTES} bytes"
        )
    return raw


def _raise_raw_size_limit() -> None:
    raise ReportSizeLimitExceeded(
        f"report artifact exceeds maximum raw size of {MAX_RAW_ARTIFACT_BYTES} bytes"
    )


def _safe_value_utf8_size(value: Any, remaining: int) -> int:
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    if len(value) > remaining:
        _raise_raw_size_limit()

    size = 1 if _starts_spreadsheet_formula(value) else 0
    for character in value:
        codepoint = ord(character)
        if character == "\\":
            size += 2
        elif not _is_xml_legal(codepoint):
            size += 4 if codepoint <= 0xFF else 6
        elif codepoint <= 0x7F:
            size += 1
        elif codepoint <= 0x7FF:
            size += 2
        elif codepoint <= 0xFFFF:
            size += 3
        else:
            size += 4
        if size > remaining:
            _raise_raw_size_limit()
    return size


def _preflight_row_payload(values, total: int) -> int:
    row_size = len(LIFECYCLE_COLUMNS)
    if total + row_size > MAX_RAW_ARTIFACT_BYTES:
        _raise_raw_size_limit()
    for value in values:
        row_size += _safe_value_utf8_size(
            value, MAX_RAW_ARTIFACT_BYTES - total - row_size
        )
    return total + row_size


def _preflight_raw_payload(rows: list[dict]) -> None:
    total = _preflight_row_payload(LIFECYCLE_COLUMNS, 0)
    for row in rows:
        values = (row.get(column, "") for column in LIFECYCLE_COLUMNS)
        total = _preflight_row_payload(values, total)


class _LimitedBytesIO(io.BytesIO):
    def write(self, data: bytes) -> int:
        if self.tell() + len(data) > MAX_RAW_ARTIFACT_BYTES:
            _raise_raw_size_limit()
        return super().write(data)


def _render_csv(rows: list[dict]) -> bytes:
    buffer = _LimitedBytesIO()
    text_stream = io.TextIOWrapper(
        buffer, encoding="utf-8", newline="", write_through=True
    )
    writer = csv.DictWriter(
        text_stream,
        fieldnames=list(LIFECYCLE_COLUMNS),
        lineterminator="\n",
    )
    try:
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    column: _safe_spreadsheet_value(row.get(column, ""))
                    for column in LIFECYCLE_COLUMNS
                }
            )
    finally:
        text_stream.detach()
    return buffer.getvalue()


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


def _cleanup_write_only_workbook(workbook) -> None:
    # OpenPyXL only removes write-only temp XML after its ZIP member is written.
    # No public workbook API cleans a failed save, so use each writer's lifecycle API.
    for sheet in workbook.worksheets:
        rows = getattr(sheet, "_rows", None)
        if rows is not None:
            with suppress(Exception):
                rows.close()
        writer = getattr(sheet, "_writer", None)
        if writer is not None:
            with suppress(Exception):
                writer.close()
            with suppress(Exception):
                writer.cleanup()


def _render_xlsx(rows: list[dict]) -> bytes:
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    workbook = Workbook(write_only=True)
    sheet = workbook.create_sheet("Lifecycle")
    sheet.sheet_view.showGridLines = False
    sheet.freeze_panes = "A2"
    last_column = get_column_letter(len(LIFECYCLE_COLUMNS))
    sheet.auto_filter.ref = f"A1:{last_column}{len(rows) + 1}"
    for index, width in enumerate(_COLUMN_WIDTHS, start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.row_dimensions[1].height = 30

    header_fill = PatternFill(fill_type="solid", fgColor="1F4E78")
    header_cells = []
    for column in LIFECYCLE_COLUMNS:
        cell = WriteOnlyCell(sheet, value=column)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        header_cells.append(cell)
    sheet.append(header_cells)

    for row in rows:
        row_cells = []
        for column in LIFECYCLE_COLUMNS:
            value = _xlsx_value(row.get(column, ""))
            cell = WriteOnlyCell(sheet, value=value)
            _set_xlsx_number_format(cell, value)
            cell.alignment = Alignment(vertical="top")
            row_cells.append(cell)
        sheet.append(row_cells)

    buffer = _LimitedBytesIO()
    try:
        workbook.save(buffer)
    finally:
        _cleanup_write_only_workbook(workbook)
    return buffer.getvalue()


def render_rows(rows: list[dict], fmt: str) -> tuple[bytes, str]:
    """Render rows; unknown formats fall back to CSV without failing a scheduled run."""
    _enforce_row_limit(rows)
    _preflight_raw_payload(rows)
    if fmt == "xlsx":
        return _enforce_raw_size(_render_xlsx(rows)), "xlsx"
    return _enforce_raw_size(_render_csv(rows)), "csv"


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
