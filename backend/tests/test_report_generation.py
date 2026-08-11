"""Lifecycle report generation preserves evidence and produces safe audit artifacts."""

import csv
import gzip
import io
import uuid
from datetime import UTC, datetime, timedelta, timezone

import pytest
from openpyxl import load_workbook
from openpyxl.utils import get_column_letter

from app.models.account_lifecycle import AccountLifecycleEvent
from app.models.asset import Asset
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    EventDisposition,
    EventRisk,
    LifecycleEventType,
    Platform,
    PrincipalType,
    PrivilegeClass,
    ReportType,
)
from app.services.reports import (
    LIFECYCLE_COLUMNS,
    generate_report,
    gzip_bytes,
    lifecycle_rows,
    render_rows,
)

START = datetime(2026, 8, 1, tzinfo=UTC)
END = datetime(2026, 8, 8, tzinfo=UTC)
EXPECTED_COLUMNS = (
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


def _event(
    event_id: int,
    *,
    detected_at: datetime,
    name: str,
    asset_id: uuid.UUID | None = None,
    snapshot_hostname: str | None = None,
    snapshot_ip: str | None = "192.0.2.10",
    platform: Platform = Platform.windows,
    event_type: LifecycleEventType = LifecycleEventType.created,
    privileged: bool = False,
    risk: EventRisk = EventRisk.low,
    collection_mode: str | None = "live",
) -> AccountLifecycleEvent:
    return AccountLifecycleEvent(
        id=uuid.UUID(int=event_id),
        asset_id=asset_id,
        asset_id_at_event=asset_id or uuid.UUID(int=10_000 + event_id),
        asset_hostname_at_event=snapshot_hostname or f"snapshot-{name}",
        asset_ip_address_at_event=snapshot_ip,
        account_name=name,
        previous_account_name=f"old-{name}" if event_type == LifecycleEventType.renamed else None,
        auth_source=AuthSource.local,
        platform=platform,
        event_type=event_type,
        detected_at=detected_at,
        privilege_classification_at_event=(
            PrivilegeClass.full_admin if privileged else PrivilegeClass.non_privileged
        ),
        is_privileged_at_event=privileged,
        principal_type_at_event=PrincipalType.human,
        enabled_status_at_event=EnabledStatus.enabled,
        asset_criticality_at_event="critical" if privileged else "low",
        asset_environment_at_event="prod",
        risk_at_event=risk,
        collection_mode=collection_mode,
        disposition=EventDisposition.pending,
    )


def _render_row(**overrides) -> dict:
    row = dict.fromkeys(EXPECTED_COLUMNS, "")
    row.update(overrides)
    return row


def _first_rendered_row(row: dict, fmt: str) -> dict:
    data, _ = render_rows([row], fmt)
    if fmt == "csv":
        return next(csv.DictReader(io.StringIO(data.decode("utf-8"))))
    sheet = load_workbook(io.BytesIO(data))["Lifecycle"]
    return dict(zip(EXPECTED_COLUMNS, (cell.value for cell in sheet[2]), strict=True))


def test_gzip_roundtrips():
    raw = b"hostname,account_name\nhost1,alice\n"

    assert gzip.decompress(gzip_bytes(raw)) == raw


def test_lifecycle_columns_are_stable():
    assert LIFECYCLE_COLUMNS == EXPECTED_COLUMNS


def test_csv_writes_exact_headers_with_zero_rows():
    data, extension = render_rows([], "csv")

    assert extension == "csv"
    assert next(csv.reader(io.StringIO(data.decode("utf-8")))) == list(EXPECTED_COLUMNS)


def test_unknown_format_falls_back_to_csv():
    data, extension = render_rows([], "toml")

    assert extension == "csv"
    assert data.startswith(b"detected_at,event_type,hostname,")


def test_csv_preserves_ordinary_values_and_row_count():
    rows = [_render_row(account_name="00123"), _render_row(account_name="alice")]

    data, _ = render_rows(rows, "csv")
    parsed = list(csv.DictReader(io.StringIO(data.decode("utf-8"))))

    assert [row["account_name"] for row in parsed] == ["00123", "alice"]


def test_csv_neutralizes_spreadsheet_formula_prefixes():
    dangerous = {
        "hostname": "=HYPERLINK(\"https://example.invalid\")",
        "ip_address": "+1+1",
        "account_name": "-2+3",
        "previous_account_name": "@SUM(A1:A2)",
        "auth_source": "\t=cmd",
        "classification": "\r=cmd",
    }

    data, _ = render_rows([_render_row(**dangerous, ticket_reference="SAFE-123")], "csv")
    row = next(csv.DictReader(io.StringIO(data.decode("utf-8"))))

    for column, value in dangerous.items():
        assert row[column] == f"'{value}"
    assert row["ticket_reference"] == "SAFE-123"


def test_xlsx_writes_exact_headers_with_zero_rows():
    data, extension = render_rows([], "xlsx")
    workbook = load_workbook(io.BytesIO(data))

    assert extension == "xlsx"
    assert workbook.sheetnames == ["Lifecycle"]
    sheet = workbook["Lifecycle"]
    assert sheet.max_row == 1
    assert [cell.value for cell in sheet[1]] == list(EXPECTED_COLUMNS)
    assert sheet.auto_filter.ref == f"A1:{get_column_letter(len(EXPECTED_COLUMNS))}1"


def test_xlsx_has_a_single_styled_audit_sheet():
    data, extension = render_rows([_render_row(account_name="alice")], "xlsx")
    workbook = load_workbook(io.BytesIO(data))

    assert extension == "xlsx"
    assert workbook.sheetnames == ["Lifecycle"]
    sheet = workbook["Lifecycle"]
    assert [cell.value for cell in sheet[1]] == list(EXPECTED_COLUMNS)
    assert all(cell.font.bold and cell.font.color.type == "rgb" for cell in sheet[1])
    assert all(cell.fill.fill_type == "solid" for cell in sheet[1])
    assert sheet.freeze_panes == "A2"
    assert sheet.auto_filter.ref == f"A1:{get_column_letter(len(EXPECTED_COLUMNS))}2"
    assert sheet.sheet_view.showGridLines is False
    assert all(sheet.column_dimensions[get_column_letter(index)].width for index in range(1, 22))
    assert sheet["G2"].value == "alice"
    assert sheet["G2"].number_format == "@"


def test_xlsx_uses_explicit_datetime_number_and_text_formats():
    data, _ = render_rows(
        [
            _render_row(
                detected_at=datetime(2026, 8, 2, 3, 4, 5, tzinfo=UTC),
                account_name=123,
                previous_account_name="00123",
            )
        ],
        "xlsx",
    )
    sheet = load_workbook(io.BytesIO(data))["Lifecycle"]

    assert sheet["A2"].value == datetime(2026, 8, 2, 3, 4, 5)
    assert sheet["A2"].number_format == "yyyy-mm-dd hh:mm:ss"
    assert sheet["G2"].value == 123
    assert sheet["G2"].number_format == "#,##0.###"
    assert sheet["H2"].value == "00123"
    assert sheet["H2"].number_format == "@"


def test_xlsx_neutralizes_spreadsheet_formula_prefixes():
    dangerous = ["=1+1", "+1+1", "-1+1", "@SUM(A1:A2)", "\t=cmd", "\r=cmd"]
    stored_values = ["'=1+1", "'+1+1", "'-1+1", "'@SUM(A1:A2)", "'\t=cmd", "'\n=cmd"]
    row = _render_row(**dict(zip(EXPECTED_COLUMNS[:6], dangerous, strict=True)))

    data, _ = render_rows([row], "xlsx")
    sheet = load_workbook(io.BytesIO(data))["Lifecycle"]

    for cell, stored_value in zip(sheet[2][:6], stored_values, strict=True):
        assert cell.value == stored_value
        assert cell.data_type != "f"


@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
def test_renderers_neutralize_formula_prefixes_after_ignorable_leading_text(fmt):
    malicious = {
        "hostname": "   =1+1",
        "ip_address": "\ufeff+1+1",
        "account_name": "\xa0-1+1",
        "previous_account_name": "\t\r@SUM(A1:A2)",
        "auth_source": "\x00=cmd",
    }

    rendered = _first_rendered_row(
        _render_row(**malicious, classification="  Normal", ticket_reference="SAFE-123"),
        fmt,
    )

    assert rendered["hostname"] == "'   =1+1"
    assert rendered["ip_address"] == "'\ufeff+1+1"
    assert rendered["account_name"] == "'\xa0-1+1"
    expected_control_prefix = "'\t\n@SUM(A1:A2)" if fmt == "xlsx" else "'\t\r@SUM(A1:A2)"
    assert rendered["previous_account_name"] == expected_control_prefix
    assert rendered["auth_source"] == "'\\x00=cmd"
    assert rendered["classification"] == "  Normal"
    assert rendered["ticket_reference"] == "SAFE-123"


@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
def test_renderers_escape_xml_illegal_controls_as_visible_audit_text(fmt):
    rendered = _first_rendered_row(
        _render_row(account_name="alice\x00admin\x0bops", hostname="ordinary-host"),
        fmt,
    )

    assert rendered["account_name"] == "alice\\x00admin\\x0Bops"
    assert rendered["hostname"] == "ordinary-host"


def test_lifecycle_rows_use_half_open_window_default_type_and_stable_order(db_session):
    tied_at = START + timedelta(days=1)
    db_session.add_all(
        [
            _event(8, detected_at=START - timedelta(microseconds=1), name="before"),
            _event(7, detected_at=START, name="at-start"),
            _event(3, detected_at=tied_at, name="tie-high-id"),
            _event(2, detected_at=tied_at, name="tie-low-id"),
            _event(1, detected_at=END - timedelta(hours=1), name="latest"),
            _event(9, detected_at=END, name="at-end"),
            _event(10, detected_at=START + timedelta(hours=1), name="fabricated", collection_mode="mock"),
            _event(11, detected_at=START + timedelta(hours=2), name="renamed", event_type=LifecycleEventType.renamed),
        ]
    )
    db_session.flush()

    rows = lifecycle_rows(db_session, start=START, end=END, parameters={})

    assert [row["account_name"] for row in rows] == [
        "latest",
        "tie-low-id",
        "tie-high-id",
        "at-start",
    ]


def test_lifecycle_rows_use_immutable_asset_snapshot(db_session):
    asset = Asset(hostname="mutable-host", ip_address="198.51.100.7", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    db_session.add(
        _event(
            1,
            detected_at=START,
            name="snapshot-user",
            asset_id=asset.id,
            snapshot_hostname="frozen-host",
            snapshot_ip="192.0.2.44",
        )
    )
    db_session.flush()
    asset.hostname = "changed-after-event"
    asset.ip_address = "203.0.113.9"
    db_session.flush()

    row = lifecycle_rows(db_session, start=START, end=END, parameters={})[0]

    assert tuple(row) == EXPECTED_COLUMNS
    assert row["hostname"] == "frozen-host"
    assert row["ip_address"] == "192.0.2.44"


def test_lifecycle_rows_apply_scope_privileged_and_minimum_risk_filters(db_session):
    db_session.add_all(
        [
            _event(1, detected_at=START, name="critical-os", privileged=True, risk=EventRisk.critical),
            _event(2, detected_at=START, name="high-os", privileged=True, risk=EventRisk.high, platform=Platform.ubuntu),
            _event(3, detected_at=START, name="medium-os", privileged=True, risk=EventRisk.medium),
            _event(4, detected_at=START, name="high-db", privileged=True, risk=EventRisk.high, platform=Platform.mysql),
            _event(5, detected_at=START, name="high-normal", risk=EventRisk.high),
        ]
    )
    db_session.flush()

    rows = lifecycle_rows(
        db_session,
        start=START,
        end=END,
        parameters={"scope": "os", "only_privileged": True, "min_risk": "high"},
    )

    assert [row["account_name"] for row in rows] == ["critical-os", "high-os"]


def test_lifecycle_rows_accept_explicit_event_types(db_session):
    db_session.add_all(
        [
            _event(1, detected_at=START, name="created"),
            _event(2, detected_at=START, name="renamed", event_type=LifecycleEventType.renamed),
        ]
    )
    db_session.flush()

    rows = lifecycle_rows(
        db_session,
        start=START,
        end=END,
        parameters={"event_types": ["renamed"]},
    )

    assert [row["account_name"] for row in rows] == ["renamed"]
    assert rows[0]["previous_account_name"] == "old-renamed"


@pytest.mark.parametrize(
    ("start", "end", "message"),
    [
        (datetime(2026, 8, 1), END, "start must be timezone-aware"),
        (START, datetime(2026, 8, 8), "end must be timezone-aware"),
        (END, START, "start must be on or before end"),
    ],
)
def test_lifecycle_rows_reject_invalid_time_boundaries(db_session, start, end, message):
    with pytest.raises(ValueError, match=f"^{message}$"):
        lifecycle_rows(db_session, start=start, end=end, parameters={})


def test_lifecycle_rows_normalize_aware_boundaries_to_utc(db_session):
    plus_eight = timezone(timedelta(hours=8))
    db_session.add(_event(1, detected_at=START, name="utc-row"))
    db_session.flush()

    rows = lifecycle_rows(
        db_session,
        start=datetime(2026, 8, 1, 8, tzinfo=plus_eight),
        end=datetime(2026, 8, 8, 8, tzinfo=plus_eight),
        parameters={},
    )

    assert [row["account_name"] for row in rows] == ["utc-row"]
    assert rows[0]["detected_at"] == "2026-08-01T00:00:00+00:00"


def test_generate_report_returns_gzipped_artifact_and_current_coverage(db_session):
    asset = Asset(hostname="coverage-host", platform=Platform.windows)
    db_session.add(asset)
    db_session.flush()
    db_session.add(_event(1, detected_at=START, name="alice", asset_id=asset.id))
    db_session.flush()

    artifact = generate_report(
        db_session,
        report_type=ReportType.account_lifecycle,
        parameters={},
        start=START,
        end=END,
        fmt="csv",
    )

    assert [row["account_name"] for row in artifact.rows] == ["alice"]
    assert artifact.filename == "account_lifecycle_20260808_000000.csv"
    assert gzip.decompress(artifact.gzipped).startswith(b"detected_at,event_type,hostname,")
    assert set(artifact.coverage) == {
        "as_of",
        "basis",
        "basis_definition",
        "sla_days",
        "assets_total",
        "assets_in_sla",
        "assets_stale",
        "assets_never_scanned",
        "coverage_pct",
        "stale_asset_ids",
    }
    assert artifact.coverage["assets_total"] == 1
    assert artifact.coverage["assets_in_sla"] == 0
    assert artifact.coverage["assets_never_scanned"] == 1


def test_generate_report_rejects_unsupported_report_type(db_session):
    with pytest.raises(ValueError, match="^unsupported report type: housekeeping$"):
        generate_report(
            db_session,
            report_type="housekeeping",
            parameters={},
            start=START,
            end=END,
            fmt="csv",
        )
