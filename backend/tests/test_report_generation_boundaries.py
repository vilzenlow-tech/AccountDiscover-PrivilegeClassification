"""Input, size, and PostgreSQL boundary coverage for lifecycle reports."""

from __future__ import annotations

import csv
import gzip
import io
import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

import openpyxl
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

from app.models.account_lifecycle import AccountLifecycleEvent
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
from app.services import reports

START = datetime(2026, 8, 1, tzinfo=UTC)
END = datetime(2026, 8, 8, tzinfo=UTC)
BACKEND_DIR = Path(__file__).resolve().parents[1]
DATABASE_URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
EXPECTED_DATABASE_NAME = "lifecycle_backfill_test"


class _DictSubclass(dict):
    pass


class _NoQuerySession:
    def __init__(self):
        self.query_calls = 0

    def query(self, *_args, **_kwargs):
        self.query_calls += 1
        raise AssertionError("invalid parameters reached the database")


class _RecordingQuery:
    def __init__(self):
        self.limit_value = None

    def filter(self, *_args):
        return self

    def order_by(self, *_args):
        return self

    def limit(self, value):
        self.limit_value = value
        return self

    def all(self):
        return []


class _RecordingSession:
    def __init__(self):
        self.report_query = _RecordingQuery()

    def query(self, *_args):
        return self.report_query


def _event(
    event_id: int,
    *,
    name: str,
    platform: Platform = Platform.windows,
    privileged: bool = True,
    risk: EventRisk = EventRisk.high,
) -> AccountLifecycleEvent:
    return AccountLifecycleEvent(
        id=uuid.UUID(int=event_id),
        asset_id_at_event=uuid.UUID(int=20_000 + event_id),
        asset_hostname_at_event=f"snapshot-{name}",
        asset_ip_address_at_event="192.0.2.20",
        account_name=name,
        auth_source=AuthSource.local,
        platform=platform,
        event_type=LifecycleEventType.created,
        detected_at=START,
        privilege_classification_at_event=(
            PrivilegeClass.full_admin if privileged else PrivilegeClass.non_privileged
        ),
        is_privileged_at_event=privileged,
        principal_type_at_event=PrincipalType.human,
        enabled_status_at_event=EnabledStatus.enabled,
        risk_at_event=risk,
        collection_mode="live",
        disposition=EventDisposition.pending,
    )


@pytest.mark.parametrize(
    ("parameters", "message"),
    [
        (None, "parameters must be a dictionary"),
        ([], "parameters must be a dictionary"),
        (_DictSubclass(), "parameters must be a dictionary"),
        ({"event_types": "created"}, "parameters.event_types must be a list of valid lifecycle event types"),
        ({"event_types": ("created",)}, "parameters.event_types must be a list of valid lifecycle event types"),
        ({"event_types": [LifecycleEventType.created]}, "parameters.event_types must be a list of valid lifecycle event types"),
        ({"event_types": [True]}, "parameters.event_types must be a list of valid lifecycle event types"),
        ({"event_types": ["invalid"]}, "parameters.event_types must be a list of valid lifecycle event types"),
        ({"only_privileged": None}, "parameters.only_privileged must be a boolean"),
        ({"only_privileged": 1}, "parameters.only_privileged must be a boolean"),
        ({"scope": ""}, "parameters.scope must be one of: os, db"),
        ({"scope": "OS"}, "parameters.scope must be one of: os, db"),
        ({"scope": True}, "parameters.scope must be one of: os, db"),
        ({"min_risk": ""}, "parameters.min_risk must be one of: critical, high, medium, low"),
        ({"min_risk": "HIGH"}, "parameters.min_risk must be one of: critical, high, medium, low"),
        ({"min_risk": EventRisk.high}, "parameters.min_risk must be one of: critical, high, medium, low"),
    ],
)
def test_invalid_parameters_raise_stable_value_error_before_query(parameters, message):
    session = _NoQuerySession()

    with pytest.raises(ValueError, match=f"^{message}$"):
        reports.lifecycle_rows(session, start=START, end=END, parameters=parameters)

    assert session.query_calls == 0


@pytest.mark.parametrize("event_types", [None, []])
def test_absent_equivalent_event_types_default_to_created(db_session, event_types):
    db_session.add(_event(1, name="created-default"))
    db_session.flush()

    rows = reports.lifecycle_rows(
        db_session,
        start=START,
        end=END,
        parameters={
            "event_types": event_types,
            "only_privileged": False,
            "scope": None,
            "min_risk": None,
            "window_days": "owned by report_window",
            "_email_recipients": ["audit@example.com"],
        },
    )

    assert [row["account_name"] for row in rows] == ["created-default"]


def test_report_query_limits_materialization_to_one_over_policy():
    session = _RecordingSession()

    assert reports.lifecycle_rows(session, start=START, end=END, parameters={}) == []
    assert session.report_query.limit_value == reports.MAX_REPORT_ROWS + 1


def test_report_row_overflow_raises_stable_size_error(db_session, monkeypatch):
    monkeypatch.setattr(reports, "MAX_REPORT_ROWS", 2)
    db_session.add_all([_event(index, name=f"user-{index}") for index in range(1, 4)])
    db_session.flush()

    with pytest.raises(
        reports.ReportSizeLimitExceeded,
        match="^report exceeds maximum row count of 2$",
    ):
        reports.lifecycle_rows(db_session, start=START, end=END, parameters={})


def test_render_rows_applies_the_same_row_policy(monkeypatch):
    monkeypatch.setattr(reports, "MAX_REPORT_ROWS", 1)

    with pytest.raises(
        reports.ReportSizeLimitExceeded,
        match="^report exceeds maximum row count of 1$",
    ):
        reports.render_rows([{}, {}], "csv")


def test_render_rows_rejects_oversized_raw_artifact(monkeypatch):
    monkeypatch.setattr(reports, "MAX_RAW_ARTIFACT_BYTES", 64)

    with pytest.raises(
        reports.ReportSizeLimitExceeded,
        match="^report artifact exceeds maximum raw size of 64 bytes$",
    ):
        reports.render_rows([], "csv")


def test_generate_report_propagates_raw_artifact_size_policy(db_session, monkeypatch):
    monkeypatch.setattr(reports, "MAX_RAW_ARTIFACT_BYTES", 64)

    with pytest.raises(reports.ReportSizeLimitExceeded):
        reports.generate_report(
            db_session,
            report_type=ReportType.account_lifecycle,
            parameters={},
            start=START,
            end=END,
            fmt="csv",
        )


def test_xlsx_renderer_uses_write_only_workbook(monkeypatch):
    real_workbook = openpyxl.Workbook
    write_only_values = []

    def recording_workbook(*args, **kwargs):
        write_only_values.append(kwargs.get("write_only"))
        return real_workbook(*args, **kwargs)

    monkeypatch.setattr(openpyxl, "Workbook", recording_workbook)

    reports.render_rows([], "xlsx")

    assert write_only_values == [True]


def test_gzip_bytes_are_deterministic_with_zero_mtime():
    raw = b"stable audit artifact"

    first = reports.gzip_bytes(raw)
    second = reports.gzip_bytes(raw)

    assert first == second
    assert first[4:8] == b"\x00\x00\x00\x00"
    assert gzip.decompress(first) == raw


def _rendered_account_name(source: str, fmt: str) -> str:
    raw, _ = reports.render_rows([{"account_name": source}], fmt)
    if fmt == "csv":
        return next(csv.DictReader(io.StringIO(raw.decode("utf-8"))))["account_name"]
    sheet = openpyxl.load_workbook(io.BytesIO(raw))["Lifecycle"]
    return sheet.cell(row=2, column=7).value


@pytest.mark.parametrize("fmt", ["csv", "xlsx"])
@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("\x00", r"\x00"),
        (r"\x00", r"\\x00"),
        ("\ud800", r"\uD800"),
        (r"\uD800", r"\\uD800"),
        ("\\", r"\\"),
        ("left\\right\x0btrail\\x0B", r"left\\right\x0Btrail\\x0B"),
        ("\x00=1+1", r"'\x00=1+1"),
        (r"\x00=1+1", r"\\x00=1+1"),
    ],
)
def test_visible_audit_encoding_is_injective_for_controls_and_backslashes(
    fmt, source, expected
):
    assert _rendered_account_name(source, fmt) == expected


@pytest.mark.parametrize(
    ("fmt", "renderer_name"),
    [("csv", "_render_csv"), ("xlsx", "_render_xlsx")],
)
def test_giant_field_is_rejected_before_renderer_construction(
    monkeypatch, fmt, renderer_name
):
    monkeypatch.setattr(reports, "MAX_RAW_ARTIFACT_BYTES", 256)

    def renderer_must_not_start(_rows):
        raise AssertionError("renderer construction started before preflight")

    monkeypatch.setattr(reports, renderer_name, renderer_must_not_start)

    with pytest.raises(
        reports.ReportSizeLimitExceeded,
        match="^report artifact exceeds maximum raw size of 256 bytes$",
    ):
        reports.render_rows([{"account_name": "A" * 2_000_000}], fmt)


@pytest.mark.parametrize(
    ("fmt", "renderer_name"),
    [("csv", "_render_csv"), ("xlsx", "_render_xlsx")],
)
def test_cumulative_small_rows_are_rejected_before_renderer_construction(
    monkeypatch, fmt, renderer_name
):
    monkeypatch.setattr(reports, "MAX_RAW_ARTIFACT_BYTES", 4_096)

    def renderer_must_not_start(_rows):
        raise AssertionError("renderer construction started before cumulative preflight")

    monkeypatch.setattr(reports, renderer_name, renderer_must_not_start)
    rows = [{"account_name": "A"} for _ in range(256)]

    with pytest.raises(reports.ReportSizeLimitExceeded):
        reports.render_rows(rows, fmt)


def test_csv_output_sink_aborts_during_writer_construction(monkeypatch):
    monkeypatch.setattr(reports, "MAX_RAW_ARTIFACT_BYTES", 1_024)
    continued_after_write = False

    class OversizedWriter:
        def __init__(self, target, **_kwargs):
            self.target = target

        def writeheader(self):
            nonlocal continued_after_write
            self.target.write("X" * 2_048)
            continued_after_write = True

        def writerow(self, _row):
            raise AssertionError("row writing should not follow an oversized header")

    monkeypatch.setattr(reports.csv, "DictWriter", OversizedWriter)

    with pytest.raises(reports.ReportSizeLimitExceeded):
        reports.render_rows([], "csv")

    assert continued_after_write is False


def test_xlsx_output_sink_aborts_during_workbook_save(monkeypatch):
    monkeypatch.setattr(reports, "MAX_RAW_ARTIFACT_BYTES", 1_024)
    continued_after_write = False
    real_workbook = openpyxl.Workbook

    class OversizedWorkbook:
        def __init__(self):
            self.workbook = real_workbook()

        def __getattr__(self, name):
            return getattr(self.workbook, name)

        def save(self, target):
            nonlocal continued_after_write
            target.write(b"X" * 2_048)
            continued_after_write = True

    monkeypatch.setattr(openpyxl, "Workbook", lambda **_kwargs: OversizedWorkbook())

    with pytest.raises(reports.ReportSizeLimitExceeded):
        reports.render_rows([], "xlsx")

    assert continued_after_write is False


def _run_alembic(database_url: str, *args: str) -> None:
    subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND_DIR,
        env=os.environ | {"APP_ENV": "test", "DATABASE_URL": database_url},
        check=True,
        capture_output=True,
        text=True,
    )


def _reset_database(database_url: str) -> None:
    engine = create_engine(database_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("DROP SCHEMA public CASCADE"))
            connection.execute(text("CREATE SCHEMA public"))
    finally:
        engine.dispose()


@pytest.fixture
def report_filter_postgres_url() -> str:
    database_url = os.environ.get(DATABASE_URL_ENV)
    if not database_url:
        pytest.skip(f"set {DATABASE_URL_ENV} to run PostgreSQL report-filter coverage")
    parsed = make_url(database_url)
    if parsed.get_backend_name() != "postgresql" or parsed.database != EXPECTED_DATABASE_NAME:
        pytest.fail(
            f"{DATABASE_URL_ENV} must target disposable PostgreSQL database "
            f"{EXPECTED_DATABASE_NAME!r}"
        )
    return database_url


def test_postgres_validation_does_not_poison_session_and_valid_filters_match(
    report_filter_postgres_url,
):
    _reset_database(report_filter_postgres_url)
    _run_alembic(report_filter_postgres_url, "upgrade", "head")
    engine = create_engine(report_filter_postgres_url)
    Session = sessionmaker(bind=engine)
    session = Session()
    try:
        session.add_all(
            [
                _event(1, name="included-os-high"),
                _event(2, name="excluded-db-high", platform=Platform.mysql),
                _event(3, name="excluded-os-medium", risk=EventRisk.medium),
            ]
        )
        session.commit()

        with pytest.raises(ValueError):
            reports.lifecycle_rows(
                session,
                start=START,
                end=END,
                parameters={"event_types": [True]},
            )
        assert session.execute(text("SELECT 1")).scalar_one() == 1

        rows = reports.lifecycle_rows(
            session,
            start=START,
            end=END,
            parameters={
                "event_types": ["created"],
                "only_privileged": True,
                "scope": "os",
                "min_risk": "high",
            },
        )
        assert [row["account_name"] for row in rows] == ["included-os-high"]
    finally:
        session.close()
        engine.dispose()
        _reset_database(report_filter_postgres_url)
