"""Opt-in PostgreSQL parity coverage for scheduled-reporting migrations."""
from __future__ import annotations

import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import (
    Boolean,
    DateTime,
    Integer,
    LargeBinary,
    String,
    Text,
    Uuid,
    create_engine,
    inspect,
    text,
)
from sqlalchemy.dialects.postgresql import ENUM, JSONB
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.models.enums import ReportType
from app.models.report_schedule import ReportRun, ReportSchedule

BACKEND_DIR = Path(__file__).resolve().parents[1]
DATABASE_URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
EXPECTED_DATABASE_NAME = "lifecycle_backfill_test"

SCHEDULE_COLUMNS = {
    "id": (("uuid",), False, None),
    "name": (("string", 128), False, None),
    "description": (("string", 512), True, None),
    "report_type": (("enum", "report_type_enum", ("account_lifecycle",)), False, None),
    "cron": (("string", 64), False, None),
    "parameters": (("jsonb",), False, None),
    "format": (("string", 8), False, "csv"),
    "enabled": (("boolean",), False, "true"),
    "email_recipients": (("jsonb",), True, None),
    "last_run_at": (("datetime", True), True, None),
    "last_success_at": (("datetime", True), True, None),
    "next_run_at": (("datetime", True), True, None),
    "created_by": (("string", 255), True, None),
    "created_at": (("datetime", True), False, "now"),
    "updated_at": (("datetime", True), False, "now"),
}

RUN_COLUMNS = {
    "id": (("uuid",), False, None),
    "schedule_id": (("uuid",), True, None),
    "report_type": (("enum", "report_type_enum", ("account_lifecycle",)), False, None),
    "parameters": (("jsonb",), False, None),
    "window_start": (("datetime", True), False, None),
    "window_end": (("datetime", True), False, None),
    "status": (("string", 16), False, "pending"),
    "started_at": (("datetime", True), True, None),
    "finished_at": (("datetime", True), True, None),
    "row_count": (("integer",), True, None),
    "coverage_snapshot": (("jsonb",), True, None),
    "artifact_gzip": (("binary",), True, None),
    "artifact_filename": (("string", 255), True, None),
    "error_detail": (("text",), True, None),
    "delivery_error": (("text",), True, None),
    "delivery_status": (("string", 16), False, "not_requested"),
    "delivery_started_at": (("datetime", True), True, None),
    "created_at": (("datetime", True), False, "now"),
}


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
def report_migration_database_url() -> str:
    database_url = os.environ.get(DATABASE_URL_ENV)
    if not database_url:
        pytest.skip(f"set {DATABASE_URL_ENV} to run PostgreSQL migration coverage")

    parsed = make_url(database_url)
    if parsed.get_backend_name() != "postgresql" or parsed.database != EXPECTED_DATABASE_NAME:
        pytest.fail(
            f"{DATABASE_URL_ENV} must target disposable PostgreSQL database "
            f"{EXPECTED_DATABASE_NAME!r}"
        )
    return database_url


def _type_contract(column_type) -> tuple:
    if isinstance(column_type, ENUM):
        return ("enum", column_type.name, tuple(column_type.enums))
    if isinstance(column_type, Uuid):
        return ("uuid",)
    if isinstance(column_type, JSONB):
        return ("jsonb",)
    if isinstance(column_type, LargeBinary):
        return ("binary",)
    if isinstance(column_type, DateTime):
        return ("datetime", column_type.timezone)
    if isinstance(column_type, Text):
        return ("text",)
    if isinstance(column_type, String):
        return ("string", column_type.length)
    if isinstance(column_type, Boolean):
        return ("boolean",)
    if isinstance(column_type, Integer):
        return ("integer",)
    raise AssertionError(f"unmapped PostgreSQL type: {column_type!r}")


def _default_contract(default: str | None) -> str | None:
    if default is None:
        return None
    normalized = default.lower()
    if "now()" in normalized:
        return "now"
    if "'csv'" in normalized:
        return "csv"
    if "'pending'" in normalized:
        return "pending"
    if "'not_requested'" in normalized:
        return "not_requested"
    if normalized in {"true", "1"}:
        return "true"
    raise AssertionError(f"unexpected PostgreSQL default: {default!r}")


def _columns(inspector, table_name: str) -> dict[str, tuple]:
    return {
        column["name"]: (
            _type_contract(column["type"]),
            column["nullable"],
            _default_contract(column["default"]),
        )
        for column in inspector.get_columns(table_name)
    }


def _explicit_indexes(inspector, table_name: str) -> dict[str, tuple[tuple[str, ...], bool]]:
    return {
        index["name"]: (tuple(index["column_names"]), index["unique"])
        for index in inspector.get_indexes(table_name)
        if not index.get("duplicates_constraint")
    }


def _enum_labels(inspector) -> dict[str, tuple[str, ...]]:
    return {enum["name"]: tuple(enum["labels"]) for enum in inspector.get_enums()}


def _assert_schema_contract(engine: Engine) -> None:
    inspector = inspect(engine)
    assert _columns(inspector, "report_schedules") == SCHEDULE_COLUMNS
    assert _columns(inspector, "report_runs") == RUN_COLUMNS
    assert inspector.get_pk_constraint("report_schedules")["constrained_columns"] == ["id"]
    assert inspector.get_pk_constraint("report_runs")["constrained_columns"] == ["id"]
    assert [item["column_names"] for item in inspector.get_unique_constraints("report_schedules")] == [
        ["name"]
    ]
    assert inspector.get_unique_constraints("report_runs") == []
    assert _explicit_indexes(inspector, "report_schedules") == {
        "ix_report_schedules_enabled": (("enabled",), False),
        "ix_report_schedules_next_run_at": (("next_run_at",), False),
    }
    assert _explicit_indexes(inspector, "report_runs") == {
        "ix_report_runs_delivery_recovery": (
            ("status", "delivery_status", "delivery_started_at"),
            False,
        ),
        "ix_report_runs_schedule_id": (("schedule_id",), False),
        "ix_report_runs_status": (("status",), False),
    }
    assert inspector.get_foreign_keys("report_schedules") == []
    foreign_keys = inspector.get_foreign_keys("report_runs")
    assert len(foreign_keys) == 1
    assert foreign_keys[0]["constrained_columns"] == ["schedule_id"]
    assert foreign_keys[0]["referred_table"] == "report_schedules"
    assert foreign_keys[0]["referred_columns"] == ["id"]
    assert foreign_keys[0]["options"]["ondelete"] == "SET NULL"
    assert _enum_labels(inspector)["report_type_enum"] == ("account_lifecycle",)


def _assert_orm_roundtrip_and_set_null(engine: Engine) -> None:
    Session = sessionmaker(bind=engine, expire_on_commit=False)
    session = Session()
    t0 = datetime(2026, 8, 1, 0, 0, tzinfo=UTC)
    schedule_name = f"monthly-lifecycle-{uuid.uuid4()}"
    try:
        schedule = ReportSchedule(
            name=schedule_name,
            description="Monthly privileged identity changes",
            report_type=ReportType.account_lifecycle,
            cron="0 8 1 * *",
            parameters={"scope": "os", "privileged_only": True},
            format="xlsx",
            enabled=False,
            email_recipients=["audit@example.com"],
            last_run_at=t0,
            last_success_at=t0 - timedelta(days=31),
            next_run_at=t0 + timedelta(days=31),
            created_by="security@example.com",
        )
        defaults_schedule = ReportSchedule(
            name=f"default-lifecycle-{uuid.uuid4()}",
            report_type=ReportType.account_lifecycle,
            cron="0 8 * * *",
        )
        session.add_all([schedule, defaults_schedule])
        session.flush()

        run = ReportRun(
            schedule_id=schedule.id,
            report_type=ReportType.account_lifecycle,
            parameters={"scope": "os", "privileged_only": True},
            window_start=t0 - timedelta(days=31),
            window_end=t0,
            status="success",
            started_at=t0 + timedelta(minutes=1),
            finished_at=t0 + timedelta(minutes=2),
            row_count=7,
            coverage_snapshot={"assets_total": 10, "coverage_pct": 80},
            artifact_gzip=b"\x1f\x8bfull-report",
            artifact_filename="lifecycle-2026-08.xlsx.gz",
            error_detail="retained generation note",
            delivery_error="smtp unavailable",
            delivery_status="failed",
            delivery_started_at=t0 + timedelta(minutes=3),
        )
        defaults_run = ReportRun(
            schedule_id=defaults_schedule.id,
            report_type=ReportType.account_lifecycle,
            window_start=t0,
            window_end=t0 + timedelta(days=1),
        )
        session.add_all([run, defaults_run])
        session.commit()
        session.expire_all()

        loaded_schedule = session.get(ReportSchedule, schedule.id)
        loaded_run = session.get(ReportRun, run.id)
        loaded_defaults_schedule = session.get(ReportSchedule, defaults_schedule.id)
        loaded_defaults_run = session.get(ReportRun, defaults_run.id)
        assert loaded_schedule is not None and loaded_run is not None
        assert loaded_defaults_schedule is not None and loaded_defaults_run is not None
        assert {
            "name": loaded_schedule.name,
            "description": loaded_schedule.description,
            "report_type": loaded_schedule.report_type,
            "cron": loaded_schedule.cron,
            "parameters": loaded_schedule.parameters,
            "format": loaded_schedule.format,
            "enabled": loaded_schedule.enabled,
            "email_recipients": loaded_schedule.email_recipients,
            "last_run_at": loaded_schedule.last_run_at,
            "last_success_at": loaded_schedule.last_success_at,
            "next_run_at": loaded_schedule.next_run_at,
            "created_by": loaded_schedule.created_by,
        } == {
            "name": schedule_name,
            "description": "Monthly privileged identity changes",
            "report_type": ReportType.account_lifecycle,
            "cron": "0 8 1 * *",
            "parameters": {"scope": "os", "privileged_only": True},
            "format": "xlsx",
            "enabled": False,
            "email_recipients": ["audit@example.com"],
            "last_run_at": t0,
            "last_success_at": t0 - timedelta(days=31),
            "next_run_at": t0 + timedelta(days=31),
            "created_by": "security@example.com",
        }
        assert loaded_schedule.created_at.tzinfo is not None
        assert loaded_schedule.updated_at.tzinfo is not None
        assert {
            "schedule_id": loaded_run.schedule_id,
            "report_type": loaded_run.report_type,
            "parameters": loaded_run.parameters,
            "window_start": loaded_run.window_start,
            "window_end": loaded_run.window_end,
            "status": loaded_run.status,
            "started_at": loaded_run.started_at,
            "finished_at": loaded_run.finished_at,
            "row_count": loaded_run.row_count,
            "coverage_snapshot": loaded_run.coverage_snapshot,
            "artifact_gzip": loaded_run.artifact_gzip,
            "artifact_filename": loaded_run.artifact_filename,
            "error_detail": loaded_run.error_detail,
            "delivery_error": loaded_run.delivery_error,
            "delivery_status": loaded_run.delivery_status,
            "delivery_started_at": loaded_run.delivery_started_at,
        } == {
            "schedule_id": schedule.id,
            "report_type": ReportType.account_lifecycle,
            "parameters": {"scope": "os", "privileged_only": True},
            "window_start": t0 - timedelta(days=31),
            "window_end": t0,
            "status": "success",
            "started_at": t0 + timedelta(minutes=1),
            "finished_at": t0 + timedelta(minutes=2),
            "row_count": 7,
            "coverage_snapshot": {"assets_total": 10, "coverage_pct": 80},
            "artifact_gzip": b"\x1f\x8bfull-report",
            "artifact_filename": "lifecycle-2026-08.xlsx.gz",
            "error_detail": "retained generation note",
            "delivery_error": "smtp unavailable",
            "delivery_status": "failed",
            "delivery_started_at": t0 + timedelta(minutes=3),
        }
        assert loaded_run.created_at.tzinfo is not None
        assert {
            "description": loaded_defaults_schedule.description,
            "parameters": loaded_defaults_schedule.parameters,
            "format": loaded_defaults_schedule.format,
            "enabled": loaded_defaults_schedule.enabled,
            "email_recipients": loaded_defaults_schedule.email_recipients,
            "last_run_at": loaded_defaults_schedule.last_run_at,
            "last_success_at": loaded_defaults_schedule.last_success_at,
            "next_run_at": loaded_defaults_schedule.next_run_at,
            "created_by": loaded_defaults_schedule.created_by,
        } == {
            "description": None,
            "parameters": {},
            "format": "csv",
            "enabled": True,
            "email_recipients": None,
            "last_run_at": None,
            "last_success_at": None,
            "next_run_at": None,
            "created_by": None,
        }
        assert loaded_defaults_schedule.created_at.tzinfo is not None
        assert loaded_defaults_schedule.updated_at.tzinfo is not None
        assert (
            loaded_defaults_run.parameters,
            loaded_defaults_run.status,
            loaded_defaults_run.delivery_status,
            loaded_defaults_run.delivery_started_at,
            loaded_defaults_run.delivery_error,
        ) == ({}, "pending", "not_requested", None, None)
        assert loaded_defaults_run.created_at.tzinfo is not None

        session.delete(loaded_schedule)
        session.commit()
        session.expire_all()
        assert session.get(ReportRun, run.id).schedule_id is None
    finally:
        session.close()


@pytest.mark.integration
def test_0017_upgrades_applied_0016_and_downgrade_reupgrade_is_safe(
    report_migration_database_url: str,
):
    database_url = report_migration_database_url
    _reset_database(database_url)
    try:
        _run_alembic(database_url, "upgrade", "0015")
        engine = create_engine(database_url)
        try:
            inspector = inspect(engine)
            assert inspector.has_table("report_schedules") is False
            assert inspector.has_table("report_runs") is False
            assert "report_type_enum" not in _enum_labels(inspector)
        finally:
            engine.dispose()

        _run_alembic(database_url, "upgrade", "0016")
        existing_run_id = uuid.uuid4()
        engine = create_engine(database_url)
        try:
            inspector = inspect(engine)
            run_columns = {column["name"] for column in inspector.get_columns("report_runs")}
            assert "delivery_status" not in run_columns
            assert "delivery_started_at" not in run_columns
            with engine.begin() as connection:
                connection.execute(
                    text(
                        """
                        INSERT INTO report_runs (
                            id, report_type, parameters, window_start, window_end
                        ) VALUES (
                            :id, 'account_lifecycle', CAST(:parameters AS JSONB),
                            :window_start, :window_end
                        )
                        """
                    ),
                    {
                        "id": existing_run_id,
                        "parameters": "{}",
                        "window_start": datetime(2026, 7, 1, tzinfo=UTC),
                        "window_end": datetime(2026, 8, 1, tzinfo=UTC),
                    },
                )
        finally:
            engine.dispose()

        _run_alembic(database_url, "upgrade", "head")
        engine = create_engine(database_url)
        try:
            _assert_schema_contract(engine)
            with engine.connect() as connection:
                migrated_delivery = connection.execute(
                    text(
                        "SELECT delivery_status, delivery_started_at "
                        "FROM report_runs WHERE id = :id"
                    ),
                    {"id": existing_run_id},
                ).one()
            assert migrated_delivery == ("not_requested", None)
            _assert_orm_roundtrip_and_set_null(engine)
        finally:
            engine.dispose()

        _run_alembic(database_url, "downgrade", "0015")
        engine = create_engine(database_url)
        try:
            inspector = inspect(engine)
            assert inspector.has_table("report_schedules") is False
            assert inspector.has_table("report_runs") is False
            assert "report_type_enum" not in _enum_labels(inspector)
        finally:
            engine.dispose()

        _run_alembic(database_url, "upgrade", "head")
        engine = create_engine(database_url)
        try:
            _assert_schema_contract(engine)
        finally:
            engine.dispose()
    finally:
        _reset_database(database_url)
