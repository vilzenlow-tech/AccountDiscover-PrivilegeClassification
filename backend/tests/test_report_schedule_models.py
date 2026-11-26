"""Scheduled-report persistence contracts."""
from __future__ import annotations

import importlib.util
import io
from pathlib import Path
from types import ModuleType

from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from sqlalchemy import Boolean, DateTime, Integer, LargeBinary, String, Text
from sqlalchemy.dialects.postgresql import ENUM as PgEnum

from app.db import Base

BACKEND_DIR = Path(__file__).resolve().parents[1]
MIGRATION_PATH = BACKEND_DIR / "alembic" / "versions" / "0021_scheduled_reporting.py"


def _migration_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("scheduled_reporting_0016", MIGRATION_PATH)
    if spec is None or spec.loader is None:
        raise AssertionError("could not load scheduled-reporting migration")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _offline_sql(operation) -> str:
    output = io.StringIO()
    context = MigrationContext.configure(
        dialect_name="postgresql",
        opts={"as_sql": True, "output_buffer": output},
    )
    with Operations.context(context):
        operation()
    return output.getvalue()


def test_report_type_has_one_stable_schema_value():
    from app.models.enums import ReportType

    assert [(item.name, item.value) for item in ReportType] == [
        ("account_lifecycle", "account_lifecycle")
    ]


def test_report_schedule_metadata_preserves_defaults_constraints_and_indexes():
    from app.models.enums import ReportType
    from app.models.report_schedule import ReportSchedule

    table = ReportSchedule.__table__
    assert table.name == "report_schedules"
    assert table.c.name.type.length == 128
    assert table.c.name.nullable is False
    assert table.c.name.unique is True
    assert table.c.description.type.length == 512
    assert isinstance(table.c.report_type.type, PgEnum)
    assert table.c.report_type.type.name == "report_type_enum"
    assert table.c.report_type.type.enum_class is ReportType
    assert table.c.cron.type.length == 64
    first_parameters = table.c.parameters.default.arg(None)
    second_parameters = table.c.parameters.default.arg(None)
    assert first_parameters == second_parameters == {}
    assert first_parameters is not second_parameters
    assert table.c.format.default.arg == "csv"
    assert table.c.enabled.default.arg is True
    assert table.c.email_recipients.nullable is True
    assert table.c.last_success_at.type.timezone is True
    assert table.c.next_run_at.type.timezone is True
    assert table.c.created_at.type.timezone is True
    assert table.c.updated_at.type.timezone is True
    assert {index.name for index in table.indexes} == {
        "ix_report_schedules_enabled",
        "ix_report_schedules_next_run_at",
    }


def test_report_run_metadata_preserves_artifact_history_and_schedule_fk():
    from app.models.enums import ReportType
    from app.models.report_schedule import ReportRun

    table = ReportRun.__table__
    assert table.name == "report_runs"
    schedule_fk = next(iter(table.c.schedule_id.foreign_keys))
    assert schedule_fk.target_fullname == "report_schedules.id"
    assert schedule_fk.ondelete == "SET NULL"
    assert table.c.schedule_id.nullable is True
    assert isinstance(table.c.report_type.type, PgEnum)
    assert table.c.report_type.type.name == "report_type_enum"
    assert table.c.report_type.type.enum_class is ReportType
    first_parameters = table.c.parameters.default.arg(None)
    second_parameters = table.c.parameters.default.arg(None)
    assert first_parameters == second_parameters == {}
    assert first_parameters is not second_parameters
    assert table.c.window_start.type.timezone is True
    assert table.c.window_end.type.timezone is True
    assert table.c.status.default.arg == "pending"
    assert isinstance(table.c.row_count.type, Integer)
    assert isinstance(table.c.artifact_gzip.type, LargeBinary)
    assert table.c.artifact_filename.type.length == 255
    assert isinstance(table.c.error_detail.type, Text)
    assert isinstance(table.c.delivery_error.type, Text)
    assert table.c.delivery_status.type.length == 16
    assert table.c.delivery_status.nullable is False
    assert table.c.delivery_status.default.arg == "not_requested"
    assert table.c.delivery_started_at.type.timezone is True
    assert table.c.delivery_started_at.nullable is True
    assert table.c.created_at.type.timezone is True
    assert {index.name for index in table.indexes} == {
        "ix_report_runs_delivery_recovery",
        "ix_report_runs_schedule_id",
        "ix_report_runs_status",
    }
    delivery_index = next(
        index
        for index in table.indexes
        if index.name == "ix_report_runs_delivery_recovery"
    )
    assert tuple(column.name for column in delivery_index.columns) == (
        "status",
        "delivery_status",
        "delivery_started_at",
    )
    assert delivery_index.unique is False


def test_report_models_are_registered_in_shared_metadata_and_exports():
    import app.models as models

    assert models.ReportSchedule.__table__ is Base.metadata.tables["report_schedules"]
    assert models.ReportRun.__table__ is Base.metadata.tables["report_runs"]
    assert {"ReportSchedule", "ReportRun"}.issubset(models.__all__)


def test_migration_0021_extends_0020_and_emits_complete_postgresql_schema():
    migration = _migration_module()

    assert migration.revision == "0021"
    assert migration.down_revision == "0020"

    upgrade_sql = _offline_sql(migration.upgrade)
    assert "CREATE TYPE report_type_enum AS ENUM ('account_lifecycle')" in upgrade_sql
    assert "CREATE TABLE report_schedules" in upgrade_sql
    assert "UNIQUE (name)" in upgrade_sql
    assert "CREATE INDEX ix_report_schedules_enabled" in upgrade_sql
    assert "CREATE INDEX ix_report_schedules_next_run_at" in upgrade_sql
    assert "CREATE TABLE report_runs" in upgrade_sql
    assert "FOREIGN KEY(schedule_id) REFERENCES report_schedules (id) ON DELETE SET NULL" in upgrade_sql
    assert "CREATE INDEX ix_report_runs_schedule_id" in upgrade_sql
    assert "CREATE INDEX ix_report_runs_status" in upgrade_sql
    assert (
        "CREATE INDEX ix_report_runs_delivery_recovery ON report_runs "
        "(status, delivery_status, delivery_started_at)"
    ) in upgrade_sql
    assert "DEFAULT 'csv'" in upgrade_sql
    assert "DEFAULT true" in upgrade_sql
    assert "DEFAULT 'pending'" in upgrade_sql
    assert "delivery_status VARCHAR(16) DEFAULT 'not_requested' NOT NULL" in upgrade_sql
    assert "delivery_started_at TIMESTAMP WITH TIME ZONE" in upgrade_sql

    downgrade_sql = _offline_sql(migration.downgrade)
    assert "DROP TABLE report_runs" in downgrade_sql
    assert "DROP TABLE report_schedules" in downgrade_sql
    assert "DROP TYPE report_type_enum" in downgrade_sql
    assert downgrade_sql.index("DROP TABLE report_runs") < downgrade_sql.index(
        "DROP TABLE report_schedules"
    )
    assert downgrade_sql.index("DROP TABLE report_schedules") < downgrade_sql.index(
        "DROP TYPE report_type_enum"
    )


def test_scheduled_reporting_revision_0021_is_an_ancestor_of_the_sole_head():
    config = Config()
    config.set_main_option("script_location", str(BACKEND_DIR / "alembic"))

    assert ScriptDirectory.from_config(config).get_heads() == ["0022"]


def test_declared_column_shapes_match_the_plan_contract():
    from app.models.report_schedule import ReportRun, ReportSchedule

    schedule = ReportSchedule.__table__.c
    run = ReportRun.__table__.c
    assert isinstance(schedule.enabled.type, Boolean)
    assert isinstance(schedule.format.type, String) and schedule.format.type.length == 8
    assert isinstance(schedule.created_by.type, String) and schedule.created_by.type.length == 255
    assert isinstance(run.status.type, String) and run.status.type.length == 16
    assert isinstance(run.started_at.type, DateTime) and run.started_at.type.timezone is True
    assert isinstance(run.finished_at.type, DateTime) and run.finished_at.type.timezone is True
    assert isinstance(run.delivery_status.type, String)
    assert run.delivery_status.type.length == 16
    assert isinstance(run.delivery_started_at.type, DateTime)
    assert run.delivery_started_at.type.timezone is True
