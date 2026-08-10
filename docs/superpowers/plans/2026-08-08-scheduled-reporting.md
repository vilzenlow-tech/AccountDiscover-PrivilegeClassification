# Scheduled Reporting Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn account lifecycle events into schedulable daily / monthly / custom reports with gap-free time coverage, frozen artifacts stored for audit, in-app delivery, and optional email.

**Architecture:** A `ReportSchedule` row carries a cron expression evaluated at GMT+8; an APScheduler dispatcher finds due schedules and hands generation to Celery so a large workbook never blocks the scheduler thread. Each run computes its window from `last_success_at` — not a rolling clock — writes a gzipped artifact plus a coverage snapshot to `ReportRun`, and raises an in-app notification. Email is an optional extra channel whose failure never fails the run.

**Tech Stack:** Python 3.11, FastAPI, SQLAlchemy 2.0, Alembic, APScheduler, Celery, openpyxl, React/RTK Query.

**Depends on:** Plan `2026-08-08-account-lifecycle-detection-backend.md` must be complete — this plan reports on `account_lifecycle_events` and reuses `compute_coverage`.

**Source spec:** `docs/superpowers/specs/2026-08-08-account-lifecycle-tracking-design.md`

## Global Constraints

- Python 3.11 via `backend/.venv/bin/python`. System `python3` is 3.9 and **will fail** on `X | Y` unions.
- Backend test command (from repo root):
  `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/ -q`
- **Baseline: 140 passed + everything Plan 1 added**, and 1 pre-existing failure (`test_schedule_timezone.py::test_next_run_interprets_cron_in_gmt_plus_8`). Never "fix" that failure.
- Frontend verify: `cd frontend && npm run build` must exit 0.
- Migration numbering: Plan 1 consumes **0014** and **0015**. This plan creates **0016**.
- **NEVER commit secrets, credentials, or `.env` files.** The SMTP password is stored in the credential vault and referenced by `vault_ref`; config holds the reference only.
- All cron expressions are interpreted at `SCHEDULE_TIMEZONE` (GMT+8), matching `ScheduledScan`.
- All timestamps timezone-aware UTC: `datetime.now(UTC)`, columns `DateTime(timezone=True)`.
- Keep files under 500 lines.
- Commit messages end with:
  `Co-Authored-By: RuFlo <ruv@ruv.net>`

## File Structure

| File | Responsibility |
|---|---|
| `backend/app/models/report_schedule.py` (create) | `ReportSchedule`, `ReportRun` |
| `backend/app/models/enums.py` (modify) | `ReportType` |
| `backend/alembic/versions/0016_scheduled_reporting.py` (create) | Tables, enum, indexes |
| `backend/app/services/report_window.py` (create) | **Pure** gap-free window computation |
| `backend/app/services/reports.py` (create) | Row building, CSV/XLSX rendering, gzip |
| `backend/app/services/report_delivery.py` (create) | Notification + optional SMTP |
| `backend/app/workers/tasks.py` (modify) | `run_report_task` |
| `backend/app/services/scheduler.py` (modify) | Due-report dispatcher |
| `backend/app/api/v1/report_schedules.py` (create) | CRUD, run-now, runs, download |
| `backend/app/schemas/reports.py` (create) | Pydantic models |
| `backend/app/config.py` (modify) | SMTP settings |
| `frontend/src/pages/reports/ReportSchedules.tsx` (create) | Schedule management UI |

---

### Task 1: Models and migration 0016

**Files:**
- Modify: `backend/app/models/enums.py`
- Create: `backend/app/models/report_schedule.py`
- Modify: `backend/app/models/__init__.py`
- Create: `backend/alembic/versions/0016_scheduled_reporting.py`

**Interfaces:**
- Produces: `ReportType`, `ReportSchedule`, `ReportRun`

- [ ] **Step 1: Add the enum**

Append to `backend/app/models/enums.py`:

```python
class ReportType(str, enum.Enum):
    # Single value for now. The enum exists so housekeeping and UAR reports can
    # join later without a schema change; report variants ("new PIDs only",
    # "OS only") are expressed through parameters, not new types.
    account_lifecycle = "account_lifecycle"
```

- [ ] **Step 2: Create the models**

Create `backend/app/models/report_schedule.py`:

```python
"""Scheduled report definitions and their execution history."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, LargeBinary, String, Text
from sqlalchemy.dialects.postgresql import ENUM as PgEnum
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.db_types import JSONB, UUID
from app.models._base import created_at, updated_at, uuid_pk
from app.models.enums import ReportType


class ReportSchedule(Base):
    __tablename__ = "report_schedules"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(String(512), nullable=True)
    report_type: Mapped[ReportType] = mapped_column(
        PgEnum(ReportType, name="report_type_enum", create_type=False), nullable=False
    )
    cron: Mapped[str] = mapped_column(String(64), nullable=False)
    parameters: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    format: Mapped[str] = mapped_column(String(8), nullable=False, default="csv")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    # Honoured only when SMTP is configured; in-app notification always fires.
    email_recipients: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Anchor for gap-free windows. Only advanced by a SUCCESSFUL run, so a
    # failed run's period is re-covered by the next one instead of being lost.
    last_success_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_run_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    created_by: Mapped[str | None] = mapped_column(String(255), nullable=True)

    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = updated_at()


class ReportRun(Base):
    __tablename__ = "report_runs"

    id: Mapped[uuid.UUID] = uuid_pk()
    schedule_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("report_schedules.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    report_type: Mapped[ReportType] = mapped_column(
        PgEnum(ReportType, name="report_type_enum", create_type=False), nullable=False
    )
    parameters: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending", index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    row_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Coverage at generation time, embedded so the report states how much of the
    # estate it could actually see. A count without coverage is not evidence.
    coverage_snapshot: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    artifact_gzip: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    artifact_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Email failure is recorded separately: a dead SMTP host must not mark a
    # successfully generated report as failed.
    delivery_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = created_at()
```

- [ ] **Step 3: Register the models**

In `backend/app/models/__init__.py`, add:

```python
from app.models.report_schedule import ReportRun, ReportSchedule  # noqa: F401
```

- [ ] **Step 4: Create migration 0016**

Create `backend/alembic/versions/0016_scheduled_reporting.py`:

```python
"""Scheduled reporting: schedules and run history with frozen artifacts.

Revision ID: 0016
Revises: 0015
Create Date: 2026-08-08
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE TYPE report_type_enum AS ENUM ('account_lifecycle')")

    op.create_table(
        "report_schedules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False, unique=True),
        sa.Column("description", sa.String(512), nullable=True),
        sa.Column("report_type", postgresql.ENUM(name="report_type_enum", create_type=False), nullable=False),
        sa.Column("cron", sa.String(64), nullable=False),
        sa.Column("parameters", postgresql.JSONB(), nullable=False),
        sa.Column("format", sa.String(8), nullable=False, server_default="csv"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("email_recipients", postgresql.JSONB(), nullable=True),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_report_schedules_enabled", "report_schedules", ["enabled"])
    op.create_index("ix_report_schedules_next_run_at", "report_schedules", ["next_run_at"])

    op.create_table(
        "report_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("schedule_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("report_schedules.id", ondelete="SET NULL"), nullable=True),
        sa.Column("report_type", postgresql.ENUM(name="report_type_enum", create_type=False), nullable=False),
        sa.Column("parameters", postgresql.JSONB(), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("row_count", sa.Integer(), nullable=True),
        sa.Column("coverage_snapshot", postgresql.JSONB(), nullable=True),
        sa.Column("artifact_gzip", sa.LargeBinary(), nullable=True),
        sa.Column("artifact_filename", sa.String(255), nullable=True),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("delivery_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_report_runs_schedule_id", "report_runs", ["schedule_id"])
    op.create_index("ix_report_runs_status", "report_runs", ["status"])


def downgrade() -> None:
    op.drop_table("report_runs")
    op.drop_index("ix_report_schedules_next_run_at", table_name="report_schedules")
    op.drop_index("ix_report_schedules_enabled", table_name="report_schedules")
    op.drop_table("report_schedules")
    op.execute("DROP TYPE report_type_enum")
```

- [ ] **Step 5: Run the full suite**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/ -q`
Expected: no new failures.

- [ ] **Step 6: Commit**

```bash
git add backend/app/models/ backend/alembic/versions/0016_scheduled_reporting.py
git commit -m "feat: scheduled report and run models

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 2: Pure gap-free window computation (TDD)

**Files:**
- Create: `backend/app/services/report_window.py`
- Create: `backend/tests/test_report_window.py`

**Interfaces:**
- Produces: `report_window(last_success_at: datetime | None, window_days: int, now: datetime) -> tuple[datetime, datetime]`

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_report_window.py`:

```python
"""Report windows must be gap-free.

If Tuesday's run fails unnoticed, a rolling 24-hour window silently drops
Tuesday's events from every later report — those accounts are never reported to
anyone. Anchoring on last SUCCESS means the next run re-covers the gap.
"""
from datetime import UTC, datetime, timedelta

from app.services.report_window import report_window

NOW = datetime(2026, 8, 8, 6, 0, tzinfo=UTC)


def test_first_run_falls_back_to_window_days():
    start, end = report_window(None, 7, NOW)
    assert start == NOW - timedelta(days=7)
    assert end == NOW


def test_subsequent_run_starts_at_last_success():
    last = NOW - timedelta(days=1)
    start, end = report_window(last, 7, NOW)
    assert start == last
    assert end == NOW


def test_missed_run_is_covered_by_the_next_one():
    # Last success was 3 days ago; two runs failed in between.
    last = NOW - timedelta(days=3)
    start, _ = report_window(last, 1, NOW)
    # The window must reach back to the last success, not just 1 day.
    assert start == last
    assert (NOW - start).days == 3


def test_window_days_is_ignored_once_an_anchor_exists():
    last = NOW - timedelta(days=10)
    start, _ = report_window(last, 1, NOW)
    assert start == last


def test_start_is_never_after_end():
    start, end = report_window(NOW + timedelta(days=5), 7, NOW)
    assert start <= end


def test_future_anchor_is_clamped_to_now():
    start, end = report_window(NOW + timedelta(days=5), 7, NOW)
    assert start == NOW
    assert end == NOW


def test_zero_window_days_still_produces_a_valid_range():
    start, end = report_window(None, 0, NOW)
    assert start == end == NOW
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_report_window.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.report_window'`

- [ ] **Step 3: Implement**

Create `backend/app/services/report_window.py`:

```python
"""Gap-free report window computation. Pure: no DB, no clock."""
from __future__ import annotations

from datetime import datetime, timedelta


def report_window(
    last_success_at: datetime | None,
    window_days: int,
    now: datetime,
) -> tuple[datetime, datetime]:
    """Return (start, end) for a report run.

    Anchored on the last SUCCESSFUL run rather than a rolling clock, so a run
    that fails does not create a permanent hole in reporting coverage. On the
    first run there is no anchor, so window_days provides one.
    """
    if last_success_at is None:
        start = now - timedelta(days=max(window_days, 0))
    else:
        start = last_success_at
    # A clock skew or a hand-edited anchor must never produce an inverted range.
    if start > now:
        start = now
    return start, now
```

- [ ] **Step 4: Run to verify pass**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_report_window.py -q`
Expected: 7 passed

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/report_window.py backend/tests/test_report_window.py
git commit -m "feat: gap-free report window anchored on last successful run

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 3: Report generation

**Files:**
- Create: `backend/app/services/reports.py`
- Create: `backend/tests/test_report_generation.py`

**Interfaces:**
- Consumes: `report_window` (Task 2), `AccountLifecycleEvent` + `compute_coverage` (Plan 1)
- Produces: `lifecycle_rows(db, *, start, end, parameters) -> list[dict]`; `render_rows(rows, fmt) -> tuple[bytes, str]` returning `(raw_bytes, extension)`; `gzip_bytes(raw) -> bytes`; `generate_report(db, *, report_type, parameters, start, end, fmt) -> ReportArtifact`

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_report_generation.py`:

```python
import gzip

from app.services.reports import LIFECYCLE_COLUMNS, gzip_bytes, render_rows


def test_gzip_roundtrips():
    raw = b"hostname,account_name\nhost1,alice\n"
    assert gzip.decompress(gzip_bytes(raw)) == raw


def test_csv_writes_a_header_even_with_zero_rows():
    data, ext = render_rows([], "csv")
    assert ext == "csv"
    first_line = data.decode().splitlines()[0]
    assert "risk_at_event" in first_line
    assert "account_name" in first_line


def test_csv_contains_one_line_per_row_plus_header():
    rows = [
        {c: "" for c in LIFECYCLE_COLUMNS},
        {c: "" for c in LIFECYCLE_COLUMNS},
    ]
    data, _ = render_rows(rows, "csv")
    assert len([ln for ln in data.decode().splitlines() if ln.strip()]) == 3


def test_csv_column_order_is_stable():
    data, _ = render_rows([], "csv")
    assert data.decode().splitlines()[0].split(",") == list(LIFECYCLE_COLUMNS)


def test_xlsx_produces_a_zip_container():
    data, ext = render_rows([{c: "" for c in LIFECYCLE_COLUMNS}], "xlsx")
    assert ext == "xlsx"
    # XLSX files are ZIP archives; check the magic number.
    assert data[:2] == b"PK"


def test_unknown_format_falls_back_to_csv():
    data, ext = render_rows([], "toml")
    assert ext == "csv"
    assert b"account_name" in data
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_report_generation.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.reports'`

- [ ] **Step 3: Implement**

Create `backend/app/services/reports.py`:

```python
"""Lifecycle report generation: rows, rendering, compression."""
from __future__ import annotations

import csv
import gzip
import io
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import Session

from app.models.account_lifecycle import AccountLifecycleEvent
from app.models.asset import Asset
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
    return gzip.compress(raw)


def lifecycle_rows(
    db: Session, *, start: datetime, end: datetime, parameters: dict
) -> list[dict]:
    """Events in [start, end), filtered by the schedule's parameters."""
    q = (
        db.query(AccountLifecycleEvent, Asset)
        .outerjoin(Asset, Asset.id == AccountLifecycleEvent.asset_id)
        .filter(
            AccountLifecycleEvent.detected_at >= start,
            AccountLifecycleEvent.detected_at < end,
            # Mock events are fabricated and must never appear in a report.
            AccountLifecycleEvent.collection_mode.is_distinct_from("mock"),
        )
    )

    event_types = parameters.get("event_types") or [LifecycleEventType.created.value]
    q = q.filter(AccountLifecycleEvent.event_type.in_(event_types))

    if parameters.get("only_privileged"):
        q = q.filter(AccountLifecycleEvent.is_privileged_at_event.is_(True))

    scope = parameters.get("scope")
    if scope in ("os", "db"):
        wanted = [p for p, s in PLATFORM_SCOPE.items() if s == scope]
        q = q.filter(AccountLifecycleEvent.platform.in_(wanted))

    min_risk = parameters.get("min_risk")
    if min_risk:
        threshold = _RISK_ORDER.get(EventRisk(min_risk), 3)
        allowed = [r for r, order in _RISK_ORDER.items() if order <= threshold]
        q = q.filter(AccountLifecycleEvent.risk_at_event.in_(allowed))

    rows: list[dict] = []
    for event, asset in q.order_by(AccountLifecycleEvent.detected_at.desc()).all():
        rows.append(
            {
                "detected_at": event.detected_at.isoformat() if event.detected_at else "",
                "event_type": event.event_type.value,
                "hostname": asset.hostname if asset else "",
                "ip_address": (asset.ip_address or "") if asset else "",
                "platform": event.platform.value,
                "scope": PLATFORM_SCOPE.get(event.platform, ""),
                "account_name": event.account_name,
                "previous_account_name": event.previous_account_name or "",
                "auth_source": event.auth_source.value,
                "classification": "PID" if event.is_privileged_at_event else "Normal",
                "privilege_class_at_event": event.privilege_classification_at_event.value,
                "principal_type_at_event": event.principal_type_at_event.value,
                "enabled_status_at_event": event.enabled_status_at_event.value,
                "risk_at_event": event.risk_at_event.value,
                "asset_criticality_at_event": event.asset_criticality_at_event or "",
                "asset_environment_at_event": event.asset_environment_at_event or "",
                "disposition": event.disposition.value,
                "disposition_by": event.disposition_by or "",
                "disposition_at": event.disposition_at.isoformat() if event.disposition_at else "",
                "ticket_reference": event.ticket_reference or "",
                "collection_mode": event.collection_mode or "",
            }
        )
    return rows


def render_rows(rows: list[dict], fmt: str) -> tuple[bytes, str]:
    """Render rows to bytes. Unknown formats fall back to CSV rather than fail
    a scheduled run over a typo."""
    if fmt == "xlsx":
        return _render_xlsx(rows), "xlsx"
    return _render_csv(rows), "csv"


def _render_csv(rows: list[dict]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(LIFECYCLE_COLUMNS))
    # Header is always written, so an empty report still states its shape.
    writer.writeheader()
    for row in rows:
        writer.writerow({c: row.get(c, "") for c in LIFECYCLE_COLUMNS})
    return buf.getvalue().encode("utf-8")


def _render_xlsx(rows: list[dict]) -> bytes:
    import openpyxl
    from openpyxl.styles import Font

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Lifecycle"
    ws.append(list(LIFECYCLE_COLUMNS))
    for cell in ws[1]:
        cell.font = Font(bold=True)
    for row in rows:
        ws.append([row.get(c, "") for c in LIFECYCLE_COLUMNS])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def generate_report(
    db: Session,
    *,
    report_type: ReportType,
    parameters: dict,
    start: datetime,
    end: datetime,
    fmt: str,
) -> ReportArtifact:
    rows = lifecycle_rows(db, start=start, end=end, parameters=parameters)
    raw, ext = render_rows(rows, fmt)
    stamp = end.strftime("%Y%m%d_%H%M%S")
    return ReportArtifact(
        rows=rows,
        gzipped=gzip_bytes(raw),
        filename=f"{report_type.value}_{stamp}.{ext}",
        # Embedded so the report states how much of the estate it could see.
        coverage=compute_coverage(db),
    )
```

- [ ] **Step 4: Run to verify pass**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_report_generation.py -q`
Expected: 6 passed

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/reports.py backend/tests/test_report_generation.py
git commit -m "feat: lifecycle report generation with stable columns and gzip artifacts

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 4: Delivery — notification and optional SMTP

**Files:**
- Modify: `backend/app/config.py`
- Create: `backend/app/services/report_delivery.py`
- Create: `backend/tests/test_report_delivery.py`

**Interfaces:**
- Consumes: `ReportArtifact` (Task 3), `Notification` model
- Produces: `smtp_configured() -> bool`; `deliver_report(db, *, run, schedule_name, artifact) -> str | None` returning a delivery error string or `None`

- [ ] **Step 1: Add SMTP settings**

In `backend/app/config.py`, after `lifecycle_coverage_sla_days`, add:

```python
    # Optional email delivery. The password is NEVER stored here — only a vault
    # reference, resolved at send time through the existing credential vault.
    smtp_host: str | None = Field(default=None, alias="SMTP_HOST")
    smtp_port: int = Field(default=587, alias="SMTP_PORT")
    smtp_username: str | None = Field(default=None, alias="SMTP_USERNAME")
    smtp_password_vault_ref: str | None = Field(default=None, alias="SMTP_PASSWORD_VAULT_REF")
    smtp_use_tls: bool = Field(default=True, alias="SMTP_USE_TLS")
    smtp_from: str | None = Field(default=None, alias="SMTP_FROM")
```

- [ ] **Step 2: Write the failing tests**

Create `backend/tests/test_report_delivery.py`:

```python
from app.services.report_delivery import smtp_configured


class _S:
    def __init__(self, host=None, sender=None):
        self.smtp_host = host
        self.smtp_from = sender


def test_smtp_is_not_configured_without_a_host():
    assert smtp_configured(_S(host=None, sender="a@b.com")) is False


def test_smtp_is_not_configured_without_a_sender():
    assert smtp_configured(_S(host="smtp.example.com", sender=None)) is False


def test_smtp_is_configured_with_host_and_sender():
    assert smtp_configured(_S(host="smtp.example.com", sender="a@b.com")) is True


def test_blank_strings_do_not_count_as_configured():
    assert smtp_configured(_S(host="  ", sender="a@b.com")) is False
```

- [ ] **Step 3: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_report_delivery.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.report_delivery'`

- [ ] **Step 4: Implement**

Create `backend/app/services/report_delivery.py`:

```python
"""Report delivery: in-app notification always, email when configured."""
from __future__ import annotations

import gzip
import smtplib
from email.message import EmailMessage
from typing import Any

import structlog
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.notification import Notification

log = structlog.get_logger()


def smtp_configured(settings: Any | None = None) -> bool:
    s = settings or get_settings()
    host = (s.smtp_host or "").strip()
    sender = (s.smtp_from or "").strip()
    return bool(host and sender)


def _send_email(recipients: list[str], subject: str, body: str,
                attachment: bytes, filename: str) -> None:
    from app.services.vault import get_vault

    settings = get_settings()
    msg = EmailMessage()
    msg["From"] = settings.smtp_from
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.set_content(body)
    # Artifacts are stored gzipped; send the decompressed file so recipients
    # can open it without an extra step.
    msg.add_attachment(
        gzip.decompress(attachment),
        maintype="application",
        subtype="octet-stream",
        filename=filename,
    )

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=30) as server:
        if settings.smtp_use_tls:
            server.starttls()
        if settings.smtp_username and settings.smtp_password_vault_ref:
            password = get_vault().resolve(settings.smtp_password_vault_ref)
            server.login(settings.smtp_username, password)
        server.send_message(msg)


def deliver_report(db: Session, *, run, schedule_name: str, artifact) -> str | None:
    """Raise the in-app notification, then attempt email if configured.

    Returns a delivery error string, or None. Email failure NEVER fails the run:
    the artifact exists and the notification fired, so a dead SMTP host must not
    mark a successfully generated report as failed.
    """
    coverage = artifact.coverage or {}
    db.add(
        Notification(
            kind="report.ready",
            severity="info",
            title=f"Report ready: {schedule_name}",
            body=(
                f"{len(artifact.rows)} rows. "
                f"Coverage {coverage.get('coverage_pct', 0)}% "
                f"({coverage.get('assets_stale', 0)} assets stale)."
            ),
            context={"report_run_id": str(run.id), "filename": artifact.filename},
        )
    )

    recipients = list(run.parameters.get("_email_recipients") or [])
    if not recipients:
        return None
    if not smtp_configured():
        return "SMTP is not configured; email delivery skipped."

    try:
        _send_email(
            recipients,
            subject=f"[ADPCT] {schedule_name}",
            body=(
                f"{len(artifact.rows)} rows for window "
                f"{run.window_start.isoformat()} to {run.window_end.isoformat()}.\n"
                f"Coverage {coverage.get('coverage_pct', 0)}% of "
                f"{coverage.get('assets_total', 0)} assets."
            ),
            attachment=artifact.gzipped,
            filename=artifact.filename,
        )
        return None
    except Exception as exc:  # never fail the run over delivery
        log.warning("report.email_failed", error=str(exc))
        return str(exc)[:1024]
```

- [ ] **Step 5: Run to verify pass**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_report_delivery.py -q`
Expected: 4 passed

- [ ] **Step 6: Commit**

```bash
git add backend/app/services/report_delivery.py backend/app/config.py backend/tests/test_report_delivery.py
git commit -m "feat: report delivery via notification with optional vault-backed SMTP

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 5: Celery task and scheduler dispatcher

**Files:**
- Modify: `backend/app/workers/tasks.py`
- Modify: `backend/app/services/scheduler.py`
- Create: `backend/tests/test_report_scheduler.py`

**Interfaces:**
- Consumes: `report_window` (Task 2), `generate_report` (Task 3), `deliver_report` (Task 4)
- Produces: Celery task `run_report_task(run_id: str)`; `process_due_reports()`; `execute_report_run(db, run_id)`

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_report_scheduler.py`:

```python
"""Scheduler isolation: one bad schedule must not stop the others."""
from datetime import UTC, datetime, timedelta

import pytest

from app.services.scheduler import _next_run


def test_next_run_advances_from_previous():
    prev = datetime(2026, 8, 8, 1, 0, tzinfo=UTC)
    nxt = _next_run("0 2 * * *", previous=prev)
    assert nxt is not None
    assert nxt > prev


def test_daily_cron_advances_by_one_day():
    prev = datetime(2026, 8, 8, 2, 0, tzinfo=UTC)
    nxt = _next_run("0 2 * * *", previous=prev)
    assert (nxt - prev) <= timedelta(days=1, hours=1)


def test_invalid_cron_raises_rather_than_silently_never_running():
    with pytest.raises(ValueError):
        _next_run("not a cron", previous=None)
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_report_scheduler.py -q`
Expected: 3 passed. (`CronTrigger.from_crontab` raises `ValueError` — verified: `Wrong number of fields; got 3, expected 5`.)

- [ ] **Step 3: Add the execution function and Celery task**

Append to `backend/app/workers/tasks.py`:

```python
@celery.task(name="adpct.run_report")
def run_report_task(run_id: str) -> dict:
    """Generate one report run. Dispatched by the scheduler so a large workbook
    never blocks the APScheduler thread."""
    from app.services.report_execution import execute_report_run

    with SessionLocal() as db:
        return execute_report_run(db, uuid.UUID(run_id))
```

Create `backend/app/services/report_execution.py`:

```python
"""Execute a single report run end to end."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

import structlog
from sqlalchemy.orm import Session

from app.models.report_schedule import ReportRun, ReportSchedule
from app.services.report_delivery import deliver_report
from app.services.reports import generate_report

log = structlog.get_logger()


def execute_report_run(db: Session, run_id: uuid.UUID) -> dict:
    run = db.get(ReportRun, run_id)
    if run is None:
        return {"error": "run_not_found"}

    schedule = db.get(ReportSchedule, run.schedule_id) if run.schedule_id else None
    name = schedule.name if schedule else "Ad-hoc report"

    run.status = "running"
    run.started_at = datetime.now(UTC)
    db.flush()

    try:
        artifact = generate_report(
            db,
            report_type=run.report_type,
            parameters=run.parameters,
            start=run.window_start,
            end=run.window_end,
            fmt=(schedule.format if schedule else "csv"),
        )
        run.artifact_gzip = artifact.gzipped
        run.artifact_filename = artifact.filename
        run.row_count = len(artifact.rows)
        run.coverage_snapshot = artifact.coverage
        run.status = "success"
        run.delivery_error = deliver_report(
            db, run=run, schedule_name=name, artifact=artifact
        )
        if schedule is not None:
            # Only a SUCCESSFUL run advances the anchor, so a failed run's
            # period is re-covered by the next one instead of being lost.
            schedule.last_success_at = run.window_end
    except Exception as exc:
        log.exception("report.run_failed", run_id=str(run_id))
        run.status = "failed"
        run.error_detail = str(exc)[:1024]
    finally:
        run.finished_at = datetime.now(UTC)
        db.commit()

    return {"status": run.status, "rows": run.row_count or 0}
```

- [ ] **Step 4: Add the dispatcher**

In `backend/app/services/scheduler.py`, add below `recompute_activity_statuses`:

```python
def process_due_reports() -> None:
    """Enqueue any report schedule whose next run has arrived.

    Each schedule is isolated: one bad cron or one failed enqueue must not stop
    the rest from running.
    """
    from app.models.enums import ReportType
    from app.models.report_schedule import ReportRun, ReportSchedule
    from app.services.report_window import report_window
    from app.workers.tasks import run_report_task

    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        due = (
            db.query(ReportSchedule)
            .filter(
                ReportSchedule.enabled.is_(True),
                ReportSchedule.next_run_at.is_not(None),
                ReportSchedule.next_run_at <= now,
            )
            .order_by(ReportSchedule.next_run_at.asc())
            .all()
        )

        for schedule in due:
            try:
                params = dict(schedule.parameters or {})
                params["_email_recipients"] = schedule.email_recipients or []
                start, end = report_window(
                    schedule.last_success_at, int(params.get("window_days", 1)), now
                )
                run = ReportRun(
                    schedule_id=schedule.id,
                    report_type=schedule.report_type or ReportType.account_lifecycle,
                    parameters=params,
                    window_start=start,
                    window_end=end,
                    status="pending",
                )
                db.add(run)
                db.flush()
                schedule.last_run_at = now
                schedule.next_run_at = _next_run(schedule.cron, previous=schedule.next_run_at)
                db.commit()
                run_report_task.delay(str(run.id))
            except Exception:
                db.rollback()
                log.exception("report.schedule_dispatch_failed", schedule_id=str(schedule.id))
```

Add these imports at the top of `scheduler.py`:

```python
import structlog

log = structlog.get_logger()
```

Also add a **public** wrapper next to `_next_run`, so the report API does not have to
import a private symbol across modules:

```python
def next_run_for(cron_expr: str, *, previous: datetime | None = None) -> datetime | None:
    """Public entry point for next-fire-time calculation.

    `_next_run` is module-private; the report schedule API needs the same logic,
    and duplicating it (as api/v1/schedules.py does with its own local helper)
    risks the two drifting apart.
    """
    return _next_run(cron_expr, previous=previous)
```

Register the dispatcher in `build_scheduler()`, before `return scheduler`:

```python
    scheduler.add_job(
        process_due_reports,
        "interval",
        seconds=60,
        id="report-schedule-dispatcher",
        max_instances=1,
        replace_existing=True,
    )
```

- [ ] **Step 5: Run tests**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_report_scheduler.py -q`
Expected: 3 passed

Then the full suite. Expected: no new failures.

- [ ] **Step 6: Commit**

```bash
git add backend/app/workers/tasks.py backend/app/services/scheduler.py backend/app/services/report_execution.py backend/tests/test_report_scheduler.py
git commit -m "feat: dispatch due report schedules to Celery with per-schedule isolation

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 6: Report schedules API

**Files:**
- Create: `backend/app/schemas/reports.py`
- Create: `backend/app/api/v1/report_schedules.py`
- Modify: `backend/app/main.py`
- Modify: `backend/tests/test_api.py`

**Interfaces:**
- Consumes: `ReportSchedule`, `ReportRun` (Task 1), `run_report_task` (Task 5)
- Produces: routes under `/api/v1/report-schedules` and `/api/v1/report-runs`

- [ ] **Step 1: Write the failing tests**

Append to `backend/tests/test_api.py`:

```python
class TestReportSchedules:
    def test_list_requires_auth(self, client):
        r = client.get("/api/v1/report-schedules")
        assert r.status_code == 401

    def test_viewer_cannot_create_schedule(self, client, viewer_token):
        r = client.post(
            "/api/v1/report-schedules",
            json={"name": "daily", "cron": "0 7 * * *"},
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r.status_code == 403

    def test_create_schedule_sets_next_run(self, client, admin_token):
        r = client.post(
            "/api/v1/report-schedules",
            json={
                "name": "daily new PIDs",
                "cron": "0 7 * * *",
                "format": "csv",
                "parameters": {"only_privileged": True, "window_days": 1},
            },
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["next_run_at"] is not None
        assert body["enabled"] is True

    def test_create_schedule_rejects_invalid_cron(self, client, admin_token):
        r = client.post(
            "/api/v1/report-schedules",
            json={"name": "bad cron", "cron": "not a cron"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 422

    def test_create_schedule_rejects_unknown_format(self, client, admin_token):
        r = client.post(
            "/api/v1/report-schedules",
            json={"name": "bad fmt", "cron": "0 7 * * *", "format": "pdf"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 422

    def test_runs_listing_for_missing_schedule_is_404(self, client, admin_token):
        r = client.get(
            "/api/v1/report-schedules/00000000-0000-0000-0000-000000000000/runs",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 404

    def test_download_missing_run_is_404(self, client, admin_token):
        r = client.get(
            "/api/v1/report-runs/00000000-0000-0000-0000-000000000000/download",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 404
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_api.py -k ReportSchedules -q`
Expected: FAIL — 404 on every route

- [ ] **Step 3: Create the schemas**

Create `backend/app/schemas/reports.py`:

```python
"""Report schedule and run schemas."""
from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator

from app.models.enums import ReportType

_ALLOWED_FORMATS = {"csv", "xlsx"}


class ReportScheduleCreate(BaseModel):
    name: str
    description: str | None = None
    report_type: ReportType = ReportType.account_lifecycle
    cron: str
    parameters: dict = {}
    format: str = "csv"
    email_recipients: list[str] | None = None

    @field_validator("format")
    @classmethod
    def _known_format(cls, v: str) -> str:
        if v not in _ALLOWED_FORMATS:
            raise ValueError(f"format must be one of: {', '.join(sorted(_ALLOWED_FORMATS))}")
        return v

    @field_validator("cron")
    @classmethod
    def _valid_cron(cls, v: str) -> str:
        from apscheduler.triggers.cron import CronTrigger

        try:
            CronTrigger.from_crontab(v)
        except Exception as exc:
            # Reject at creation: a schedule with a bad cron would silently
            # never run, which looks identical to "nothing happened".
            raise ValueError(f"invalid cron expression: {exc}") from exc
        return v


class ReportScheduleUpdate(BaseModel):
    description: str | None = None
    cron: str | None = None
    parameters: dict | None = None
    format: str | None = None
    enabled: bool | None = None
    email_recipients: list[str] | None = None


class ReportScheduleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: str | None = None
    report_type: ReportType
    cron: str
    parameters: dict
    format: str
    enabled: bool
    email_recipients: list[str] | None = None
    last_run_at: datetime | None = None
    last_success_at: datetime | None = None
    next_run_at: datetime | None = None
    created_by: str | None = None


class ReportRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    schedule_id: uuid.UUID | None = None
    report_type: ReportType
    window_start: datetime
    window_end: datetime
    status: str
    started_at: datetime | None = None
    finished_at: datetime | None = None
    row_count: int | None = None
    coverage_snapshot: dict | None = None
    artifact_filename: str | None = None
    error_detail: str | None = None
    delivery_error: str | None = None
```

- [ ] **Step 4: Create the router**

Create `backend/app/api/v1/report_schedules.py`:

```python
"""Report schedule CRUD, manual runs, and artifact download."""
from __future__ import annotations

import gzip
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.report_schedule import ReportRun, ReportSchedule
from app.schemas.common import Page
from app.schemas.reports import (
    ReportRunOut,
    ReportScheduleCreate,
    ReportScheduleOut,
    ReportScheduleUpdate,
)
from app.security import Principal, require_roles
from app.services.audit import log_action
from app.services.report_window import report_window
from app.services.scheduler import next_run_for

router = APIRouter(tags=["report-schedules"])


@router.get("/report-schedules", response_model=Page[ReportScheduleOut])
def list_schedules(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_roles("admin", "security_analyst", "auditor")),
):
    q = db.query(ReportSchedule)
    total = q.count()
    items = q.order_by(ReportSchedule.created_at.desc()).offset(offset).limit(limit).all()
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.post("/report-schedules", response_model=ReportScheduleOut, status_code=201)
def create_schedule(
    body: ReportScheduleCreate,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin", "security_analyst")),
):
    if db.query(ReportSchedule).filter(ReportSchedule.name == body.name).first():
        raise HTTPException(status_code=409, detail="A schedule with that name already exists")
    schedule = ReportSchedule(
        name=body.name,
        description=body.description,
        report_type=body.report_type,
        cron=body.cron,
        parameters=body.parameters,
        format=body.format,
        email_recipients=body.email_recipients,
        enabled=True,
        next_run_at=next_run_for(body.cron),
        created_by=p.email,
    )
    db.add(schedule)
    db.flush()
    log_action(db, "report_schedule.create", actor_id=p.id, actor_email=p.email,
               subject_type="report_schedule", subject_id=str(schedule.id),
               context={"cron": body.cron, "format": body.format})
    db.commit()
    db.refresh(schedule)
    return schedule


@router.patch("/report-schedules/{schedule_id}", response_model=ReportScheduleOut)
def update_schedule(
    schedule_id: uuid.UUID,
    body: ReportScheduleUpdate,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin", "security_analyst")),
):
    schedule = db.get(ReportSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Schedule not found")
    data = body.model_dump(exclude_unset=True)
    for field_name, value in data.items():
        setattr(schedule, field_name, value)
    if "cron" in data:
        schedule.next_run_at = next_run_for(schedule.cron)
    log_action(db, "report_schedule.update", actor_id=p.id, actor_email=p.email,
               subject_type="report_schedule", subject_id=str(schedule_id))
    db.commit()
    db.refresh(schedule)
    return schedule


@router.delete("/report-schedules/{schedule_id}", status_code=204)
def delete_schedule(
    schedule_id: uuid.UUID,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin")),
):
    schedule = db.get(ReportSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Schedule not found")
    db.delete(schedule)
    log_action(db, "report_schedule.delete", actor_id=p.id, actor_email=p.email,
               subject_type="report_schedule", subject_id=str(schedule_id))
    db.commit()
    return None


@router.post("/report-schedules/{schedule_id}/run", response_model=ReportRunOut, status_code=202)
def run_now(
    schedule_id: uuid.UUID,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin", "security_analyst")),
):
    from app.workers.tasks import run_report_task

    schedule = db.get(ReportSchedule, schedule_id)
    if schedule is None:
        raise HTTPException(status_code=404, detail="Schedule not found")

    params = dict(schedule.parameters or {})
    params["_email_recipients"] = schedule.email_recipients or []
    start, end = report_window(
        schedule.last_success_at, int(params.get("window_days", 1)), datetime.now(UTC)
    )
    run = ReportRun(
        schedule_id=schedule.id,
        report_type=schedule.report_type,
        parameters=params,
        window_start=start,
        window_end=end,
        status="pending",
    )
    db.add(run)
    db.flush()
    log_action(db, "report_schedule.run_now", actor_id=p.id, actor_email=p.email,
               subject_type="report_schedule", subject_id=str(schedule_id))
    db.commit()
    db.refresh(run)
    run_report_task.delay(str(run.id))
    return run


@router.get("/report-schedules/{schedule_id}/runs", response_model=Page[ReportRunOut])
def list_runs(
    schedule_id: uuid.UUID,
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_roles("admin", "security_analyst", "auditor")),
):
    if db.get(ReportSchedule, schedule_id) is None:
        raise HTTPException(status_code=404, detail="Schedule not found")
    q = db.query(ReportRun).filter(ReportRun.schedule_id == schedule_id)
    total = q.count()
    items = q.order_by(ReportRun.created_at.desc()).offset(offset).limit(limit).all()
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.get("/report-runs/{run_id}/download")
def download_run(
    run_id: uuid.UUID,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin", "security_analyst", "auditor")),
):
    run = db.get(ReportRun, run_id)
    if run is None or not run.artifact_gzip:
        raise HTTPException(status_code=404, detail="Report artifact not found")
    raw = gzip.decompress(run.artifact_gzip)
    filename = run.artifact_filename or f"report_{run_id}.csv"
    media = (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        if filename.endswith(".xlsx")
        else "text/csv"
    )
    log_action(db, "report_run.download", actor_id=p.id, actor_email=p.email,
               subject_type="report_run", subject_id=str(run_id))
    db.commit()
    return StreamingResponse(
        iter([raw]),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
```

- [ ] **Step 5: Register the router**

In `backend/app/main.py`, add `report_schedules` to the `from app.api.v1 import (...)` block and register:

```python
app.include_router(report_schedules.router, prefix="/api/v1")
```

- [ ] **Step 6: Run tests**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_api.py -k ReportSchedules -q`
Expected: 7 passed

Then the full suite. Expected: no new failures.

- [ ] **Step 7: Verify migrations against Postgres**

```bash
cd "/Users/vilzen/Documents/Account Discovery Tool" && docker compose exec backend alembic upgrade head
```

Expected: `Running upgrade 0015 -> 0016`. Then `alembic current` shows `0016 (head)`.

- [ ] **Step 8: Commit**

```bash
git add backend/app/api/v1/report_schedules.py backend/app/schemas/reports.py backend/app/main.py backend/tests/test_api.py
git commit -m "feat: report schedule API with run-now, history and artifact download

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 7: Report schedules UI

**Files:**
- Modify: `frontend/src/api/types.ts`
- Modify: `frontend/src/api/apiSlice.ts`
- Create: `frontend/src/pages/reports/ReportSchedules.tsx`
- Modify: `frontend/src/App.tsx`
- Modify: `frontend/src/components/AppShell.tsx`

**Interfaces:**
- Consumes: `/api/v1/report-schedules` (Task 6)
- Produces: `ReportSchedules` page at `/report-schedules`

- [ ] **Step 1: Add the types**

Append to `frontend/src/api/types.ts`:

```ts
export type ReportSchedule = {
  id: string
  name: string
  description: string | null
  report_type: string
  cron: string
  parameters: Record<string, unknown>
  format: 'csv' | 'xlsx'
  enabled: boolean
  email_recipients: string[] | null
  last_run_at: string | null
  last_success_at: string | null
  next_run_at: string | null
  created_by: string | null
}

export type ReportScheduleCreate = {
  name: string
  description?: string | null
  cron: string
  parameters?: Record<string, unknown>
  format?: 'csv' | 'xlsx'
  email_recipients?: string[] | null
}

export type ReportRun = {
  id: string
  schedule_id: string | null
  report_type: string
  window_start: string
  window_end: string
  status: string
  started_at: string | null
  finished_at: string | null
  row_count: number | null
  coverage_snapshot: { coverage_pct: number; assets_stale: number } | null
  artifact_filename: string | null
  error_detail: string | null
  delivery_error: string | null
}
```

- [ ] **Step 2: Add the endpoints**

In `frontend/src/api/apiSlice.ts`, add the types to the import block, add `'Reports'` to `tagTypes`, and add:

```ts
    getReportSchedules: build.query<Page<ReportSchedule>, void>({
      query: () => ({ url: '/report-schedules', params: { limit: 100 } }),
      providesTags: ['Reports'],
    }),

    createReportSchedule: build.mutation<ReportSchedule, ReportScheduleCreate>({
      query: (body) => ({ url: '/report-schedules', method: 'POST', body }),
      invalidatesTags: ['Reports'],
    }),

    deleteReportSchedule: build.mutation<void, string>({
      query: (id) => ({ url: `/report-schedules/${id}`, method: 'DELETE' }),
      invalidatesTags: ['Reports'],
    }),

    runReportSchedule: build.mutation<ReportRun, string>({
      query: (id) => ({ url: `/report-schedules/${id}/run`, method: 'POST' }),
      invalidatesTags: ['Reports'],
    }),

    getReportRuns: build.query<Page<ReportRun>, string>({
      query: (id) => ({ url: `/report-schedules/${id}/runs`, params: { limit: 25 } }),
      providesTags: ['Reports'],
    }),
```

Export the hooks: `useGetReportSchedulesQuery`, `useCreateReportScheduleMutation`, `useDeleteReportScheduleMutation`, `useRunReportScheduleMutation`, `useGetReportRunsQuery`.

- [ ] **Step 3: Create the page**

Create `frontend/src/pages/reports/ReportSchedules.tsx`:

```tsx
import { useState } from 'react'
import {
  useCreateReportScheduleMutation,
  useDeleteReportScheduleMutation,
  useGetReportSchedulesQuery,
  useRunReportScheduleMutation,
} from '../../api/apiSlice'
import type { ReportSchedule } from '../../api/types'
import { useCan } from '../../app/rbac'
import {
  ActionButton,
  Badge,
  DataPanel,
  DataTable,
  ErrorState,
  Field,
  InlineAlert,
  LoadingPanel,
  NativeSelect,
  PageFrame,
  TextInput,
  apiErrorMessage,
  type Column,
} from '../../components/ui'

const CADENCE = [
  { value: '0 7 * * *', label: 'Daily at 07:00' },
  { value: '0 7 * * 1', label: 'Weekly, Monday 07:00' },
  { value: '0 7 1 * *', label: 'Monthly, 1st at 07:00' },
  { value: 'custom', label: 'Custom cron…' },
]

export default function ReportSchedules() {
  const can = useCan()
  const editable = can('export:run')
  const { data, isLoading, error, refetch } = useGetReportSchedulesQuery()
  const [createSchedule, createState] = useCreateReportScheduleMutation()
  const [deleteSchedule] = useDeleteReportScheduleMutation()
  const [runNow, runState] = useRunReportScheduleMutation()

  const [name, setName] = useState('')
  const [cadence, setCadence] = useState('0 7 * * *')
  const [customCron, setCustomCron] = useState('')
  const [format, setFormat] = useState<'csv' | 'xlsx'>('csv')
  const [privilegedOnly, setPrivilegedOnly] = useState(true)

  if (isLoading) return <LoadingPanel label="Loading report schedules" />
  if (error) return <ErrorState detail={apiErrorMessage(error)} onRetry={refetch} />

  const rows = data?.items ?? []
  const cron = cadence === 'custom' ? customCron : cadence

  const submit = async () => {
    await createSchedule({
      name,
      cron,
      format,
      parameters: { only_privileged: privilegedOnly, window_days: 1, event_types: ['created'] },
    }).unwrap()
    setName('')
    setCustomCron('')
  }

  const columns: Column<ReportSchedule>[] = [
    { key: 'name', header: 'Schedule', render: (r) => r.name },
    { key: 'cron', header: 'Cron (GMT+8)', render: (r) => <code className="text-xs">{r.cron}</code> },
    { key: 'format', header: 'Format', render: (r) => r.format.toUpperCase() },
    {
      key: 'enabled',
      header: 'Status',
      render: (r) => <Badge tone={r.enabled ? 'green' : 'slate'}>{r.enabled ? 'enabled' : 'disabled'}</Badge>,
    },
    {
      key: 'next_run_at',
      header: 'Next run',
      render: (r) => (r.next_run_at ? new Date(r.next_run_at).toLocaleString() : '—'),
    },
    {
      key: 'last_success_at',
      header: 'Covered through',
      render: (r) => (r.last_success_at ? new Date(r.last_success_at).toLocaleString() : 'never run'),
    },
    {
      key: 'actions',
      header: '',
      render: (r) =>
        editable ? (
          <div className="flex gap-2">
            <ActionButton onClick={() => runNow(r.id)}>Run now</ActionButton>
            <ActionButton onClick={() => deleteSchedule(r.id)}>Delete</ActionButton>
          </div>
        ) : null,
    },
  ]

  return (
    <PageFrame
      eyebrow="Assurance"
      title="Scheduled reports"
      subtitle="Recurring account lifecycle reports. Each run covers the period since the last successful run, so a failed run is re-covered rather than leaving a permanent gap."
    >
      <InlineAlert tone="blue">
        Reports are delivered as an in-app notification and downloadable file. Email delivery is
        optional and only sends when SMTP is configured — a failed email never fails the report.
      </InlineAlert>

      {editable ? (
        <DataPanel title="New schedule" detail="Cron expressions are evaluated at GMT+8.">
          <div className="grid gap-4 px-4 py-4 md:grid-cols-2 lg:grid-cols-3">
            <Field label="Name" required>
              <TextInput value={name} onChange={(e) => setName(e.target.value)} placeholder="Daily new privileged accounts" />
            </Field>
            <Field label="Cadence">
              <NativeSelect value={cadence} options={CADENCE} onChange={setCadence} />
            </Field>
            {cadence === 'custom' ? (
              <Field label="Cron expression" required hint="Five fields, e.g. 0 7 * * *">
                <TextInput value={customCron} onChange={(e) => setCustomCron(e.target.value)} placeholder="0 7 * * *" />
              </Field>
            ) : null}
            <Field label="Format">
              <NativeSelect
                value={format}
                options={[
                  { value: 'csv', label: 'CSV' },
                  { value: 'xlsx', label: 'Excel (XLSX)' },
                ]}
                onChange={(v) => setFormat(v as 'csv' | 'xlsx')}
              />
            </Field>
            <Field label="Scope">
              <label className="flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={privilegedOnly}
                  onChange={(e) => setPrivilegedOnly(e.target.checked)}
                />
                Privileged (PID) creations only
              </label>
            </Field>
            <div className="flex items-end">
              <ActionButton onClick={submit}>Create schedule</ActionButton>
            </div>
          </div>
          {createState.error ? (
            <div className="px-4 pb-4">
              <ErrorState detail={apiErrorMessage(createState.error)} />
            </div>
          ) : null}
        </DataPanel>
      ) : null}

      <DataPanel title="Schedules" detail={`${data?.total ?? 0} schedules`}>
        {runState.error ? (
          <div className="px-4 pt-3">
            <ErrorState detail={apiErrorMessage(runState.error)} />
          </div>
        ) : null}
        <DataTable
          columns={columns}
          rows={rows}
          getRowKey={(r) => r.id}
          empty="No report schedules yet."
          minWidth={960}
        />
      </DataPanel>
    </PageFrame>
  )
}
```

- [ ] **Step 4: Register route and navigation**

In `frontend/src/App.tsx`:

```tsx
import ReportSchedules from './pages/reports/ReportSchedules'
```

```tsx
      <Route path="report-schedules" element={<ReportSchedules />} />
```

In `frontend/src/components/AppShell.tsx`, add to the **Assurance** group's `items`:

```tsx
      { to: '/report-schedules', label: 'Scheduled Reports', permission: 'export:run' },
```

- [ ] **Step 5: Verify**

Run: `cd frontend && npm run build`
Expected: exits 0.

Then start the stack and confirm:

```bash
cd "/Users/vilzen/Documents/Account Discovery Tool" && docker compose up -d --build backend worker beat frontend
```

1. `/report-schedules` renders and lists schedules
2. Creating a daily schedule returns a populated "Next run"
3. "Run now" produces a run; the worker log shows `adpct.run_report`
4. A `report.ready` notification appears in the app
5. An invalid custom cron is rejected with a 422 message, not silently accepted

- [ ] **Step 6: Commit**

```bash
git add frontend/src/api/types.ts frontend/src/api/apiSlice.ts frontend/src/pages/reports/ReportSchedules.tsx frontend/src/App.tsx frontend/src/components/AppShell.tsx
git commit -m "feat: scheduled report management UI

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

## Acceptance checklist

- [ ] `alembic current` reports `0016 (head)` against Postgres
- [ ] A schedule created with `0 7 * * *` gets a non-null `next_run_at`
- [ ] An invalid cron is rejected at creation with 422, never stored
- [ ] A first run uses `window_days`; later runs start at `last_success_at`
- [ ] A **failed** run does not advance `last_success_at`, so the next run re-covers the gap
- [ ] A zero-row report still writes a header row
- [ ] Report artifacts are stored gzipped and download decompressed with the right MIME type
- [ ] `coverage_snapshot` is populated on every successful run
- [ ] Mock-mode events never appear in a report
- [ ] With no SMTP configured, a schedule with recipients still succeeds and records a `delivery_error`
- [ ] A `viewer` gets 403 creating a schedule; an `auditor` can list and download but not create
- [ ] Full suite: no new failures

## Out of scope for this plan

- **UAR campaigns** — separate spec; see the source spec's Prerequisites section.
- **Report retention/pruning** — `report_runs.artifact_gzip` grows without bound. Size a pruning job once real volumes are observed.
- **Additional report types** — the `ReportType` enum has one value; housekeeping and UAR reports join later without a schema change.
- **Per-schedule timezone override** — all crons use the global `SCHEDULE_TIMEZONE` (GMT+8), matching `ScheduledScan`.
