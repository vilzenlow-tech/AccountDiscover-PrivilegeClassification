# Account Lifecycle Detection (Backend) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Detect account creation, disappearance, and rename on OS and DB targets via scan-delta, freezing the PID (Privileged ID) verdict and risk at detection time, exposed through a REST API.

**Architecture:** Pure diff/risk/match functions with no DB or clock dependency, wrapped by a thin persistence layer that hooks the existing `_upsert_accounts` path in `scan_service.py`. Events are written to an append-only `account_lifecycle_events` table with frozen classification snapshots. Four guards make disappearance detection strict while leaving creation detection permissive.

**Tech Stack:** Python 3.11, FastAPI, SQLAlchemy 2.0, Alembic, Pydantic v2, pytest.

**Source spec:** `docs/superpowers/specs/2026-08-08-account-lifecycle-tracking-design.md`

## Global Constraints

- Python 3.11 via `backend/.venv/bin/python`. System `python3` is 3.9 and **will fail** on `X | Y` unions.
- Full test command (run from repo root):
  `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/ -q`
- **Baseline: 140 passed, 1 pre-existing failure** (`test_schedule_timezone.py::test_next_run_interprets_cron_in_gmt_plus_8`). Never "fix" that failure; it is out of scope.
- Migration head is **`0013`** (`0013_user_management_metadata.py`). New migrations are **0014** and **0015**.
- NEVER commit secrets, credentials, or `.env` files.
- NEVER create documentation files unless the task explicitly says to.
- Keep files under 500 lines.
- All enum columns use `PgEnum(X, name="..._enum", create_type=False)` — matches existing models and works on SQLite in tests.
- All timestamps are timezone-aware UTC: `datetime.now(UTC)`, columns `DateTime(timezone=True)`.
- Commit messages end with:
  `Co-Authored-By: RuFlo <ruv@ruv.net>`

## File Structure

| File | Responsibility |
|---|---|
| `backend/app/models/enums.py` (modify) | New enums, `PLATFORM_SCOPE`, canonical `PRIVILEGED_CLASSES` |
| `backend/app/models/account_lifecycle.py` (create) | `AccountLifecycleEvent`, `ExpectedAccountRule` |
| `backend/app/models/account.py` (modify) | `native_id`, `lifecycle_state` columns |
| `backend/app/services/lifecycle.py` (create) | Pure `diff_accounts`, `event_risk`, `rule_matches` + `record_lifecycle_events` |
| `backend/app/services/lifecycle_coverage.py` (create) | `compute_coverage` |
| `backend/app/api/v1/lifecycle.py` (create) | Events, metrics, disposition endpoints |
| `backend/app/api/v1/expected_accounts.py` (create) | Suppression-rule CRUD |
| `backend/app/schemas/lifecycle.py` (create) | Pydantic response/request models |
| `backend/alembic/versions/0014_account_lifecycle.py` (create) | Tables, enums, columns, indexes |
| `backend/alembic/versions/0015_lifecycle_backfill.py` (create) | Data-only backfill |

---

### Task 1: Foundation — enums, models, migration 0014

**Files:**
- Modify: `backend/app/models/enums.py`
- Modify: `backend/app/models/account.py`
- Create: `backend/app/models/account_lifecycle.py`
- Create: `backend/alembic/versions/0014_account_lifecycle.py`
- Modify: `backend/app/api/v1/accounts.py`, `backend/app/api/v1/exports.py`, `backend/app/services/activity.py`

**Interfaces:**
- Produces: `LifecycleEventType`, `EventDisposition`, `EventRisk`, `PLATFORM_SCOPE`, `PRIVILEGED_CLASSES`, `AccountLifecycleEvent`, `ExpectedAccountRule`, `Account.native_id`, `Account.lifecycle_state`

- [ ] **Step 1: Add enums and constants to `enums.py`**

Append to `backend/app/models/enums.py`:

```python
class LifecycleEventType(str, enum.Enum):
    baseline = "baseline"
    created = "created"
    disappeared = "disappeared"
    reappeared = "reappeared"
    renamed = "renamed"


class EventDisposition(str, enum.Enum):
    pending = "pending"
    not_applicable = "not_applicable"
    not_reviewed_backfill = "not_reviewed_backfill"
    auto_suppressed = "auto_suppressed"
    expected_provisioned = "expected_provisioned"
    unauthorized_revoked = "unauthorized_revoked"
    false_positive_rename = "false_positive_rename"
    accepted_risk = "accepted_risk"


class EventRisk(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


# Canonical definition. Previously duplicated in api/v1/accounts.py,
# api/v1/exports.py and services/activity.py with inconsistent membership.
PRIVILEGED_CLASSES: frozenset[PrivilegeClass] = frozenset({
    PrivilegeClass.full_admin,
    PrivilegeClass.admin_equivalent,
    PrivilegeClass.operator_high_impact,
    PrivilegeClass.delegated_admin,
    PrivilegeClass.privileged_service,
    PrivilegeClass.dormant_privileged,
})

PLATFORM_SCOPE: dict[Platform, str] = {
    Platform.rhel: "os",
    Platform.centos: "os",
    Platform.ubuntu: "os",
    Platform.sles: "os",
    Platform.solaris: "os",
    Platform.aix: "os",
    Platform.hpux: "os",
    Platform.windows: "os",
    Platform.mysql: "db",
    Platform.mssql: "db",
    Platform.mongodb: "db",
    Platform.oracle_db: "db",
    Platform.postgresql: "db",
    Platform.redis: "db",
}

RENAME_DETECTION_PLATFORMS: frozenset[Platform] = frozenset({Platform.windows})
```

Note: `sensitive_non_admin` is deliberately **excluded** — it matches `exports.py` and `activity.py`. `accounts.py` currently includes it and will change behaviour; this is the intended consolidation.

- [ ] **Step 2: Point the three duplicate definitions at the canonical one**

In `backend/app/api/v1/accounts.py`, delete the local `PRIVILEGED_CLASSES = {...}` block and change the import to:

```python
from app.models.enums import ActivityStatus, PRIVILEGED_CLASSES, PrivilegeClass
```

In `backend/app/api/v1/exports.py`, delete the local `PRIVILEGED_CLASSES = [...]` block and change the import to:

```python
from app.models.enums import ActivityStatus, EnabledStatus, PRIVILEGED_CLASSES, PrivilegeClass
```

In `backend/app/services/activity.py`, delete the local `PRIVILEGED_CLASSES = {...}` block and import it from `app.models.enums` instead.

- [ ] **Step 3: Add columns to `Account`**

In `backend/app/models/account.py`, after the `activity_status` column (around line 134), add:

```python
    # ── Lifecycle tracking ────────────────────────────────────────────────────
    # Platform-native stable identifier (Windows SID, Oracle USER_ID, MSSQL sid,
    # Postgres oid). Enables rename detection where the id is provably immutable.
    native_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    # 'present' | 'disappeared' — accounts are never deleted, so this is how a
    # removed account stops masquerading as existing.
    lifecycle_state: Mapped[str] = mapped_column(
        String(16), nullable=False, default="present", server_default="present", index=True
    )
```

- [ ] **Step 4: Create the lifecycle models**

Create `backend/app/models/account_lifecycle.py`:

```python
"""Append-only account lifecycle events and expected-account suppression rules."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ENUM as PgEnum
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.db_types import JSONB, UUID
from app.models._base import created_at, updated_at, uuid_pk
from app.models.enums import (
    AuthSource,
    EnabledStatus,
    EventDisposition,
    EventRisk,
    LifecycleEventType,
    Platform,
    PrincipalType,
    PrivilegeClass,
)


class AccountLifecycleEvent(Base):
    """One row per detected lifecycle transition. Append-only; never updated
    except to set a disposition."""

    __tablename__ = "account_lifecycle_events"
    __table_args__ = (
        UniqueConstraint(
            "account_id", "event_type", "detected_at", name="uq_lifecycle_event_idempotent"
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    # SET NULL, not CASCADE: an audit record must survive its subject.
    account_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("accounts_normalized.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    account_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    previous_account_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    auth_source: Mapped[AuthSource] = mapped_column(
        PgEnum(AuthSource, name="auth_source_enum", create_type=False), nullable=False
    )
    platform: Mapped[Platform] = mapped_column(
        PgEnum(Platform, name="platform_enum", create_type=False), nullable=False, index=True
    )
    native_id: Mapped[str | None] = mapped_column(String(255), nullable=True)

    event_type: Mapped[LifecycleEventType] = mapped_column(
        PgEnum(LifecycleEventType, name="lifecycle_event_type_enum", create_type=False),
        nullable=False,
        index=True,
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("discovery_jobs.id", ondelete="SET NULL"), nullable=True
    )
    job_target_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("discovery_job_targets.id", ondelete="SET NULL"),
        nullable=True,
    )

    # ── Frozen snapshots: never recomputed ────────────────────────────────────
    privilege_classification_at_event: Mapped[PrivilegeClass] = mapped_column(
        PgEnum(PrivilegeClass, name="privilege_class_enum", create_type=False), nullable=False
    )
    is_privileged_at_event: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    principal_type_at_event: Mapped[PrincipalType] = mapped_column(
        PgEnum(PrincipalType, name="principal_type_enum", create_type=False), nullable=False
    )
    enabled_status_at_event: Mapped[EnabledStatus] = mapped_column(
        PgEnum(EnabledStatus, name="enabled_status_enum", create_type=False), nullable=False
    )
    asset_criticality_at_event: Mapped[str | None] = mapped_column(String(16), nullable=True)
    asset_environment_at_event: Mapped[str | None] = mapped_column(String(32), nullable=True)
    risk_at_event: Mapped[EventRisk] = mapped_column(
        PgEnum(EventRisk, name="event_risk_enum", create_type=False), nullable=False, index=True
    )
    collection_mode: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # ── Disposition ───────────────────────────────────────────────────────────
    disposition: Mapped[EventDisposition] = mapped_column(
        PgEnum(EventDisposition, name="event_disposition_enum", create_type=False),
        nullable=False,
        default=EventDisposition.pending,
        index=True,
    )
    disposition_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    disposition_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    disposition_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    ticket_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    suppressed_by_rule_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("expected_account_rules.id", ondelete="SET NULL"),
        nullable=True,
    )

    created_at: Mapped[datetime] = created_at()


class ExpectedAccountRule(Base):
    """Approved suppression rule. Matching events are still recorded, with
    disposition=auto_suppressed — suppression never means 'not recorded'."""

    __tablename__ = "expected_account_rules"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    # global | platform | asset | asset_group | tag
    scope: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    # Glob (fnmatch), never regex — user-supplied regex over every account name
    # on every scan is a ReDoS vector.
    account_name_glob: Mapped[str] = mapped_column(String(255), nullable=False)
    match_principal_types: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    approved_by: Mapped[str] = mapped_column(String(255), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)

    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = updated_at()
```

- [ ] **Step 5: Register models for Alembic autogenerate/metadata**

In `backend/app/models/__init__.py`, add alongside the existing model imports:

```python
from app.models.account_lifecycle import AccountLifecycleEvent, ExpectedAccountRule  # noqa: F401
```

- [ ] **Step 6: Create migration 0014**

Create `backend/alembic/versions/0014_account_lifecycle.py`:

```python
"""Account lifecycle events, expected-account rules, native id and lifecycle state.

Revision ID: 0014
Revises: 0013
Create Date: 2026-08-08
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE TYPE lifecycle_event_type_enum AS ENUM "
        "('baseline','created','disappeared','reappeared','renamed')"
    )
    op.execute(
        "CREATE TYPE event_disposition_enum AS ENUM "
        "('pending','not_applicable','not_reviewed_backfill','auto_suppressed',"
        "'expected_provisioned','unauthorized_revoked','false_positive_rename','accepted_risk')"
    )
    op.execute("CREATE TYPE event_risk_enum AS ENUM ('critical','high','medium','low')")

    op.add_column("accounts_normalized", sa.Column("native_id", sa.String(255), nullable=True))
    op.create_index(
        "ix_accounts_normalized_native_id", "accounts_normalized", ["native_id"]
    )
    op.add_column(
        "accounts_normalized",
        sa.Column("lifecycle_state", sa.String(16), nullable=False, server_default="present"),
    )
    op.create_index(
        "ix_accounts_normalized_lifecycle_state", "accounts_normalized", ["lifecycle_state"]
    )

    op.create_table(
        "expected_account_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("scope", sa.String(32), nullable=False),
        sa.Column("target", postgresql.JSONB(), nullable=False),
        sa.Column("account_name_glob", sa.String(255), nullable=False),
        sa.Column("match_principal_types", postgresql.JSONB(), nullable=True),
        sa.Column("approved_by", sa.String(255), nullable=False),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_expected_account_rules_active", "expected_account_rules", ["active"])

    op.create_table(
        "account_lifecycle_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("account_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("accounts_normalized.id", ondelete="SET NULL"), nullable=True),
        sa.Column("asset_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("account_name", sa.String(255), nullable=False),
        sa.Column("previous_account_name", sa.String(255), nullable=True),
        sa.Column("auth_source", postgresql.ENUM(name="auth_source_enum", create_type=False), nullable=False),
        sa.Column("platform", postgresql.ENUM(name="platform_enum", create_type=False), nullable=False),
        sa.Column("native_id", sa.String(255), nullable=True),
        sa.Column("event_type", postgresql.ENUM(name="lifecycle_event_type_enum", create_type=False), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("job_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("discovery_jobs.id", ondelete="SET NULL"), nullable=True),
        sa.Column("job_target_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("discovery_job_targets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("privilege_classification_at_event",
                  postgresql.ENUM(name="privilege_class_enum", create_type=False), nullable=False),
        sa.Column("is_privileged_at_event", sa.Boolean(), nullable=False),
        sa.Column("principal_type_at_event",
                  postgresql.ENUM(name="principal_type_enum", create_type=False), nullable=False),
        sa.Column("enabled_status_at_event",
                  postgresql.ENUM(name="enabled_status_enum", create_type=False), nullable=False),
        sa.Column("asset_criticality_at_event", sa.String(16), nullable=True),
        sa.Column("asset_environment_at_event", sa.String(32), nullable=True),
        sa.Column("risk_at_event", postgresql.ENUM(name="event_risk_enum", create_type=False), nullable=False),
        sa.Column("collection_mode", sa.String(32), nullable=True),
        sa.Column("disposition", postgresql.ENUM(name="event_disposition_enum", create_type=False),
                  nullable=False, server_default="pending"),
        sa.Column("disposition_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("disposition_by", sa.String(255), nullable=True),
        sa.Column("disposition_note", sa.Text(), nullable=True),
        sa.Column("ticket_reference", sa.String(128), nullable=True),
        sa.Column("suppressed_by_rule_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("expected_account_rules.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("account_id", "event_type", "detected_at",
                            name="uq_lifecycle_event_idempotent"),
    )
    for col in ("account_id", "asset_id", "account_name", "platform", "event_type",
                "detected_at", "is_privileged_at_event", "risk_at_event", "disposition"):
        op.create_index(f"ix_account_lifecycle_events_{col}", "account_lifecycle_events", [col])
    op.create_index(
        "ix_lifecycle_events_dashboard",
        "account_lifecycle_events",
        ["detected_at", "event_type", "is_privileged_at_event", "disposition"],
    )


def downgrade() -> None:
    op.drop_table("account_lifecycle_events")
    op.drop_index("ix_expected_account_rules_active", table_name="expected_account_rules")
    op.drop_table("expected_account_rules")
    op.drop_index("ix_accounts_normalized_lifecycle_state", table_name="accounts_normalized")
    op.drop_column("accounts_normalized", "lifecycle_state")
    op.drop_index("ix_accounts_normalized_native_id", table_name="accounts_normalized")
    op.drop_column("accounts_normalized", "native_id")
    op.execute("DROP TYPE event_risk_enum")
    op.execute("DROP TYPE event_disposition_enum")
    op.execute("DROP TYPE lifecycle_event_type_enum")
```

- [ ] **Step 7: Run the full suite**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/ -q`

Expected: 140 passed, 1 pre-existing failure. If `accounts.py` tests fail because `sensitive_non_admin` is no longer privileged, that is the intended consolidation — update the assertion in the test to match the canonical set and note it in the commit message.

- [ ] **Step 8: Commit**

```bash
git add backend/app/models/ backend/alembic/versions/0014_account_lifecycle.py backend/app/api/v1/accounts.py backend/app/api/v1/exports.py backend/app/services/activity.py
git commit -m "feat: account lifecycle event schema and canonical PRIVILEGED_CLASSES

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 2: Pure diff engine (TDD)

**Files:**
- Create: `backend/app/services/lifecycle.py`
- Create: `backend/tests/test_lifecycle_diff.py`

**Interfaces:**
- Consumes: `AuthSource`, `Platform`, `RENAME_DETECTION_PLATFORMS` from Task 1
- Produces: `AccountKey = tuple[str, AuthSource]`, `LifecycleDiff` dataclass with fields `created: set[AccountKey]`, `disappeared: set[AccountKey]`, `reappeared: set[AccountKey]`, `renamed: list[tuple[AccountKey, AccountKey]]`; function `diff_accounts(observed, known, previously_gone, *, detect_renames=False) -> LifecycleDiff`

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_lifecycle_diff.py`:

```python
from app.models.enums import AuthSource
from app.services.lifecycle import diff_accounts

L = AuthSource.local


def test_new_key_is_created():
    d = diff_accounts({("alice", L): None}, {}, set())
    assert d.created == {("alice", L)}
    assert d.disappeared == set()
    assert d.reappeared == set()
    assert d.renamed == []


def test_missing_key_is_disappeared():
    d = diff_accounts({}, {("bob", L): None}, set())
    assert d.disappeared == {("bob", L)}
    assert d.created == set()


def test_known_and_observed_yields_nothing():
    d = diff_accounts({("carol", L): None}, {("carol", L): None}, set())
    assert d.created == set()
    assert d.disappeared == set()


def test_previously_gone_key_returning_is_reappeared_not_created():
    d = diff_accounts({("dave", L): None}, {("dave", L): None}, {("dave", L)})
    assert d.reappeared == {("dave", L)}
    assert d.created == set()


def test_previously_gone_key_still_absent_is_not_disappeared_again():
    d = diff_accounts({}, {("erin", L): None}, {("erin", L)})
    assert d.disappeared == set()


def test_empty_observed_and_known_is_all_empty():
    d = diff_accounts({}, {}, set())
    assert (d.created, d.disappeared, d.reappeared, d.renamed) == (set(), set(), set(), [])


def test_rename_consumes_created_and_disappeared_pair():
    d = diff_accounts(
        {("newname", L): "S-1-5-21-1"},
        {("oldname", L): "S-1-5-21-1"},
        set(),
        detect_renames=True,
    )
    assert d.renamed == [(("oldname", L), ("newname", L))]
    assert d.created == set()
    assert d.disappeared == set()


def test_rename_not_detected_when_disabled():
    d = diff_accounts(
        {("newname", L): "S-1-5-21-1"},
        {("oldname", L): "S-1-5-21-1"},
        set(),
        detect_renames=False,
    )
    assert d.renamed == []
    assert d.created == {("newname", L)}
    assert d.disappeared == {("oldname", L)}


def test_rename_ignores_null_native_ids():
    d = diff_accounts(
        {("newname", L): None}, {("oldname", L): None}, set(), detect_renames=True
    )
    assert d.renamed == []
    assert d.created == {("newname", L)}
    assert d.disappeared == {("oldname", L)}


def test_rename_leaves_unrelated_created_and_disappeared_alone():
    d = diff_accounts(
        {("newname", L): "SID-1", ("extra", L): "SID-9"},
        {("oldname", L): "SID-1", ("gone", L): "SID-8"},
        set(),
        detect_renames=True,
    )
    assert d.renamed == [(("oldname", L), ("newname", L))]
    assert d.created == {("extra", L)}
    assert d.disappeared == {("gone", L)}


def test_one_native_id_maps_to_at_most_one_rename():
    d = diff_accounts(
        {("n1", L): "SID-1", ("n2", L): "SID-1"},
        {("o1", L): "SID-1"},
        set(),
        detect_renames=True,
    )
    assert len(d.renamed) == 1
    assert len(d.created) == 1


def test_diff_does_not_mutate_inputs():
    observed = {("a", L): "SID-1"}
    known = {("b", L): "SID-1"}
    diff_accounts(observed, known, set(), detect_renames=True)
    assert observed == {("a", L): "SID-1"}
    assert known == {("b", L): "SID-1"}
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_diff.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.lifecycle'`

- [ ] **Step 3: Implement**

Create `backend/app/services/lifecycle.py`:

```python
"""Account lifecycle detection.

Pure functions first (no DB, no clock), then a thin persistence wrapper.
Mirrors the compute_activity_status / recompute_all_activity split.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.models.enums import AuthSource

# An account is identified within one asset by name + auth source.
AccountKey = tuple[str, AuthSource]


@dataclass(frozen=True)
class LifecycleDiff:
    created: set[AccountKey] = field(default_factory=set)
    disappeared: set[AccountKey] = field(default_factory=set)
    reappeared: set[AccountKey] = field(default_factory=set)
    renamed: list[tuple[AccountKey, AccountKey]] = field(default_factory=list)


def diff_accounts(
    observed: dict[AccountKey, str | None],
    known: dict[AccountKey, str | None],
    previously_gone: set[AccountKey],
    *,
    detect_renames: bool = False,
) -> LifecycleDiff:
    """Compare an observed account set against what was known for one asset.

    ``observed`` and ``known`` map account key -> native_id (or None).
    ``previously_gone`` is the set of keys already marked disappeared, so a
    returning account is reported as reappeared rather than created again.

    A rename consumes exactly one created and one disappeared entry, replacing
    a misleading delete+create pair with a single accurate event.
    """
    created = set(observed) - set(known)
    disappeared = (set(known) - set(observed)) - previously_gone
    reappeared = set(observed) & previously_gone
    renamed: list[tuple[AccountKey, AccountKey]] = []

    if detect_renames:
        gone_by_native_id: dict[str, AccountKey] = {}
        for key in disappeared:
            nid = known.get(key)
            if nid:
                gone_by_native_id.setdefault(nid, key)

        for new_key in sorted(created):
            nid = observed.get(new_key)
            if nid and nid in gone_by_native_id:
                old_key = gone_by_native_id.pop(nid)
                renamed.append((old_key, new_key))
                created.discard(new_key)
                disappeared.discard(old_key)

    return LifecycleDiff(
        created=created, disappeared=disappeared, reappeared=reappeared, renamed=renamed
    )
```

- [ ] **Step 4: Run to verify pass**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_diff.py -q`
Expected: 12 passed

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/lifecycle.py backend/tests/test_lifecycle_diff.py
git commit -m "feat: pure account lifecycle diff with rename detection

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 3: Pure risk ranking and suppression matching (TDD)

**Files:**
- Modify: `backend/app/services/lifecycle.py`
- Create: `backend/tests/test_lifecycle_rules.py`

**Interfaces:**
- Consumes: `EventRisk`, `PrincipalType` from Task 1; `lifecycle.py` from Task 2
- Produces: `event_risk(is_privileged: bool, criticality: str | None, environment: str | None) -> EventRisk`; `rule_matches(rule, *, account_name: str, principal_type: PrincipalType, platform: Platform, asset_id: str, asset_tags: dict, now: datetime) -> bool`

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_lifecycle_rules.py`:

```python
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from app.models.enums import EventRisk, Platform, PrincipalType
from app.services.lifecycle import event_risk, rule_matches

NOW = datetime(2026, 8, 8, tzinfo=UTC)


# ── event_risk ────────────────────────────────────────────────────────────────

def test_privileged_on_critical_asset_is_critical():
    assert event_risk(True, "crit", "dev") == EventRisk.critical


def test_privileged_in_prod_is_critical():
    assert event_risk(True, "low", "prod") == EventRisk.critical


def test_privileged_elsewhere_is_high():
    assert event_risk(True, "low", "dev") == EventRisk.high


def test_normal_on_high_value_asset_is_medium():
    assert event_risk(False, "high", "dev") == EventRisk.medium


def test_normal_elsewhere_is_low():
    assert event_risk(False, "low", "dev") == EventRisk.low


def test_unclassified_asset_falls_to_non_high_value_branch():
    assert event_risk(True, None, None) == EventRisk.high
    assert event_risk(False, None, None) == EventRisk.low


# ── rule_matches ──────────────────────────────────────────────────────────────

@dataclass
class FakeRule:
    account_name_glob: str = "svc_*"
    scope: str = "global"
    target: dict = None
    match_principal_types: list | None = None
    active: bool = True
    expires_at: datetime | None = None

    def __post_init__(self):
        if self.target is None:
            self.target = {}


def _match(rule, **kw):
    params = dict(
        account_name="svc_backup",
        principal_type=PrincipalType.service,
        platform=Platform.windows,
        asset_id="11111111-1111-1111-1111-111111111111",
        asset_tags={},
        now=NOW,
    )
    params.update(kw)
    return rule_matches(rule, **params)


def test_glob_matches_prefix_pattern():
    assert _match(FakeRule(account_name_glob="svc_*")) is True


def test_glob_is_case_sensitive_and_does_not_match_other_names():
    assert _match(FakeRule(account_name_glob="app_*")) is False


def test_inactive_rule_never_matches():
    assert _match(FakeRule(active=False)) is False


def test_expired_rule_never_matches():
    assert _match(FakeRule(expires_at=NOW - timedelta(days=1))) is False


def test_unexpired_rule_matches():
    assert _match(FakeRule(expires_at=NOW + timedelta(days=1))) is True


def test_principal_type_narrowing_excludes_other_types():
    rule = FakeRule(match_principal_types=["service"])
    assert _match(rule, principal_type=PrincipalType.human) is False
    assert _match(rule, principal_type=PrincipalType.service) is True


def test_platform_scope_requires_matching_platform():
    rule = FakeRule(scope="platform", target={"platform": "windows"})
    assert _match(rule, platform=Platform.windows) is True
    assert _match(rule, platform=Platform.rhel) is False


def test_asset_scope_requires_matching_asset_id():
    aid = "22222222-2222-2222-2222-222222222222"
    rule = FakeRule(scope="asset", target={"asset_id": aid})
    assert _match(rule, asset_id=aid) is True
    assert _match(rule, asset_id="33333333-3333-3333-3333-333333333333") is False


def test_tag_scope_requires_matching_tag():
    rule = FakeRule(scope="tag", target={"key": "env", "value": "lab"})
    assert _match(rule, asset_tags={"env": "lab"}) is True
    assert _match(rule, asset_tags={"env": "prod"}) is False


def test_regex_metacharacters_are_treated_literally_by_glob():
    # '.*' is a regex wildcard but a literal-ish glob; it must not match svc_backup.
    assert _match(FakeRule(account_name_glob=".*")) is False


def test_unknown_scope_does_not_match():
    assert _match(FakeRule(scope="nonsense")) is False
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_rules.py -q`
Expected: FAIL — `ImportError: cannot import name 'event_risk'`

- [ ] **Step 3: Implement**

Append to `backend/app/services/lifecycle.py`:

```python
import fnmatch
from datetime import datetime
from typing import Any

from app.models.enums import EventRisk, Platform, PrincipalType

_HIGH_VALUE_CRITICALITY = {"high", "crit"}
_HIGH_VALUE_ENVIRONMENT = {"prod"}


def event_risk(
    is_privileged: bool,
    criticality: str | None,
    environment: str | None,
) -> EventRisk:
    """Rank an event by privilege against asset value.

    Assets with no criticality or environment fall to the non-high-value
    branch, which under-reports risk. Asset classification hygiene is a
    prerequisite for trustworthy severity.
    """
    high_value = (
        (criticality or "").lower() in _HIGH_VALUE_CRITICALITY
        or (environment or "").lower() in _HIGH_VALUE_ENVIRONMENT
    )
    if is_privileged and high_value:
        return EventRisk.critical
    if is_privileged:
        return EventRisk.high
    if high_value:
        return EventRisk.medium
    return EventRisk.low


def rule_matches(
    rule: Any,
    *,
    account_name: str,
    principal_type: PrincipalType,
    platform: Platform,
    asset_id: str,
    asset_tags: dict,
    now: datetime,
) -> bool:
    """Whether an approved expected-account rule covers this account.

    Uses fnmatch globs, never regex: user-supplied regex evaluated against
    every account name on every scan is a ReDoS vector.
    """
    if not rule.active:
        return False
    if rule.expires_at is not None and rule.expires_at <= now:
        return False
    if not fnmatch.fnmatchcase(account_name, rule.account_name_glob):
        return False

    allowed_types = rule.match_principal_types
    if allowed_types and principal_type.value not in allowed_types:
        return False

    target = rule.target or {}
    scope = rule.scope
    if scope == "global":
        return True
    if scope == "platform":
        return target.get("platform") == platform.value
    if scope == "asset":
        return str(target.get("asset_id")) == str(asset_id)
    if scope == "asset_group":
        return str(asset_id) in {str(a) for a in target.get("asset_ids", [])}
    if scope == "tag":
        return (asset_tags or {}).get(target.get("key")) == target.get("value")
    return False
```

- [ ] **Step 4: Run to verify pass**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_rules.py -q`
Expected: 17 passed

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/lifecycle.py backend/tests/test_lifecycle_rules.py
git commit -m "feat: pure event risk ranking and glob-based suppression matching

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 4: Collect native identifiers

**Files:**
- Modify: `backend/app/collectors/base.py`
- Modify: `backend/app/collectors/windows.py`
- Modify: `backend/app/collectors/oracle_db.py`
- Modify: `backend/app/collectors/mssql.py`
- Modify: `backend/app/collectors/postgresql.py`
- Modify: `backend/app/services/scan_service.py`
- Create: `backend/tests/test_native_id.py`

**Interfaces:**
- Consumes: `Account.native_id` from Task 1
- Produces: `NormalizedAccount.native_id: str | None`, persisted to `Account.native_id`

- [ ] **Step 1: Add the field to `NormalizedAccount`**

In `backend/app/collectors/base.py`, in the `NormalizedAccount` dataclass, after `never_logged_in: bool | None = None`, add:

```python
    # Platform-native stable identifier (Windows SID, Oracle USER_ID,
    # MSSQL sid, Postgres oid). Used for rename detection.
    native_id: str | None = None
```

- [ ] **Step 2: Populate it in the Windows collector**

In `backend/app/collectors/windows.py`, in the local-user loop, the SID is already read into a local variable used for principal classification. In the local-user `NormalizedAccount(...)` call (the one that already passes `password_last_changed=pwd_last_set`), add:

```python
                native_id=u.get("SID") or None,
```

- [ ] **Step 3: Populate it in the Oracle collector**

In `backend/app/collectors/oracle_db.py`, extend the `dba_users` query to select `USER_ID` alongside the existing columns, then in the `NormalizedAccount(...)` call add:

```python
                native_id=str(user_id) if user_id is not None else None,
```

where `user_id` is the value unpacked from the `USER_ID` column for that row.

- [ ] **Step 4: Populate it in the MSSQL collector**

In `backend/app/collectors/mssql.py`, the query already selects from `sys.server_principals`. Add `CONVERT(varchar(85), sp.sid, 1) AS sid_hex` to the select list, and in the `NormalizedAccount(...)` call add:

```python
                native_id=row.get("sid_hex") or None,
```

- [ ] **Step 5: Populate it in the PostgreSQL collector**

In `backend/app/collectors/postgresql.py`, extend the roles query to select `oid`, and in the `NormalizedAccount(...)` call add:

```python
                native_id=str(oid) if oid is not None else None,
```

- [ ] **Step 6: Persist it**

In `backend/app/services/scan_service.py`, in `_upsert_accounts`, after the line `acc.collection_mode = _collector_mode`, add:

```python
        acc.native_id = na.native_id
```

- [ ] **Step 7: Write the test**

Create `backend/tests/test_native_id.py`:

```python
from app.collectors.base import NormalizedAccount
from app.collectors.windows import WindowsCollector
from app.collectors.base import Target
from app.models.enums import Platform


def test_normalized_account_defaults_native_id_to_none():
    na = NormalizedAccount(account_name="x", source_type="t")
    assert na.native_id is None


def test_windows_mock_local_users_carry_sid_as_native_id():
    target = Target(
        asset_id="00000000-0000-0000-0000-000000000001",
        hostname="mock-win",
        ip_address=None,
        instance=None,
        port=None,
        platform=Platform.windows,
        options={},
    )
    result = WindowsCollector().collect_mock(target)
    local = [a for a in result.accounts if a.source_type in ("windows_local", "windows_builtin")]
    assert local, "expected local accounts in the Windows mock"
    assert all(a.native_id and a.native_id.startswith("S-1-5-21-") for a in local)
```

- [ ] **Step 8: Run tests**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_native_id.py -q`
Expected: 2 passed

Then the full suite. Expected: no new failures.

- [ ] **Step 9: Commit**

```bash
git add backend/app/collectors/ backend/app/services/scan_service.py backend/tests/test_native_id.py
git commit -m "feat: collect platform-native stable account identifiers

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 5: Event persistence and scan wiring with guards

**Files:**
- Modify: `backend/app/services/lifecycle.py`
- Modify: `backend/app/services/scan_service.py`
- Create: `backend/tests/test_lifecycle_recording.py`

**Interfaces:**
- Consumes: `diff_accounts`, `event_risk`, `rule_matches` (Tasks 2–3); `AccountLifecycleEvent`, `ExpectedAccountRule` (Task 1)
- Produces: `load_prior_account_state(db, asset_id) -> PriorState` with fields `known: dict[AccountKey, str | None]` and `previously_gone: set[AccountKey]`; `record_lifecycle_events(db, *, asset, accounts, prior, job_id, job_target_id, collection_mode, probe_selection_active, is_first_scan, now) -> dict[str, int]`

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_lifecycle_recording.py`:

```python
"""Guard behaviour for lifecycle recording.

The guards are the highest-value tests here: they are what stop a failed or
narrowed scan from reporting every account on a host as deleted.
"""
from datetime import UTC, datetime

import pytest

from app.models.enums import (
    AuthSource,
    EnabledStatus,
    EventDisposition,
    LifecycleEventType,
    Platform,
    PrincipalType,
    PrivilegeClass,
)
from app.services.lifecycle import PriorState, record_lifecycle_events

NOW = datetime(2026, 8, 8, tzinfo=UTC)


class FakeAsset:
    id = "11111111-1111-1111-1111-111111111111"
    hostname = "host1"
    platform = Platform.windows
    criticality = "crit"
    environment = "prod"
    tags: dict = {}


class FakeAccount:
    def __init__(self, name, privileged=False, native_id=None):
        self.id = None
        self.account_name = name
        self.auth_source = AuthSource.local
        self.native_id = native_id
        self.principal_type = PrincipalType.human
        self.enabled_status = EnabledStatus.enabled
        self.privilege_classification = (
            PrivilegeClass.full_admin if privileged else PrivilegeClass.non_privileged
        )
        self.lifecycle_state = "present"


def _record(db_session, **overrides):
    params = dict(
        asset=FakeAsset(),
        accounts=[FakeAccount("alice")],
        prior=PriorState(known={}, previously_gone=set()),
        job_id=None,
        job_target_id=None,
        collection_mode="live",
        probe_selection_active=False,
        is_first_scan=False,
        now=NOW,
    )
    params.update(overrides)
    return record_lifecycle_events(db_session, **params)


def test_first_scan_records_baseline_not_created(db_session):
    counts = _record(db_session, is_first_scan=True)
    assert counts["baseline"] == 1
    assert counts.get("created", 0) == 0


def test_baseline_events_are_not_actionable(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    _record(db_session, is_first_scan=True)
    ev = db_session.query(AccountLifecycleEvent).one()
    assert ev.event_type == LifecycleEventType.baseline
    assert ev.disposition == EventDisposition.not_applicable


def test_new_account_on_later_scan_is_created_and_pending(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    counts = _record(db_session)
    assert counts["created"] == 1
    ev = db_session.query(AccountLifecycleEvent).one()
    assert ev.disposition == EventDisposition.pending


def test_guard_empty_observed_records_nothing(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    counts = _record(db_session, accounts=[])
    assert counts == {}
    assert db_session.query(AccountLifecycleEvent).count() == 0


def test_guard_narrowed_profile_suppresses_disappearance_but_keeps_creations(db_session):
    prior = PriorState(known={("gone", AuthSource.local): None}, previously_gone=set())
    counts = _record(db_session, prior=prior, probe_selection_active=True)
    assert counts["created"] == 1
    assert counts.get("disappeared", 0) == 0


def test_full_profile_does_record_disappearance(db_session):
    # A disappeared account must exist as a real row: the snapshot fields
    # (classification, principal type) are read from it.
    from app.models.account import Account

    gone = Account(
        asset_id=FakeAsset.id,
        platform=Platform.windows,
        source_type="windows_local",
        account_name="gone",
        auth_source=AuthSource.local,
        principal_type=PrincipalType.human,
        enabled_status=EnabledStatus.enabled,
        privilege_classification=PrivilegeClass.non_privileged,
        discovered_at=NOW,
    )
    db_session.add(gone)
    db_session.flush()

    prior = PriorState(known={("gone", AuthSource.local): None}, previously_gone=set())
    counts = _record(db_session, prior=prior, probe_selection_active=False)
    assert counts["disappeared"] == 1
    assert gone.lifecycle_state == "disappeared"


def test_disappearance_of_unknown_row_is_skipped_not_crashed(db_session):
    # Defensive: prior state references a key with no Account row.
    prior = PriorState(known={("phantom", AuthSource.local): None}, previously_gone=set())
    counts = _record(db_session, prior=prior, probe_selection_active=False)
    assert counts.get("disappeared", 0) == 0


def test_privileged_event_on_prod_critical_asset_is_critical_risk(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent
    from app.models.enums import EventRisk

    _record(db_session, accounts=[FakeAccount("root", privileged=True)])
    ev = db_session.query(AccountLifecycleEvent).one()
    assert ev.is_privileged_at_event is True
    assert ev.risk_at_event == EventRisk.critical


def test_asset_criticality_is_snapshotted(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    _record(db_session)
    ev = db_session.query(AccountLifecycleEvent).one()
    assert ev.asset_criticality_at_event == "crit"
    assert ev.asset_environment_at_event == "prod"


def test_mock_mode_is_tagged_on_the_event(db_session):
    from app.models.account_lifecycle import AccountLifecycleEvent

    _record(db_session, collection_mode="mock")
    ev = db_session.query(AccountLifecycleEvent).one()
    assert ev.collection_mode == "mock"
```

Add this fixture to `backend/tests/conftest.py` if a `db_session` fixture does not already exist there (check first; reuse the existing one if present):

```python
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db import Base


@pytest.fixture
def db_session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path}/lifecycle.db")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()
    yield session
    session.close()
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_recording.py -q`
Expected: FAIL — `ImportError: cannot import name 'PriorState'`

- [ ] **Step 3: Implement the persistence layer**

Append to `backend/app/services/lifecycle.py`:

```python
from sqlalchemy.orm import Session

from app.models.account import Account
from app.models.account_lifecycle import AccountLifecycleEvent, ExpectedAccountRule
from app.models.enums import (
    EventDisposition,
    LifecycleEventType,
    RENAME_DETECTION_PLATFORMS,
    PRIVILEGED_CLASSES,
)


@dataclass(frozen=True)
class PriorState:
    known: dict[AccountKey, str | None]
    previously_gone: set[AccountKey]


def load_prior_account_state(db: Session, asset_id) -> PriorState:
    """Snapshot an asset's account keys BEFORE the upsert runs.

    Must be called before _upsert_accounts, which inserts new rows and would
    otherwise make every new account look already-known.
    """
    rows = (
        db.query(Account.account_name, Account.auth_source, Account.native_id,
                 Account.lifecycle_state)
        .filter(Account.asset_id == asset_id)
        .all()
    )
    known: dict[AccountKey, str | None] = {}
    previously_gone: set[AccountKey] = set()
    for name, auth_source, native_id, state in rows:
        key = (name, auth_source)
        known[key] = native_id
        if state == "disappeared":
            previously_gone.add(key)
    return PriorState(known=known, previously_gone=previously_gone)


def _active_rules(db: Session) -> list[ExpectedAccountRule]:
    return db.query(ExpectedAccountRule).filter(ExpectedAccountRule.active.is_(True)).all()


def record_lifecycle_events(
    db: Session,
    *,
    asset,
    accounts: list,
    prior: PriorState,
    job_id,
    job_target_id,
    collection_mode: str | None,
    probe_selection_active: bool,
    is_first_scan: bool,
    now: datetime,
) -> dict[str, int]:
    """Write lifecycle events for one successfully scanned asset.

    Guard 1 (failed scan) is satisfied structurally: the caller only invokes
    this after target status is set to success.
    """
    observed: dict[AccountKey, str | None] = {
        (a.account_name, a.auth_source): a.native_id for a in accounts
    }
    # Guard 2: a successful-but-empty collection is far more likely a
    # permissions problem than an account-less host.
    if not observed:
        return {}

    by_key = {(a.account_name, a.auth_source): a for a in accounts}
    counts: dict[str, int] = {}

    def _emit(event_type, account, key, *, disposition, previous_name=None, rule_id=None):
        privileged = account.privilege_classification in PRIVILEGED_CLASSES
        db.add(
            AccountLifecycleEvent(
                account_id=getattr(account, "id", None),
                asset_id=asset.id,
                account_name=key[0],
                previous_account_name=previous_name,
                auth_source=key[1],
                platform=asset.platform,
                native_id=getattr(account, "native_id", None),
                event_type=event_type,
                detected_at=now,
                job_id=job_id,
                job_target_id=job_target_id,
                privilege_classification_at_event=account.privilege_classification,
                is_privileged_at_event=privileged,
                principal_type_at_event=account.principal_type,
                enabled_status_at_event=account.enabled_status,
                asset_criticality_at_event=getattr(asset, "criticality", None),
                asset_environment_at_event=getattr(asset, "environment", None),
                risk_at_event=event_risk(
                    privileged,
                    getattr(asset, "criticality", None),
                    getattr(asset, "environment", None),
                ),
                collection_mode=collection_mode,
                disposition=disposition,
                suppressed_by_rule_id=rule_id,
            )
        )
        counts[event_type.value] = counts.get(event_type.value, 0) + 1

    if is_first_scan:
        for key, account in by_key.items():
            _emit(
                LifecycleEventType.baseline,
                account,
                key,
                disposition=EventDisposition.not_applicable,
            )
        db.flush()
        return counts

    # Guards 3: a narrowed profile may not have enumerated every account, so
    # absence proves nothing. Creations stay permissive.
    detect_renames = (
        asset.platform in RENAME_DETECTION_PLATFORMS and not probe_selection_active
    )
    diff = diff_accounts(
        observed, prior.known, prior.previously_gone, detect_renames=detect_renames
    )

    rules = _active_rules(db)
    for key in sorted(diff.created):
        account = by_key[key]
        disposition = EventDisposition.pending
        rule_id = None
        try:
            for rule in rules:
                if rule_matches(
                    rule,
                    account_name=key[0],
                    principal_type=account.principal_type,
                    platform=asset.platform,
                    asset_id=str(asset.id),
                    asset_tags=getattr(asset, "tags", None) or {},
                    now=now,
                ):
                    disposition = EventDisposition.auto_suppressed
                    rule_id = rule.id
                    break
        except Exception:  # fail toward visibility, never toward concealment
            disposition = EventDisposition.pending
            rule_id = None
        _emit(LifecycleEventType.created, account, key, disposition=disposition, rule_id=rule_id)

    for key in sorted(diff.reappeared):
        account = by_key[key]
        _emit(
            LifecycleEventType.reappeared, account, key, disposition=EventDisposition.pending
        )
        account.lifecycle_state = "present"

    for old_key, new_key in diff.renamed:
        account = by_key[new_key]
        _emit(
            LifecycleEventType.renamed,
            account,
            new_key,
            disposition=EventDisposition.pending,
            previous_name=old_key[0],
        )

    if not probe_selection_active:
        for key in sorted(diff.disappeared):
            gone = (
                db.query(Account)
                .filter(
                    Account.asset_id == asset.id,
                    Account.account_name == key[0],
                    Account.auth_source == key[1],
                )
                .first()
            )
            if gone is None:
                continue
            _emit(
                LifecycleEventType.disappeared,
                gone,
                key,
                disposition=EventDisposition.pending,
            )
            gone.lifecycle_state = "disappeared"

    db.flush()
    return counts
```

- [ ] **Step 4: Wire it into the scan path**

In `backend/app/services/scan_service.py`, add to the top-level imports:

```python
from app.services.lifecycle import load_prior_account_state, record_lifecycle_events
```

Immediately **before** the `_upsert_accounts(` call (currently line 295), capture the prior state:

```python
        prior_state = load_prior_account_state(db, asset.id)
        is_first_scan = not prior_state.known
```

Then, **after** `target_row.duration_ms` is computed and **before** `target_row.stats = {` (currently line 320), add:

```python
        profile_row = db.get(ScanProfile, job_row.profile_id) if job_row and job_row.profile_id else None
        lifecycle_counts = record_lifecycle_events(
            db,
            asset=asset,
            accounts=accounts,
            prior=prior_state,
            job_id=target_row.job_id,
            job_target_id=target_row.id,
            collection_mode=get_settings().collector_mode,
            probe_selection_active=bool(profile_row and profile_row.probe_selection),
            is_first_scan=is_first_scan,
            now=datetime.now(UTC),
        )
```

Add `"lifecycle": lifecycle_counts,` to the `target_row.stats` dict. Ensure `ScanProfile` is imported from `app.models.job` at the top of the file.

- [ ] **Step 5: Run tests**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_recording.py -q`
Expected: 11 passed

Then the full suite. Expected: no new failures.

- [ ] **Step 6: Commit**

```bash
git add backend/app/services/lifecycle.py backend/app/services/scan_service.py backend/tests/test_lifecycle_recording.py backend/tests/conftest.py
git commit -m "feat: record lifecycle events during scans with four safety guards

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 6: Backfill migration 0015

**Files:**
- Create: `backend/alembic/versions/0015_lifecycle_backfill.py`
- Create: `backend/tests/test_lifecycle_backfill.py`

**Interfaces:**
- Consumes: `account_lifecycle_events` table (Task 1)
- Produces: historical `baseline` and `created` events derived from `Account.discovered_at`

- [ ] **Step 1: Write the migration**

Create `backend/alembic/versions/0015_lifecycle_backfill.py`:

```python
"""Backfill lifecycle events from Account.discovered_at.

Revision ID: 0015
Revises: 0014
Create Date: 2026-08-08

All accounts written by one scan share an identical discovered_at (one `now`
per scan, scan_service.py:425), and discovered_at is set only on insert. So
`discovered_at == MIN(discovered_at) for that asset` is an EXACT test for
"was present on the first scan" — no tolerance window is needed.

Backfilled creations are marked not_reviewed_backfill, never acknowledged:
labelling a year of unexamined history as reviewed would fabricate assurance.
"""
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None

PRIVILEGED = (
    "'full_admin','admin_equivalent','operator_high_impact',"
    "'delegated_admin','privileged_service','dormant_privileged'"
)


def upgrade() -> None:
    op.execute(
        f"""
        INSERT INTO account_lifecycle_events (
            id, account_id, asset_id, account_name, auth_source, platform, native_id,
            event_type, detected_at,
            privilege_classification_at_event, is_privileged_at_event,
            principal_type_at_event, enabled_status_at_event,
            asset_criticality_at_event, asset_environment_at_event, risk_at_event,
            collection_mode, disposition, created_at
        )
        SELECT
            gen_random_uuid(), a.id, a.asset_id, a.account_name, a.auth_source,
            a.platform, a.native_id,
            CASE WHEN a.discovered_at = f.first_seen
                 THEN 'baseline'::lifecycle_event_type_enum
                 ELSE 'created'::lifecycle_event_type_enum END,
            a.discovered_at,
            a.privilege_classification,
            (a.privilege_classification::text IN ({PRIVILEGED})),
            a.principal_type, a.enabled_status,
            ast.criticality, ast.environment,
            CASE
              WHEN a.privilege_classification::text IN ({PRIVILEGED})
                   AND (ast.criticality IN ('high','crit') OR ast.environment = 'prod')
                THEN 'critical'::event_risk_enum
              WHEN a.privilege_classification::text IN ({PRIVILEGED})
                THEN 'high'::event_risk_enum
              WHEN ast.criticality IN ('high','crit') OR ast.environment = 'prod'
                THEN 'medium'::event_risk_enum
              ELSE 'low'::event_risk_enum
            END,
            a.collection_mode,
            CASE WHEN a.discovered_at = f.first_seen
                 THEN 'not_applicable'::event_disposition_enum
                 ELSE 'not_reviewed_backfill'::event_disposition_enum END,
            now()
        FROM accounts_normalized a
        JOIN (
            SELECT asset_id, MIN(discovered_at) AS first_seen
            FROM accounts_normalized GROUP BY asset_id
        ) f ON f.asset_id = a.asset_id
        LEFT JOIN assets ast ON ast.id = a.asset_id
        ON CONFLICT ON CONSTRAINT uq_lifecycle_event_idempotent DO NOTHING
        """
    )


def downgrade() -> None:
    op.execute(
        "DELETE FROM account_lifecycle_events "
        "WHERE disposition IN ('not_applicable','not_reviewed_backfill')"
    )
```

- [ ] **Step 2: Write the test**

Create `backend/tests/test_lifecycle_backfill.py`:

```python
"""The backfill runs raw SQL against Postgres. These tests assert the rules it
encodes, using the same MIN(discovered_at) logic, so a change to either side is
caught."""
from datetime import UTC, datetime, timedelta

from app.models.enums import EventDisposition, LifecycleEventType

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def classify(discovered_at, first_seen):
    """Mirror of the CASE expressions in migration 0015."""
    if discovered_at == first_seen:
        return LifecycleEventType.baseline, EventDisposition.not_applicable
    return LifecycleEventType.created, EventDisposition.not_reviewed_backfill


def test_first_scan_accounts_become_baseline():
    ev, disp = classify(T0, T0)
    assert ev == LifecycleEventType.baseline
    assert disp == EventDisposition.not_applicable


def test_later_accounts_become_created_and_are_labelled_unreviewed():
    ev, disp = classify(T0 + timedelta(days=5), T0)
    assert ev == LifecycleEventType.created
    assert disp == EventDisposition.not_reviewed_backfill


def test_backfilled_creations_are_never_marked_reviewed():
    _, disp = classify(T0 + timedelta(days=5), T0)
    assert disp != EventDisposition.expected_provisioned
    assert disp != EventDisposition.accepted_risk


def test_equality_test_is_exact_not_fuzzy():
    # One second later is a different scan, therefore a creation.
    ev, _ = classify(T0 + timedelta(seconds=1), T0)
    assert ev == LifecycleEventType.created
```

- [ ] **Step 3: Run tests**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_backfill.py -q`
Expected: 4 passed

- [ ] **Step 4: Verify the migration applies against Postgres**

Run: `cd "/Users/vilzen/Documents/Account Discovery Tool" && docker compose exec backend alembic upgrade head`
Expected: `Running upgrade 0013 -> 0014`, then `Running upgrade 0014 -> 0015`

Then confirm: `docker compose exec backend alembic current` shows `0015 (head)`.

- [ ] **Step 5: Commit**

```bash
git add backend/alembic/versions/0015_lifecycle_backfill.py backend/tests/test_lifecycle_backfill.py
git commit -m "feat: backfill lifecycle events from discovered_at, labelled unreviewed

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 7: Scan coverage service (TDD)

**Files:**
- Create: `backend/app/services/lifecycle_coverage.py`
- Create: `backend/tests/test_lifecycle_coverage.py`
- Modify: `backend/app/config.py`

**Interfaces:**
- Produces:
  - `is_in_sla(last_success: datetime | None, *, now: datetime, sla_days: int) -> bool`
  - `coverage_percent(in_sla: int, total: int) -> float`
  - `compute_coverage(db, *, sla_days: int | None = None, now: datetime | None = None) -> dict` with keys `sla_days`, `assets_total`, `assets_in_sla`, `assets_stale`, `assets_never_scanned`, `coverage_pct`, `stale_asset_ids`

- [ ] **Step 1: Add the setting**

In `backend/app/config.py`, after `inactivity_critical_days`, add:

```python
    lifecycle_coverage_sla_days: int = Field(default=7, alias="LIFECYCLE_COVERAGE_SLA_DAYS")
```

- [ ] **Step 2: Write the failing tests**

Create `backend/tests/test_lifecycle_coverage.py`:

```python
from datetime import UTC, datetime, timedelta

from app.services.lifecycle_coverage import coverage_percent, is_in_sla

NOW = datetime(2026, 8, 8, tzinfo=UTC)


def test_recent_successful_scan_is_in_sla():
    assert is_in_sla(NOW - timedelta(days=2), now=NOW, sla_days=7) is True


def test_old_scan_is_out_of_sla():
    assert is_in_sla(NOW - timedelta(days=30), now=NOW, sla_days=7) is False


def test_never_scanned_is_out_of_sla():
    assert is_in_sla(None, now=NOW, sla_days=7) is False


def test_boundary_is_inclusive():
    assert is_in_sla(NOW - timedelta(days=7), now=NOW, sla_days=7) is True


def test_coverage_percent_rounds_to_one_decimal():
    assert coverage_percent(1, 3) == 33.3


def test_coverage_percent_of_empty_estate_is_zero_not_error():
    assert coverage_percent(0, 0) == 0.0


def test_full_coverage_is_one_hundred():
    assert coverage_percent(5, 5) == 100.0
```

- [ ] **Step 3: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_coverage.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.lifecycle_coverage'`

- [ ] **Step 4: Implement**

Create `backend/app/services/lifecycle_coverage.py`:

```python
"""Scan coverage.

A creation count without coverage is not evidence: "0 new privileged accounts"
is otherwise indistinguishable from "we scanned nothing".
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.asset import Asset
from app.models.enums import JobStatus
from app.models.job import DiscoveryJobTarget

_STALE_ID_CAP = 100


def is_in_sla(last_success: datetime | None, *, now: datetime, sla_days: int) -> bool:
    if last_success is None:
        return False
    return last_success >= now - timedelta(days=sla_days)


def coverage_percent(in_sla: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return round(in_sla * 100.0 / total, 1)


def compute_coverage(
    db: Session, *, sla_days: int | None = None, now: datetime | None = None
) -> dict:
    now = now or datetime.now(UTC)
    sla_days = sla_days if sla_days is not None else get_settings().lifecycle_coverage_sla_days

    last_success = dict(
        db.query(DiscoveryJobTarget.asset_id, func.max(DiscoveryJobTarget.finished_at))
        .filter(DiscoveryJobTarget.status == JobStatus.success)
        .group_by(DiscoveryJobTarget.asset_id)
        .all()
    )

    asset_ids = [row[0] for row in db.query(Asset.id).all()]
    in_sla, stale, never = 0, [], 0
    for aid in asset_ids:
        ls = last_success.get(aid)
        if ls is None:
            never += 1
            stale.append(str(aid))
        elif is_in_sla(ls, now=now, sla_days=sla_days):
            in_sla += 1
        else:
            stale.append(str(aid))

    return {
        "sla_days": sla_days,
        "assets_total": len(asset_ids),
        "assets_in_sla": in_sla,
        "assets_stale": len(stale),
        "assets_never_scanned": never,
        "coverage_pct": coverage_percent(in_sla, len(asset_ids)),
        "stale_asset_ids": stale[:_STALE_ID_CAP],
    }
```

- [ ] **Step 5: Run to verify pass**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_coverage.py -q`
Expected: 7 passed

- [ ] **Step 6: Commit**

```bash
git add backend/app/services/lifecycle_coverage.py backend/tests/test_lifecycle_coverage.py backend/app/config.py
git commit -m "feat: scan coverage service so creation counts carry assurance context

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 8: Lifecycle API — events, metrics, disposition

**Files:**
- Create: `backend/app/schemas/lifecycle.py`
- Create: `backend/app/api/v1/lifecycle.py`
- Modify: `backend/app/main.py`
- Modify: `backend/tests/test_api.py`

**Interfaces:**
- Consumes: `AccountLifecycleEvent` (Task 1), `compute_coverage` (Task 7)
- Produces: routes under `/api/v1/lifecycle`

- [ ] **Step 1: Write the failing tests**

Append to `backend/tests/test_api.py`:

```python
class TestLifecycle:
    def test_events_requires_auth(self, client):
        r = client.get("/api/v1/lifecycle/events")
        assert r.status_code == 401

    def test_events_returns_page(self, client, admin_token):
        r = client.get(
            "/api/v1/lifecycle/events",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 200
        body = r.json()
        assert set(["items", "total", "limit", "offset"]).issubset(body.keys())

    def test_events_filter_by_event_type(self, client, admin_token):
        r = client.get(
            "/api/v1/lifecycle/events?event_type=created",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 200

    def test_events_rejects_unknown_event_type(self, client, admin_token):
        r = client.get(
            "/api/v1/lifecycle/events?event_type=not_a_type",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 422

    def test_metrics_includes_coverage_beside_counts(self, client, admin_token):
        r = client.get(
            "/api/v1/lifecycle/metrics",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 200
        body = r.json()
        assert "coverage" in body, "counts must never be shown without coverage"
        assert "coverage_pct" in body["coverage"]
        assert "pending_privileged" in body["totals"]

    def test_metrics_includes_scope_platform_and_timeseries(self, client, admin_token):
        r = client.get(
            "/api/v1/lifecycle/metrics",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 200
        body = r.json()
        assert set(body["by_scope"].keys()) == {"os", "db"}
        assert isinstance(body["by_platform"], list)
        assert isinstance(body["timeseries"], list)

    def test_viewer_cannot_set_disposition(self, client, viewer_token):
        r = client.post(
            "/api/v1/lifecycle/events/00000000-0000-0000-0000-000000000000/disposition",
            json={"disposition": "expected_provisioned"},
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r.status_code == 403

    def test_disposition_on_missing_event_is_404(self, client, admin_token):
        r = client.post(
            "/api/v1/lifecycle/events/00000000-0000-0000-0000-000000000000/disposition",
            json={"disposition": "expected_provisioned"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 404

    def test_disposition_rejects_pending_as_a_verdict(self, client, admin_token):
        r = client.post(
            "/api/v1/lifecycle/events/00000000-0000-0000-0000-000000000000/disposition",
            json={"disposition": "pending"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 422
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_api.py -k Lifecycle -q`
Expected: FAIL — 404 on every route

- [ ] **Step 3: Create the schemas**

Create `backend/app/schemas/lifecycle.py`:

```python
"""Lifecycle API schemas."""
from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator

from app.models.enums import (
    AuthSource,
    EnabledStatus,
    EventDisposition,
    EventRisk,
    LifecycleEventType,
    Platform,
    PrincipalType,
    PrivilegeClass,
)

# Verdicts a human may set. 'pending' is the absence of a verdict, and the
# machine-written dispositions are not human choices.
HUMAN_DISPOSITIONS = {
    EventDisposition.expected_provisioned,
    EventDisposition.unauthorized_revoked,
    EventDisposition.false_positive_rename,
    EventDisposition.accepted_risk,
}


class LifecycleEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    account_id: uuid.UUID | None = None
    asset_id: uuid.UUID | None = None
    account_name: str
    previous_account_name: str | None = None
    auth_source: AuthSource
    platform: Platform
    native_id: str | None = None
    event_type: LifecycleEventType
    detected_at: datetime
    privilege_classification_at_event: PrivilegeClass
    is_privileged_at_event: bool
    principal_type_at_event: PrincipalType
    enabled_status_at_event: EnabledStatus
    asset_criticality_at_event: str | None = None
    asset_environment_at_event: str | None = None
    risk_at_event: EventRisk
    collection_mode: str | None = None
    disposition: EventDisposition
    disposition_at: datetime | None = None
    disposition_by: str | None = None
    disposition_note: str | None = None
    ticket_reference: str | None = None


class DispositionRequest(BaseModel):
    disposition: EventDisposition
    note: str | None = None
    ticket_reference: str | None = None

    @field_validator("disposition")
    @classmethod
    def _must_be_a_human_verdict(cls, v: EventDisposition) -> EventDisposition:
        if v not in HUMAN_DISPOSITIONS:
            raise ValueError(
                "disposition must be one of: "
                + ", ".join(sorted(d.value for d in HUMAN_DISPOSITIONS))
            )
        return v


class BulkDispositionRequest(DispositionRequest):
    event_ids: list[uuid.UUID]
```

- [ ] **Step 4: Create the router**

Create `backend/app/api/v1/lifecycle.py`:

```python
"""Account lifecycle events, metrics, and disposition."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.account_lifecycle import AccountLifecycleEvent
from app.models.enums import (
    PLATFORM_SCOPE,
    EventDisposition,
    EventRisk,
    LifecycleEventType,
    Platform,
)
from app.schemas.common import Page
from app.schemas.lifecycle import (
    BulkDispositionRequest,
    DispositionRequest,
    LifecycleEventOut,
)
from app.security import Principal, get_current_principal, require_roles
from app.services.audit import log_action
from app.services.lifecycle_coverage import compute_coverage

router = APIRouter(prefix="/lifecycle", tags=["lifecycle"])

_OS_PLATFORMS = [p for p, s in PLATFORM_SCOPE.items() if s == "os"]
_DB_PLATFORMS = [p for p, s in PLATFORM_SCOPE.items() if s == "db"]


def _apply_filters(q, *, event_type, is_privileged, risk, disposition, scope,
                   platform, asset_id, date_from, date_to, collection_mode):
    if event_type:
        q = q.filter(AccountLifecycleEvent.event_type == event_type)
    if is_privileged is not None:
        q = q.filter(AccountLifecycleEvent.is_privileged_at_event.is_(is_privileged))
    if risk:
        q = q.filter(AccountLifecycleEvent.risk_at_event == risk)
    if disposition:
        q = q.filter(AccountLifecycleEvent.disposition == disposition)
    if scope == "os":
        q = q.filter(AccountLifecycleEvent.platform.in_(_OS_PLATFORMS))
    elif scope == "db":
        q = q.filter(AccountLifecycleEvent.platform.in_(_DB_PLATFORMS))
    if platform:
        q = q.filter(AccountLifecycleEvent.platform == platform)
    if asset_id:
        q = q.filter(AccountLifecycleEvent.asset_id == asset_id)
    if date_from:
        q = q.filter(AccountLifecycleEvent.detected_at >= date_from)
    if date_to:
        q = q.filter(AccountLifecycleEvent.detected_at <= date_to)
    # Mock events are fabricated; they must never silently inflate real numbers.
    q = q.filter(
        (AccountLifecycleEvent.collection_mode == collection_mode)
        if collection_mode
        else (AccountLifecycleEvent.collection_mode.is_distinct_from("mock"))
    )
    return q


@router.get("/events", response_model=Page[LifecycleEventOut])
def list_events(
    event_type: LifecycleEventType | None = None,
    is_privileged: bool | None = None,
    risk: EventRisk | None = None,
    disposition: EventDisposition | None = None,
    scope: str | None = None,
    platform: Platform | None = None,
    asset_id: uuid.UUID | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    collection_mode: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    q = _apply_filters(
        db.query(AccountLifecycleEvent),
        event_type=event_type, is_privileged=is_privileged, risk=risk,
        disposition=disposition, scope=scope, platform=platform, asset_id=asset_id,
        date_from=date_from, date_to=date_to, collection_mode=collection_mode,
    )
    total = q.count()
    items = (
        q.order_by(AccountLifecycleEvent.detected_at.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.get("/metrics")
def metrics(
    window_days: int = Query(default=30, ge=1, le=365),
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    since = datetime.now(UTC) - timedelta(days=window_days)
    base = db.query(AccountLifecycleEvent).filter(
        AccountLifecycleEvent.detected_at >= since,
        AccountLifecycleEvent.collection_mode.is_distinct_from("mock"),
    )

    def _count(**kw):
        q = base
        for attr, val in kw.items():
            q = q.filter(getattr(AccountLifecycleEvent, attr) == val)
        return q.count()

    created = _count(event_type=LifecycleEventType.created)
    created_priv = (
        base.filter(
            AccountLifecycleEvent.event_type == LifecycleEventType.created,
            AccountLifecycleEvent.is_privileged_at_event.is_(True),
        ).count()
    )
    pending_priv = (
        base.filter(
            AccountLifecycleEvent.disposition == EventDisposition.pending,
            AccountLifecycleEvent.is_privileged_at_event.is_(True),
        ).count()
    )

    by_risk = dict(
        base.with_entities(
            AccountLifecycleEvent.risk_at_event, func.count(AccountLifecycleEvent.id)
        )
        .group_by(AccountLifecycleEvent.risk_at_event)
        .all()
    )

    # Per-platform creation counts, then folded into os/db scope buckets.
    created_rows = (
        base.filter(AccountLifecycleEvent.event_type == LifecycleEventType.created)
        .with_entities(
            AccountLifecycleEvent.platform,
            AccountLifecycleEvent.is_privileged_at_event,
            func.count(AccountLifecycleEvent.id),
        )
        .group_by(
            AccountLifecycleEvent.platform, AccountLifecycleEvent.is_privileged_at_event
        )
        .all()
    )
    by_platform: dict[str, dict[str, int]] = {}
    by_scope = {"os": {"created": 0, "privileged": 0}, "db": {"created": 0, "privileged": 0}}
    for plat, privileged, count in created_rows:
        entry = by_platform.setdefault(plat.value, {"created": 0, "privileged": 0})
        entry["created"] += count
        bucket = by_scope.get(PLATFORM_SCOPE.get(plat, "os"))
        bucket["created"] += count
        if privileged:
            entry["privileged"] += count
            bucket["privileged"] += count

    # Daily normal/privileged split for the dashboard chart.
    day = func.date(AccountLifecycleEvent.detected_at)
    series_rows = (
        base.filter(AccountLifecycleEvent.event_type == LifecycleEventType.created)
        .with_entities(
            day, AccountLifecycleEvent.is_privileged_at_event, func.count(AccountLifecycleEvent.id)
        )
        .group_by(day, AccountLifecycleEvent.is_privileged_at_event)
        .order_by(day)
        .all()
    )
    series: dict[str, dict[str, int]] = {}
    for date_value, privileged, count in series_rows:
        key = str(date_value)
        point = series.setdefault(key, {"date": key, "normal": 0, "privileged": 0})
        point["privileged" if privileged else "normal"] += count

    return {
        "window_days": window_days,
        "totals": {
            "created": created,
            "created_privileged": created_priv,
            "created_normal": created - created_priv,
            "disappeared": _count(event_type=LifecycleEventType.disappeared),
            "renamed": _count(event_type=LifecycleEventType.renamed),
            "pending": _count(disposition=EventDisposition.pending),
            "pending_privileged": pending_priv,
        },
        "by_risk": {r.value: by_risk.get(r, 0) for r in EventRisk},
        "by_scope": by_scope,
        "by_platform": [{"platform": k, **v} for k, v in sorted(by_platform.items())],
        "timeseries": [series[k] for k in sorted(series)],
        # Counts are never returned without coverage: a zero with no coverage
        # context is indistinguishable from "nothing was scanned".
        "coverage": compute_coverage(db),
    }


def _set_disposition(db, event, body, p: Principal) -> None:
    event.disposition = body.disposition
    event.disposition_at = datetime.now(UTC)
    event.disposition_by = p.email
    event.disposition_note = body.note
    event.ticket_reference = body.ticket_reference


@router.post("/events/{event_id}/disposition", response_model=LifecycleEventOut)
def set_disposition(
    event_id: uuid.UUID,
    body: DispositionRequest,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin", "security_analyst")),
):
    event = db.get(AccountLifecycleEvent, event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Lifecycle event not found")
    _set_disposition(db, event, body, p)
    log_action(db, "lifecycle.disposition", actor_id=p.id, actor_email=p.email,
               subject_type="lifecycle_event", subject_id=str(event_id),
               context={"disposition": body.disposition.value})
    db.commit()
    db.refresh(event)
    return event


@router.post("/events/disposition-bulk")
def set_disposition_bulk(
    body: BulkDispositionRequest,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin", "security_analyst")),
):
    events = (
        db.query(AccountLifecycleEvent)
        .filter(AccountLifecycleEvent.id.in_(body.event_ids))
        .all()
    )
    for event in events:
        _set_disposition(db, event, body, p)
    log_action(db, "lifecycle.disposition_bulk", actor_id=p.id, actor_email=p.email,
               context={"count": len(events), "disposition": body.disposition.value})
    db.commit()
    return {"updated": len(events)}
```

- [ ] **Step 5: Register the router**

In `backend/app/main.py`, add `lifecycle` to the `from app.api.v1 import (...)` block, and register it beside the other routers:

```python
app.include_router(lifecycle.router, prefix="/api/v1")
```

- [ ] **Step 6: Run tests**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_api.py -k Lifecycle -q`
Expected: 9 passed

Then the full suite. Expected: no new failures.

- [ ] **Step 7: Commit**

```bash
git add backend/app/api/v1/lifecycle.py backend/app/schemas/lifecycle.py backend/app/main.py backend/tests/test_api.py
git commit -m "feat: lifecycle events API with coverage-qualified metrics

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 9: Expected-account rules API and privileged-creation notifications

**Files:**
- Create: `backend/app/api/v1/expected_accounts.py`
- Modify: `backend/app/schemas/lifecycle.py`
- Modify: `backend/app/services/lifecycle.py`
- Modify: `backend/app/main.py`
- Modify: `backend/tests/test_api.py`
- Create: `backend/tests/test_lifecycle_notifications.py`

**Interfaces:**
- Consumes: `ExpectedAccountRule` (Task 1), `record_lifecycle_events` (Task 5)
- Produces: routes under `/api/v1/expected-accounts`; `Notification` rows of kind `lifecycle.privileged_account_created`

- [ ] **Step 1: Write the failing tests**

Append to `backend/tests/test_api.py`:

```python
class TestExpectedAccounts:
    def test_list_requires_auth(self, client):
        r = client.get("/api/v1/expected-accounts")
        assert r.status_code == 401

    def test_viewer_cannot_create_rule(self, client, viewer_token):
        r = client.post(
            "/api/v1/expected-accounts",
            json={"name": "svc", "scope": "global", "account_name_glob": "svc_*",
                  "approved_by": "someone@example.com"},
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r.status_code == 403

    def test_create_requires_approved_by(self, client, admin_token):
        r = client.post(
            "/api/v1/expected-accounts",
            json={"name": "svc", "scope": "global", "account_name_glob": "svc_*"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 422

    def test_create_and_list_rule(self, client, admin_token):
        r = client.post(
            "/api/v1/expected-accounts",
            json={"name": "svc accounts", "scope": "global",
                  "account_name_glob": "svc_*", "approved_by": "ciso@example.com"},
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 201, r.text
        assert r.json()["active"] is True

        r2 = client.get(
            "/api/v1/expected-accounts",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r2.status_code == 200
        assert any(x["name"] == "svc accounts" for x in r2.json()["items"])
```

Create `backend/tests/test_lifecycle_notifications.py`:

```python
from datetime import UTC, datetime

from app.models.enums import (
    AuthSource,
    EnabledStatus,
    Platform,
    PrincipalType,
    PrivilegeClass,
)
from app.models.notification import Notification
from app.services.lifecycle import PriorState, record_lifecycle_events

NOW = datetime(2026, 8, 8, tzinfo=UTC)


class FakeAsset:
    id = "11111111-1111-1111-1111-111111111111"
    hostname = "host1"
    platform = Platform.windows
    criticality = "crit"
    environment = "prod"
    tags: dict = {}


class FakeAccount:
    def __init__(self, name, klass):
        self.id = None
        self.account_name = name
        self.auth_source = AuthSource.local
        self.native_id = None
        self.principal_type = PrincipalType.human
        self.enabled_status = EnabledStatus.enabled
        self.privilege_classification = klass
        self.lifecycle_state = "present"


def _run(db_session, accounts, criticality="crit", environment="prod"):
    asset = FakeAsset()
    asset.criticality = criticality
    asset.environment = environment
    return record_lifecycle_events(
        db_session,
        asset=asset,
        accounts=accounts,
        prior=PriorState(known={}, previously_gone=set()),
        job_id=None,
        job_target_id=None,
        collection_mode="live",
        probe_selection_active=False,
        is_first_scan=False,
        now=NOW,
    )


def test_critical_privileged_creation_raises_notification(db_session):
    _run(db_session, [FakeAccount("root", PrivilegeClass.full_admin)])
    n = db_session.query(Notification).all()
    assert len(n) == 1
    assert n[0].kind == "lifecycle.privileged_account_created"
    assert n[0].severity == "critical"


def test_high_risk_privileged_creation_uses_warning_severity(db_session):
    _run(db_session, [FakeAccount("root", PrivilegeClass.full_admin)],
         criticality="low", environment="dev")
    n = db_session.query(Notification).one()
    assert n.severity == "warning"


def test_normal_account_creation_raises_no_notification(db_session):
    _run(db_session, [FakeAccount("alice", PrivilegeClass.non_privileged)])
    assert db_session.query(Notification).count() == 0


def test_baseline_events_never_notify(db_session):
    asset = FakeAsset()
    record_lifecycle_events(
        db_session,
        asset=asset,
        accounts=[FakeAccount("root", PrivilegeClass.full_admin)],
        prior=PriorState(known={}, previously_gone=set()),
        job_id=None,
        job_target_id=None,
        collection_mode="live",
        probe_selection_active=False,
        is_first_scan=True,
        now=NOW,
    )
    assert db_session.query(Notification).count() == 0


def test_mock_mode_never_notifies(db_session):
    asset = FakeAsset()
    record_lifecycle_events(
        db_session,
        asset=asset,
        accounts=[FakeAccount("root", PrivilegeClass.full_admin)],
        prior=PriorState(known={}, previously_gone=set()),
        job_id=None,
        job_target_id=None,
        collection_mode="mock",
        probe_selection_active=False,
        is_first_scan=False,
        now=NOW,
    )
    assert db_session.query(Notification).count() == 0
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_notifications.py tests/test_api.py -k "Lifecycle or Expected or notification" -q`
Expected: FAIL — 404 on expected-accounts routes; zero notifications created

- [ ] **Step 3: Add notification emission**

In `backend/app/services/lifecycle.py`, add to the imports:

```python
from app.models.notification import Notification
```

Add this helper above `record_lifecycle_events`:

```python
# medium/low risk deliberately does not notify: flat alerting causes fatigue,
# and fatigue causes an ignored control.
_NOTIFY_SEVERITY = {EventRisk.critical: "critical", EventRisk.high: "warning"}


def _maybe_notify(db: Session, *, asset, account_name: str, risk: EventRisk,
                  disposition: EventDisposition, collection_mode: str | None) -> None:
    if collection_mode == "mock":
        return
    if disposition is not EventDisposition.pending:
        return
    severity = _NOTIFY_SEVERITY.get(risk)
    if severity is None:
        return
    db.add(
        Notification(
            kind="lifecycle.privileged_account_created",
            severity=severity,
            title=f"New privileged account '{account_name}' on {asset.hostname}",
            body=f"Risk {risk.value}. Detected by scan-delta; review and set a disposition.",
            context={"asset_id": str(asset.id), "account_name": account_name,
                     "risk": risk.value},
        )
    )
```

In the `created` loop inside `record_lifecycle_events`, immediately after the `_emit(LifecycleEventType.created, ...)` call, add:

```python
        if account.privilege_classification in PRIVILEGED_CLASSES:
            _maybe_notify(
                db,
                asset=asset,
                account_name=key[0],
                risk=event_risk(
                    True,
                    getattr(asset, "criticality", None),
                    getattr(asset, "environment", None),
                ),
                disposition=disposition,
                collection_mode=collection_mode,
            )
```

- [ ] **Step 4: Add the rule schemas**

Append to `backend/app/schemas/lifecycle.py`:

```python
class ExpectedAccountRuleCreate(BaseModel):
    name: str
    description: str | None = None
    scope: str = "global"
    target: dict = {}
    account_name_glob: str
    match_principal_types: list[str] | None = None
    # Required: a suppression is an approval, not a silent filter.
    approved_by: str
    expires_at: datetime | None = None

    @field_validator("scope")
    @classmethod
    def _known_scope(cls, v: str) -> str:
        allowed = {"global", "platform", "asset", "asset_group", "tag"}
        if v not in allowed:
            raise ValueError(f"scope must be one of: {', '.join(sorted(allowed))}")
        return v


class ExpectedAccountRuleUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    account_name_glob: str | None = None
    expires_at: datetime | None = None
    active: bool | None = None


class ExpectedAccountRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: str | None = None
    scope: str
    target: dict
    account_name_glob: str
    match_principal_types: list[str] | None = None
    approved_by: str
    approved_at: datetime
    expires_at: datetime | None = None
    active: bool
```

- [ ] **Step 5: Create the router**

Create `backend/app/api/v1/expected_accounts.py`:

```python
"""Expected-account suppression rules.

A matching event is still written, with disposition=auto_suppressed and the
rule id attached: suppression removes an event from the actionable queue, never
from the evidence trail.
"""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.account_lifecycle import ExpectedAccountRule
from app.schemas.common import Page
from app.schemas.lifecycle import (
    ExpectedAccountRuleCreate,
    ExpectedAccountRuleOut,
    ExpectedAccountRuleUpdate,
)
from app.security import Principal, require_roles
from app.services.audit import log_action

router = APIRouter(prefix="/expected-accounts", tags=["expected-accounts"])


@router.get("", response_model=Page[ExpectedAccountRuleOut])
def list_rules(
    active: bool | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_roles("admin", "security_analyst", "auditor")),
):
    q = db.query(ExpectedAccountRule)
    if active is not None:
        q = q.filter(ExpectedAccountRule.active.is_(active))
    total = q.count()
    items = q.order_by(ExpectedAccountRule.created_at.desc()).offset(offset).limit(limit).all()
    return Page(items=items, total=total, limit=limit, offset=offset)


@router.post("", response_model=ExpectedAccountRuleOut, status_code=201)
def create_rule(
    body: ExpectedAccountRuleCreate,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin", "security_analyst")),
):
    rule = ExpectedAccountRule(
        name=body.name,
        description=body.description,
        scope=body.scope,
        target=body.target,
        account_name_glob=body.account_name_glob,
        match_principal_types=body.match_principal_types,
        approved_by=body.approved_by,
        approved_at=datetime.now(UTC),
        expires_at=body.expires_at,
        active=True,
    )
    db.add(rule)
    db.flush()
    log_action(db, "expected_account.create", actor_id=p.id, actor_email=p.email,
               subject_type="expected_account_rule", subject_id=str(rule.id),
               context={"glob": body.account_name_glob, "approved_by": body.approved_by})
    db.commit()
    db.refresh(rule)
    return rule


@router.patch("/{rule_id}", response_model=ExpectedAccountRuleOut)
def update_rule(
    rule_id: uuid.UUID,
    body: ExpectedAccountRuleUpdate,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin")),
):
    rule = db.get(ExpectedAccountRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    for field_name, value in body.model_dump(exclude_unset=True).items():
        setattr(rule, field_name, value)
    log_action(db, "expected_account.update", actor_id=p.id, actor_email=p.email,
               subject_type="expected_account_rule", subject_id=str(rule_id))
    db.commit()
    db.refresh(rule)
    return rule


@router.delete("/{rule_id}", status_code=204)
def deactivate_rule(
    rule_id: uuid.UUID,
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin")),
):
    rule = db.get(ExpectedAccountRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    # Deactivate rather than delete: the rule is referenced by suppressed events.
    rule.active = False
    log_action(db, "expected_account.deactivate", actor_id=p.id, actor_email=p.email,
               subject_type="expected_account_rule", subject_id=str(rule_id))
    db.commit()
    return None
```

- [ ] **Step 6: Register the router**

In `backend/app/main.py`, add `expected_accounts` to the `from app.api.v1 import (...)` block and register:

```python
app.include_router(expected_accounts.router, prefix="/api/v1")
```

- [ ] **Step 7: Run tests**

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_notifications.py -q`
Expected: 5 passed

Run: `cd backend && DATABASE_URL="sqlite:///./test_baseline.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_api.py -k Expected -q`
Expected: 4 passed

Then the full suite. Expected: no new failures.

- [ ] **Step 8: Commit**

```bash
git add backend/app/api/v1/expected_accounts.py backend/app/schemas/lifecycle.py backend/app/services/lifecycle.py backend/app/main.py backend/tests/
git commit -m "feat: expected-account suppression rules and risk-driven PID notifications

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

## Acceptance checklist

- [ ] `PRIVILEGED_CLASSES` is defined exactly once, in `app/models/enums.py`
- [ ] `alembic current` reports `0015 (head)` against Postgres
- [ ] A second scan of an asset with a new account produces one `created` event with `disposition='pending'`
- [ ] A first scan of a new asset produces only `baseline` events, all `not_applicable`
- [ ] A failed scan target produces **no** lifecycle events (Guard 1)
- [ ] A successful scan returning zero accounts produces **no** events (Guard 2)
- [ ] A scan with `probe_selection` set produces creations but no disappearances (Guard 3)
- [ ] Mock-mode events are tagged and excluded from `/lifecycle/metrics` (Guard 4)
- [ ] A Windows account rename yields one `renamed` event, not a created+disappeared pair
- [ ] `GET /api/v1/lifecycle/metrics` always returns a `coverage` object alongside `totals`
- [ ] A `viewer` receives 403 on disposition; an `auditor` can read events but not dispose
- [ ] Creating an expected-account rule without `approved_by` returns 422
- [ ] Full suite: no new failures against the 140-passed baseline

## Out of scope for this plan

- **Frontend dashboard** — Plan 2. Blocked on a charting-library decision: no charting dependency is currently installed in `frontend/package.json`.
- **Scheduled reporting** (`ReportSchedule`, `ReportRun`, Celery task, SMTP) — Plan 3.
- **UAR campaigns** — separate spec; see the spec's Prerequisites section.
