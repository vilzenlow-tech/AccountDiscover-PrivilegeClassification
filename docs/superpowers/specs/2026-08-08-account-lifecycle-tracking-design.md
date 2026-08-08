# Account Lifecycle Tracking & Scheduled Reporting — Design

**Status:** Approved for planning
**Date:** 2026-08-08
**Scope:** Spec 1 of 2. User Access Review (UAR) campaigns are explicitly deferred to a
separate spec; this design defines the attach point for them.

---

## Goal

Detect when accounts are created (and disappear) on OS and database targets, classify each
event as **normal account** or **PID (Privileged ID)** at the moment of detection, surface it
on a dashboard, and deliver it as daily / monthly / custom scheduled reports.

## Terminology

| Term | Definition in this system |
|---|---|
| **PID** | Privileged ID. An account whose `privilege_classification` is in `PRIVILEGED_CLASSES`. |
| **Normal account** | Any account not in `PRIVILEGED_CLASSES`. |
| **Created** | An `(account_name, auth_source)` key observed on an asset that was never observed on that asset before. Strictly, *first observed by ADPCT* — see Limitations. |
| **Baseline** | An account present on an asset's first-ever successful scan. Recorded, never counted as a creation. |

---

## Confirmed decisions

| # | Decision | Rationale |
|---|---|---|
| 1 | PID = Privileged ID, reusing existing `PRIVILEGED_CLASSES` | No second classifier; dashboard can never disagree with the Accounts page |
| 2 | Detection by **scan-delta only** | No audit-log ingestion, no agent changes, works on all 14 platforms today |
| 3 | First scan of an asset = **baseline**, not creations | Prevents a day-one flood of false "created" events on onboarding |
| 4 | Append-only `AccountLifecycleEvent` table, backfilled from `discovered_at` | Immutable audit evidence + retroactive history on day one |
| 5 | Delivery = in-app notification + download; **email optional** | No SMTP exists today; in-app always works, email is opt-in per schedule |
| 6 | Report artifacts stored **gzipped in the DB** | Frozen bytes = reproducible audit evidence |
| 7 | New PID auto-raises a `Notification` | Makes it a push control, not a page someone must remember |
| 8 | Disappeared accounts shown alongside creations | Closes an existing data gap; offboarding evidence matters as much as onboarding |

---

## Architecture

Two modules, split by responsibility rather than by platform. OS vs DB is a **filter
dimension**, not duplicated code — one engine, two views.

### Module 1 — Account Lifecycle Detection

| File | Responsibility |
|---|---|
| `backend/app/models/account_lifecycle.py` | `AccountLifecycleEvent` model, `LifecycleEventType` enum |
| `backend/app/services/lifecycle.py` | Pure `diff_account_keys()` + thin DB wrapper `record_lifecycle_events()` |
| `backend/app/api/v1/lifecycle.py` | Event list/filter, acknowledge, metrics |
| `backend/alembic/versions/0013_*.py` | Table, enums, indexes, `Account.lifecycle_state`, backfill |
| `frontend/src/pages/lifecycle/` | Dashboard page |

### Module 2 — Scheduled Reporting

| File | Responsibility |
|---|---|
| `backend/app/models/report_schedule.py` | `ReportSchedule`, `ReportRun`, `ReportType` enum |
| `backend/app/services/reports.py` | Report generation, reusing `exports.py` row builders |
| `backend/app/api/v1/report_schedules.py` | Schedule CRUD, run-now, artifact download |
| `backend/app/services/scheduler.py` | *Extend* — due-schedule dispatcher |
| `backend/app/workers/tasks.py` | *Extend* — Celery task for report generation |
| `frontend/src/pages/reports/` | Schedule management UI |

### Design rules

1. **Pure core, thin DB shell.** `diff_account_keys()` has no DB or clock dependency and is
   unit-testable in milliseconds. Mirrors the existing `compute_activity_status` /
   `recompute_all_activity` split.
2. **Detection hooks the existing persist path.** The diff runs inside `_upsert_accounts`
   (`scan_service.py`) where the observed set is already in memory. No second collection pass,
   no new scan type. Cost: two indexed queries per asset per scan.
3. **Module 2 must not import Module 1 internals.** Reports read events through a service
   function so UAR can later consume the same function without touching report code.
4. **Consolidate `PRIVILEGED_CLASSES`.** It is currently defined in three places
   (`api/v1/accounts.py`, `api/v1/exports.py`, `services/activity.py`) with
   `sensitive_non_admin` inconsistently included. Move to `models/enums.py` as the single
   source of truth. A report that counts PIDs differently from the Accounts page destroys
   trust in both.

---

## Data model

### `LifecycleEventType`

```python
class LifecycleEventType(str, enum.Enum):
    baseline    = "baseline"      # asset's first scan — never counted as a creation
    created     = "created"
    disappeared = "disappeared"
    reappeared  = "reappeared"
```

### `AccountLifecycleEvent` (append-only, table `account_lifecycle_events`)

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `account_id` | FK → `accounts_normalized` **ON DELETE SET NULL** | Not CASCADE: an audit record must survive its subject |
| `asset_id` | FK → `assets` ON DELETE SET NULL | |
| `account_name` | String(255) | Denormalized — event is self-contained |
| `auth_source` | `auth_source_enum` | Denormalized |
| `platform` | `platform_enum`, indexed | Denormalized |
| `event_type` | `lifecycle_event_type_enum`, indexed | |
| `detected_at` | DateTime(tz), indexed | Scan time |
| `job_id` | FK → `discovery_jobs` ON DELETE SET NULL | Provenance |
| `job_target_id` | FK → `discovery_job_targets` ON DELETE SET NULL | Provenance |
| `privilege_classification_at_event` | `privilege_class_enum` | Snapshot for drill-down |
| `is_privileged_at_event` | Boolean, indexed | **Frozen PID verdict** |
| `principal_type_at_event` | `principal_type_enum` | Snapshot |
| `enabled_status_at_event` | `enabled_status_enum` | Snapshot |
| `collection_mode` | String(32) | `mock` \| `live` |
| `acknowledged` | Boolean, default False, indexed | |
| `acknowledged_at` | DateTime(tz), nullable | |
| `acknowledged_by` | String(255), nullable | |
| `acknowledgement_note` | Text, nullable | |
| `created_at` | DateTime(tz) | |

**Constraint:** `UNIQUE(account_id, event_type, detected_at)` — idempotency guard. A re-run of
the same scan produces the same `detected_at` and is rejected rather than duplicated.

#### Acknowledgement semantics

`baseline` events are always written with `acknowledged = True` and are **excluded from all
`unacknowledged` metrics**. They exist to explain why an account has no `created` event, not
to demand action. The same applies to backfilled events. Only `created`, `disappeared`, and
`reappeared` events recorded going forward enter the actionable queue.

**Composite index:** `(detected_at, event_type, is_privileged_at_event)` for dashboard
aggregates and report windows.

#### Why the frozen boolean

`is_privileged_at_event` is computed once at detection and never recomputed. An account
created as normal and escalated to admin three months later must still report as a *normal*
creation on its creation date. Recomputing would make privilege escalation invisible —
precisely the thing these reports exist to catch — and would make a Q2 report produce
different numbers when re-run in Q4. Frozen verdicts keep historical reports reproducible.

### New column on `Account`

| Column | Type | Notes |
|---|---|---|
| `lifecycle_state` | String(16), default `present`, indexed | `present` \| `disappeared` |

Serves two purposes: makes `previously_gone` a cheap indexed lookup instead of a correlated
subquery over the event log, and independently fixes a live gap — accounts are never deleted
anywhere in `app/`, so a removed account currently shows as existing and `enabled` forever.

### `ReportType`

```python
class ReportType(str, enum.Enum):
    account_lifecycle = "account_lifecycle"
```

Single value now; the enum exists so housekeeping and UAR reports can join without a schema
change. Report variants ("new PIDs only", "OS only", "disappeared accounts") are expressed
through `parameters`, not through new types.

### `ReportSchedule` (table `report_schedules`)

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `name` | String(128), unique | |
| `description` | String(512), nullable | |
| `report_type` | `report_type_enum` | |
| `cron` | String(64) | Interpreted at `SCHEDULE_TIMEZONE` (GMT+8) |
| `parameters` | JSONB | `{scope, event_types, only_privileged, window_days}` |
| `format` | String(8) | `csv` \| `xlsx` |
| `enabled` | Boolean, default True | |
| `email_recipients` | JSONB, nullable | Honoured only if SMTP configured |
| `last_run_at` | DateTime(tz), nullable | |
| `last_success_at` | DateTime(tz), nullable | **Anchor for gap-free windows** |
| `next_run_at` | DateTime(tz), nullable | |
| `created_by` | String(255), nullable | |
| `created_at` / `updated_at` | DateTime(tz) | |

### `ReportRun` (table `report_runs`)

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `schedule_id` | FK → `report_schedules` ON DELETE SET NULL | Null for ad-hoc runs |
| `report_type` | `report_type_enum` | |
| `parameters` | JSONB | Snapshot of parameters used |
| `window_start` / `window_end` | DateTime(tz) | Exact window covered |
| `status` | String(16) | `pending` \| `running` \| `success` \| `failed` |
| `started_at` / `finished_at` | DateTime(tz), nullable | |
| `row_count` | Integer, nullable | |
| `artifact_gzip` | LargeBinary, nullable | Gzipped CSV/XLSX bytes |
| `artifact_filename` | String(255), nullable | |
| `error_detail` | Text, nullable | Truncated to 1024 |
| `delivery_error` | Text, nullable | Email failure recorded separately from run status |
| `created_at` | DateTime(tz) | |

---

## Detection engine

### Pure core

```python
AccountKey = tuple[str, AuthSource]          # (account_name, auth_source) within one asset

@dataclass(frozen=True)
class LifecycleDiff:
    created: set[AccountKey]
    disappeared: set[AccountKey]
    reappeared: set[AccountKey]

def diff_account_keys(
    observed: set[AccountKey],
    known: set[AccountKey],
    previously_gone: set[AccountKey],
) -> LifecycleDiff:
    created     = observed - known
    reappeared  = observed & previously_gone
    disappeared = (known - observed) - previously_gone
    return LifecycleDiff(created, disappeared, reappeared)
```

### Guards

Creation detection is permissive; disappearance detection is strict. A missed disappearance
is a delay; a false disappearance is a fire drill that trains people to ignore the report.

| Guard | Rule | Failure it prevents |
|---|---|---|
| **1. Failed scan** | Only diff when job target status is `success` | A collector that throws after connecting marks every account on the host as deleted |
| **2. Empty result** | If `observed` is empty, record nothing and log a warning | A successful-but-empty collection is far more likely a permissions problem than an account-less host |
| **3. Narrowed profile** | If `ScanProfile.probe_selection` is non-null, record creations but **skip disappearance entirely**, noting the reason on the job target | A profile that disables user enumeration would make out-of-scope accounts look deleted |
| **4. Mock mode** | Events from `collector_mode == "mock"` are tagged and excluded from reports and dashboard by default | Fabricated mock accounts would manufacture fake creation events |

Guards 1–3 gate `disappeared` only. `created` and `baseline` are unaffected: a failure cannot
hallucinate an account that is not there.

### Baseline determination and backfill

All accounts written by a single scan share an identical `discovered_at` — one `now` is
computed per scan and reused (`scan_service.py:425`). `discovered_at` is set **only on insert**
and never overwritten, making it a reliable first-seen timestamp with existing production data.

Backfill in migration 0013, per asset:

- `MIN(discovered_at)` across that asset's accounts = the asset's first scan
- Accounts where `discovered_at == MIN(...)` → `baseline`
- Accounts where `discovered_at > MIN(...)` → `created`

The equality test is **exact**, not a tolerance window, because the timestamps are identical
by construction. Backfilled events set `is_privileged_at_event` from the account's *current*
classification — the only value available retroactively — and are marked
`acknowledged = True` so historical data does not appear as an actionable backlog.

---

## API

### Module 1

| Endpoint | Purpose | Roles |
|---|---|---|
| `GET /api/v1/lifecycle/events` | Paginated, filterable event list | any authenticated |
| `GET /api/v1/lifecycle/metrics` | Dashboard tiles + time series | any authenticated |
| `POST /api/v1/lifecycle/events/{id}/acknowledge` | Triage one event | admin, security_analyst |
| `POST /api/v1/lifecycle/events/acknowledge-bulk` | Bulk triage | admin, security_analyst |

Filters: `event_type`, `is_privileged`, `scope` (os/db), `platform`, `asset_id`,
`acknowledged`, `date_from`, `date_to`, `collection_mode`.

**Auditors get read but not acknowledge.** An auditor who can clear their own findings is not
an auditor.

### Module 2

| Endpoint | Purpose | Roles |
|---|---|---|
| `GET/POST /api/v1/report-schedules` | List / create | admin, security_analyst |
| `PATCH/DELETE /api/v1/report-schedules/{id}` | Update / delete | admin |
| `POST /api/v1/report-schedules/{id}/run` | Run now | admin, security_analyst |
| `GET /api/v1/report-schedules/{id}/runs` | Run history | admin, security_analyst, auditor |
| `GET /api/v1/report-runs/{id}/download` | Download artifact | admin, security_analyst, auditor |

### OS vs DB scope

Add to `models/enums.py`:

```python
PLATFORM_SCOPE: dict[Platform, str] = {
    Platform.rhel: "os",     Platform.centos: "os",  Platform.ubuntu: "os",
    Platform.sles: "os",     Platform.solaris: "os", Platform.aix: "os",
    Platform.hpux: "os",     Platform.windows: "os",
    Platform.mysql: "db",    Platform.mssql: "db",   Platform.mongodb: "db",
    Platform.oracle_db: "db", Platform.postgresql: "db", Platform.redis: "db",
}
```

### Metrics payload

```
{
  window_days,
  totals: {created, created_privileged, created_normal,
           disappeared, unacknowledged, unacknowledged_privileged},
  by_scope: {os: {...}, db: {...}},
  by_platform: [{platform, created, privileged}],
  timeseries: [{date, normal, privileged}]
}
```

---

## Dashboard

- **Main Dashboard:** two tiles — *New accounts (30d)* with PID sub-count, and
  *Unacknowledged PID creations*.
- **`/lifecycle` page:** stacked area chart of creations over time split normal vs PID; an
  OS / DB / All toggle; a filterable event table with acknowledge action; disappeared events
  shown alongside creations, filterable by event type.

**Hero metric is `unacknowledged_privileged`, not total creations.** Total creations rises
forever and carries no next action. "7 new privileged accounts nobody has looked at" is a
number with an action attached, and that difference decides whether the page is opened twice
or never again.

### Auto-notification

A `created` event with `is_privileged_at_event = True` raises a `Notification`
(`kind="lifecycle.privileged_account_created"`, `severity="warning"`), one per account.

---

## Scheduled reporting

### Window semantics

Reports cover **since the last successful run**, not a rolling window. If Tuesday's run fails
unnoticed, a rolling window silently drops Tuesday's creations from every subsequent report —
those accounts are never reported to anyone. `last_success_at` anchors each window;
`parameters.window_days` is used only for a schedule's first execution.

### Execution

A dispatcher job in `scheduler.py` (mirroring `process_due_schedules`) finds due schedules and
hands off to **Celery**, not the APScheduler thread — a 50k-row XLSX would otherwise block
every other scheduled job.

### Delivery chain

1. Generate → store gzipped artifact on `ReportRun`
2. Raise `Notification` (`kind="report.ready"`)
3. If `email_recipients` set **and** SMTP configured → send with attachment

**Email failure never fails the report.** The artifact exists and the in-app notification
fired; a dead SMTP host must not mark a successfully generated report as failed. The failure
is recorded in `delivery_error`.

SMTP is optional: host / port / username / TLS in settings, **password retrieved from the
existing credential vault — never in config files, env files, or source**. Email is disabled
unless an SMTP host is configured.

---

## Error handling

| Failure | Behaviour |
|---|---|
| Event recording throws | Scan still succeeds — inventory is the primary job. Error logged and a `Notification` raised so lost audit records are visible, never silent. |
| One schedule throws | Caught per-schedule; other schedules still run |
| Report generation fails | `ReportRun.status = failed` + `error_detail`; error notification |
| Email delivery fails | Run stays `success`; `delivery_error` populated |
| Backfill migration fails | Transactional rollback; table stays empty; forward detection unaffected |

---

## Testing

TDD throughout, following the established pattern.

| Area | Tests | Notes |
|---|---|---|
| `diff_account_keys` (pure) | ~10 | Every transition, empty sets, first scan |
| **The four guards** | 4 | Highest-value tests in the set — these are the paths that produce false "account deleted" alarms |
| Backfill | 3 | Baseline vs created split, exact-timestamp grouping, idempotency |
| API | ~6 | Filters, pagination, acknowledge, auditor RBAC denial |
| Reports | ~5 | Since-last-run window, gzip roundtrip, deterministic content |
| Scheduler | 3 | Due detection, isolation on failure |

---

## Limitations (documented, not defects)

- **"Created" means "first observed by ADPCT".** An account created *and* deleted between two
  scans is never seen. A renamed account appears as a disappearance plus a creation. Detection
  latency equals the scan interval. This is a detective control, not a real-time preventive
  one — the UI must say *first seen*, never imply the creation was witnessed.
- **No actor attribution.** Scan-delta cannot say *who* created an account. Answering "was this
  creation authorized?" requires correlating against change tickets manually, or a future
  audit-event ingestion module (Windows Event 4720, Linux auditd, Oracle unified audit,
  MSSQL audit).
- **Backfilled events carry today's classification**, not the classification at true creation
  time — that data does not exist retroactively. Only events recorded going forward have
  accurate frozen verdicts.
- **Disappearance detection is suppressed on narrowed scan profiles**, so environments that
  scan exclusively with `probe_selection` set will not receive disappearance events.

---

## Explicitly out of scope

- **User Access Review (UAR) campaigns** — reviewer assignment, per-account certify/revoke
  decisions, due dates, escalation, sign-off evidence. Deferred to its own spec. This design's
  attach point: a campaign scopes over `AccountLifecycleEvent` rows via the Module 1 service
  function, requiring no change to Module 2.
- **Real-time audit-event ingestion** — see Limitations.
- **Automated remediation** — disabling or deleting rogue accounts.
- **A new privileged/normal classifier** — PID reuses `PRIVILEGED_CLASSES`.

---

## Prerequisites for the deferred UAR spec

Before UAR can be designed, these must be confirmed — none exist in the codebase today:

1. An authoritative **reviewer mapping**: who certifies which accounts (line manager,
   system owner, application owner)?
2. **Account → owner attribution.** `Account.owner` is a free-text nullable string today,
   which is not a sufficient basis for routing certification decisions.
3. Required **campaign frequency** per account class and the governing standard
   (SOX / MAS TRM / ISO 27001 / PCI-DSS).
4. Whether revoke decisions must **trigger remediation** (ticket, webhook) or are
   evidence-only.
