# Account Lifecycle Tracking & Scheduled Reporting — Design

**Status:** Approved for planning
**Date:** 2026-08-08
**Scope:** Spec 1 of 2. User Access Review (UAR) campaigns are explicitly deferred to a
separate spec; this design defines the attach point for them.

---

## Goal

Detect when accounts are created (and disappear, and are renamed) on OS and database targets,
classify each event as **normal account** or **PID (Privileged ID)** at the moment of
detection, surface it on a dashboard, and deliver it as daily / monthly / custom scheduled
reports.

## Terminology

| Term | Definition in this system |
|---|---|
| **PID** | Privileged ID. An account whose `privilege_classification` is in `PRIVILEGED_CLASSES`. |
| **Normal account** | Any account not in `PRIVILEGED_CLASSES`. |
| **Created** | An `(account_name, auth_source)` key observed on an asset that was never observed on that asset before. Strictly, *first observed by ADPCT* — see Limitations. |
| **Baseline** | An account present on an asset's first-ever successful scan. Recorded, never counted as a creation, never actionable. |
| **Disposition** | The reviewer's verdict on an event. Not "was it looked at" but "what was decided". |
| **Coverage** | Proportion of assets with a successful scan inside the SLA window. Qualifies every "zero creations" claim. |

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
| 7 | New PID auto-raises a `Notification`, severity driven by risk | Push control, not a page someone must remember |
| 8 | Disappeared accounts shown alongside creations | Closes an existing data gap; offboarding evidence matters as much as onboarding |
| 9 | **Disposition enum, not an `acknowledged` boolean** | A bool only supports "% acknowledged" (clicking diligence). A disposition supports "% of privileged creations that were unauthorized" (control effectiveness) |
| 10 | **Backfilled events are `not_reviewed_backfill`**, never "approved" | Marking a year of unreviewed history as acknowledged manufactures false assurance |
| 11 | **Coverage metric shown beside every creation count** | "0 new PIDs" is otherwise indistinguishable from "we scanned nothing" |
| 12 | **`Account.native_id`** stores platform-native stable identifiers | Enables true rename detection instead of spurious delete+create pairs |
| 13 | **`risk_at_event`** from privilege × `Asset.criticality`/`environment` | Flat alerting causes fatigue; fatigue causes an ignored control |
| 14 | **Expected-account rules** modelled on `PrivilegeException` | Provisioning pipelines create legitimate accounts forever; suppression must be approved, attributed, and expiring |

---

## Architecture

Two modules, split by responsibility rather than by platform. OS vs DB is a **filter
dimension**, not duplicated code — one engine, two views.

### Module 1 — Account Lifecycle Detection

| File | Responsibility |
|---|---|
| `backend/app/models/account_lifecycle.py` | `AccountLifecycleEvent`, `ExpectedAccountRule`, enums |
| `backend/app/services/lifecycle.py` | Pure `diff_accounts()`, `event_risk()`, `rule_matches()` + thin DB wrapper |
| `backend/app/services/lifecycle_coverage.py` | Scan-coverage computation |
| `backend/app/api/v1/lifecycle.py` | Event list/filter, disposition, metrics |
| `backend/app/api/v1/expected_accounts.py` | Expected-account rule CRUD |
| `backend/alembic/versions/0013_*.py` | Tables, enums, indexes, `Account.native_id`, `Account.lifecycle_state`, backfill |
| `frontend/src/pages/lifecycle/` | Dashboard page |

### Module 2 — Scheduled Reporting

| File | Responsibility |
|---|---|
| `backend/app/models/report_schedule.py` | `ReportSchedule`, `ReportRun`, `ReportType` |
| `backend/app/services/reports.py` | Report generation, reusing `exports.py` row builders |
| `backend/app/api/v1/report_schedules.py` | Schedule CRUD, run-now, artifact download |
| `backend/app/services/scheduler.py` | *Extend* — due-schedule dispatcher |
| `backend/app/workers/tasks.py` | *Extend* — Celery task for report generation |
| `frontend/src/pages/reports/` | Schedule management UI |

### Design rules

1. **Pure core, thin DB shell.** `diff_accounts()`, `event_risk()`, and `rule_matches()` have
   no DB or clock dependency and are unit-testable in milliseconds. Mirrors the existing
   `compute_activity_status` / `recompute_all_activity` split.
2. **Detection hooks the existing persist path.** The diff runs inside `_upsert_accounts`
   (`scan_service.py`) where the observed set is already in memory. No second collection pass,
   no new scan type.
3. **Module 2 must not import Module 1 internals.** Reports read events through a service
   function so UAR can later consume the same function without touching report code.
4. **Consolidate `PRIVILEGED_CLASSES`.** Currently defined in three places
   (`api/v1/accounts.py`, `api/v1/exports.py`, `services/activity.py`) with
   `sensitive_non_admin` inconsistently included. Move to `models/enums.py` as the single
   source of truth. A report that counts PIDs differently from the Accounts page destroys
   trust in both.
5. **Suppression never means "not recorded".** A suppressed event is written to the audit log
   with `disposition = auto_suppressed` and the matching rule id. It leaves the actionable
   queue; it never leaves the evidence trail.

---

## Data model

### Enums

```python
class LifecycleEventType(str, enum.Enum):
    baseline    = "baseline"      # asset's first scan — never counted as a creation
    created     = "created"
    disappeared = "disappeared"
    reappeared  = "reappeared"
    renamed     = "renamed"       # same native_id, different account_name

class EventDisposition(str, enum.Enum):
    pending               = "pending"                # the actionable queue
    not_applicable        = "not_applicable"         # baseline events
    not_reviewed_backfill = "not_reviewed_backfill"  # pre-existing history, honestly labelled
    auto_suppressed       = "auto_suppressed"        # matched an approved ExpectedAccountRule
    expected_provisioned  = "expected_provisioned"   # human verdict
    unauthorized_revoked  = "unauthorized_revoked"   # human verdict
    false_positive_rename = "false_positive_rename"  # human verdict
    accepted_risk         = "accepted_risk"          # human verdict

class EventRisk(str, enum.Enum):
    critical = "critical"
    high     = "high"
    medium   = "medium"
    low      = "low"
```

There is **no `acknowledged` boolean.** `disposition` is the single source of truth; the
actionable queue is `disposition = 'pending'`. Two columns encoding the same fact would
inevitably disagree.

### `AccountLifecycleEvent` (append-only, table `account_lifecycle_events`)

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `account_id` | FK → `accounts_normalized` **ON DELETE SET NULL** | Not CASCADE: an audit record must survive its subject |
| `asset_id` | FK → `assets` ON DELETE SET NULL | |
| `account_name` | String(255) | Denormalized — event is self-contained |
| `previous_account_name` | String(255), nullable | Populated on `renamed` |
| `auth_source` | `auth_source_enum` | Denormalized |
| `platform` | `platform_enum`, indexed | Denormalized |
| `native_id` | String(255), nullable | SID / USER_ID / principal_id at event time |
| `event_type` | `lifecycle_event_type_enum`, indexed | |
| `detected_at` | DateTime(tz), indexed | Scan time |
| `job_id` | FK → `discovery_jobs` ON DELETE SET NULL | Provenance |
| `job_target_id` | FK → `discovery_job_targets` ON DELETE SET NULL | Provenance |
| `privilege_classification_at_event` | `privilege_class_enum` | Snapshot for drill-down |
| `is_privileged_at_event` | Boolean, indexed | **Frozen PID verdict** |
| `principal_type_at_event` | `principal_type_enum` | Snapshot |
| `enabled_status_at_event` | `enabled_status_enum` | Snapshot |
| `asset_criticality_at_event` | String(16), nullable | Snapshot |
| `asset_environment_at_event` | String(32), nullable | Snapshot |
| `risk_at_event` | `event_risk_enum`, indexed | Frozen, derived at detection |
| `collection_mode` | String(32) | `mock` \| `live` |
| `disposition` | `event_disposition_enum`, indexed, default `pending` | |
| `disposition_at` | DateTime(tz), nullable | |
| `disposition_by` | String(255), nullable | |
| `disposition_note` | Text, nullable | |
| `ticket_reference` | String(128), nullable | Change/incident ticket |
| `suppressed_by_rule_id` | FK → `expected_account_rules` ON DELETE SET NULL | Set when auto-suppressed |
| `created_at` | DateTime(tz) | |

**Constraint:** `UNIQUE(account_id, event_type, detected_at)` — idempotency guard. A re-run of
the same scan produces the same `detected_at` and is rejected rather than duplicated. Note the
documented NULL hole in Limitations.

**Composite index:** `(detected_at, event_type, is_privileged_at_event, disposition)` for
dashboard aggregates and report windows.

#### Why the frozen fields

`is_privileged_at_event` and `risk_at_event` are computed once at detection and never
recomputed. An account created as normal and escalated to admin three months later must still
report as a *normal* creation on its creation date. Recomputing would make privilege
escalation invisible — precisely the thing these reports exist to catch — and would make a Q2
report produce different numbers when re-run in Q4. Frozen verdicts keep historical reports
reproducible.

Asset criticality and environment are snapshotted for the same reason: a dev box promoted to
production later must not retroactively raise the severity of a year-old event.

#### Disposition semantics

| Event / origin | Disposition written | In actionable queue? |
|---|---|---|
| `baseline` | `not_applicable` | No — explains absence of a `created` event, demands nothing |
| Backfilled from `discovered_at` | `not_reviewed_backfill` | No — but **visibly distinct from reviewed** |
| Matched an active `ExpectedAccountRule` | `auto_suppressed` + rule id | No — recorded, attributed, expiring |
| Everything else | `pending` | **Yes** |

`not_reviewed_backfill` exists because writing "acknowledged" across a year of unexamined
history would fabricate assurance. If an unauthorized privileged account was created three
months before this feature shipped, that fact must remain visible and honestly labelled.

### New columns on `Account`

| Column | Type | Notes |
|---|---|---|
| `lifecycle_state` | String(16), default `present`, indexed | `present` \| `disappeared` |
| `native_id` | String(255), nullable, indexed | Platform-native stable identifier |

`lifecycle_state` makes `previously_gone` a cheap indexed lookup instead of a correlated
subquery, and independently fixes a live gap — accounts are never deleted anywhere in `app/`,
so a removed account currently shows as existing and `enabled` forever.

`native_id` sources, populated by extending existing collectors:

| Platform | Source | Immutable? |
|---|---|---|
| Windows | SID (already collected, currently discarded into `evidence_summary`) | **Yes** — never reused |
| Oracle | `DBA_USERS.USER_ID` | Yes |
| MSSQL | `sys.server_principals.sid` | Yes |
| PostgreSQL | `pg_authid.oid` | Practically, though OIDs can wrap |
| Unix/Linux | UID | **No** — reused after account deletion |
| MySQL / MongoDB | none available | — |

### `ExpectedAccountRule` (table `expected_account_rules`)

Modelled directly on the existing `PrivilegeException`.

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `name` | String(255) | |
| `description` | Text, nullable | |
| `scope` | String(32) | `global` \| `platform` \| `asset` \| `asset_group` \| `tag` |
| `target` | JSONB | Scope-dependent selector |
| `account_name_glob` | String(255) | **Glob, not regex** |
| `match_principal_types` | JSONB, nullable | Optional narrowing |
| `approved_by` | String(255) | Required — suppression is an approval, not a filter |
| `approved_at` | DateTime(tz) | Required |
| `expires_at` | DateTime(tz), nullable | Null = no expiry, discouraged in UI |
| `active` | Boolean, default True | |
| `created_at` / `updated_at` | DateTime(tz) | |

**Glob, not regex** — user-supplied regex against every account name on every scan is a ReDoS
vector. `fnmatch` semantics are sufficient for `svc_*`, `app-*-prod`, and cannot be weaponised.

Rules are evaluated **only** against `created` events. A rule never suppresses a
`disappeared`, `renamed`, or `reappeared` event.

### `ReportType`

```python
class ReportType(str, enum.Enum):
    account_lifecycle = "account_lifecycle"
```

Single value now; the enum exists so housekeeping and UAR reports can join without a schema
change. Report variants ("new PIDs only", "OS only", "disappeared accounts") are expressed
through `parameters`, not new types.

### `ReportSchedule` (table `report_schedules`)

| Column | Type | Notes |
|---|---|---|
| `id` | UUID PK | |
| `name` | String(128), unique | |
| `description` | String(512), nullable | |
| `report_type` | `report_type_enum` | |
| `cron` | String(64) | Interpreted at `SCHEDULE_TIMEZONE` (GMT+8) |
| `parameters` | JSONB | `{scope, event_types, only_privileged, min_risk, window_days}` |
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
| `coverage_snapshot` | JSONB, nullable | **Coverage at generation time, embedded in the report** |
| `artifact_gzip` | LargeBinary, nullable | Gzipped CSV/XLSX bytes |
| `artifact_filename` | String(255), nullable | |
| `error_detail` | Text, nullable | Truncated to 1024 |
| `delivery_error` | Text, nullable | Email failure recorded separately from run status |
| `created_at` | DateTime(tz) | |

`coverage_snapshot` is embedded so a report that says "3 new privileged accounts" also states
how much of the estate it could actually see. A count without coverage is not evidence.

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
    renamed: list[tuple[AccountKey, AccountKey]]   # (old_key, new_key)

def diff_accounts(
    observed: dict[AccountKey, str | None],       # key -> native_id
    known: dict[AccountKey, str | None],
    previously_gone: set[AccountKey],
    *,
    detect_renames: bool = False,
) -> LifecycleDiff:
    created     = set(observed) - set(known)
    disappeared = (set(known) - set(observed)) - previously_gone
    reappeared  = set(observed) & previously_gone
    renamed: list[tuple[AccountKey, AccountKey]] = []

    if detect_renames:
        gone_by_nid = {known[k]: k for k in disappeared if known.get(k)}
        for new_key in sorted(created):
            nid = observed.get(new_key)
            if nid and nid in gone_by_nid:
                old_key = gone_by_nid.pop(nid)
                renamed.append((old_key, new_key))
                created.discard(new_key)
                disappeared.discard(old_key)

    return LifecycleDiff(created, disappeared, reappeared, renamed)
```

A rename consumes exactly one `created` and one `disappeared`, replacing a misleading pair
with one accurate event.

### Rename detection is platform-gated

```python
RENAME_DETECTION_PLATFORMS: set[Platform] = {Platform.windows}
```

Enabled only where the identifier is **guaranteed immutable and never reused**. Windows SIDs
qualify. Unix UIDs explicitly do not — a UID is reused when a new account is created after a
deletion, so UID-based rename detection would merge two genuinely different accounts into one
event and destroy the audit trail. `native_id` is still stored for every platform that exposes
one, as evidence; the set can widen later per platform on its own merits.

### Risk ranking

```python
def event_risk(
    is_privileged: bool,
    criticality: str | None,
    environment: str | None,
) -> EventRisk:
    high_value = (criticality in {"high", "crit"}) or (environment == "prod")
    if is_privileged and high_value:  return EventRisk.critical
    if is_privileged:                 return EventRisk.high
    if high_value:                    return EventRisk.medium
    return EventRisk.low
```

Pure, no DB. Drives notification severity and the report `min_risk` filter. Assets with no
criticality or environment set fall to the non-high-value branch — documented in Limitations,
because unclassified assets under-report risk.

### Guards

Creation detection is permissive; disappearance detection is strict. A missed disappearance
is a delay; a false disappearance is a fire drill that trains people to ignore the report.

| Guard | Rule | Failure it prevents |
|---|---|---|
| **1. Failed scan** | Only diff when job target status is `success` | A collector that throws after connecting marks every account on the host as deleted |
| **2. Empty result** | If `observed` is empty, record nothing and log a warning | A successful-but-empty collection is far more likely a permissions problem than an account-less host |
| **3. Narrowed profile** | If `ScanProfile.probe_selection` is non-null, record creations but **skip disappearance and rename detection**, noting the reason on the job target | A profile that disables user enumeration would make out-of-scope accounts look deleted |
| **4. Mock mode** | Events from `collector_mode == "mock"` are tagged and excluded from reports, metrics, and notifications by default | Fabricated mock accounts would manufacture fake creation events |

Guards 1–3 gate `disappeared` and `renamed` only. `created` and `baseline` are unaffected: a
failure cannot hallucinate an account that is not there.

### Baseline determination and backfill

All accounts written by a single scan share an identical `discovered_at` — one `now` is
computed per scan and reused (`scan_service.py:425`). `discovered_at` is set **only on insert**
and never overwritten, making it a reliable first-seen timestamp with existing production data.

Backfill in migration 0013, per asset:

- `MIN(discovered_at)` across that asset's accounts = the asset's first scan
- Accounts where `discovered_at == MIN(...)` → `baseline`, disposition `not_applicable`
- Accounts where `discovered_at > MIN(...)` → `created`, disposition `not_reviewed_backfill`

The equality test is **exact**, not a tolerance window, because the timestamps are identical
by construction. Backfilled events set `is_privileged_at_event` and `risk_at_event` from the
account's *current* classification — the only value available retroactively, and flagged as
such in Limitations.

---

## Scan coverage

`lifecycle_coverage.py` computes, for a given SLA window:

```
{
  sla_days,                      # settings.lifecycle_coverage_sla_days, default 7
  assets_total,
  assets_in_sla,
  assets_stale,                  # no successful scan within sla_days
  assets_never_scanned,
  coverage_pct,
  stale_asset_ids               # capped list for drill-down
}
```

An asset is *in SLA* if it has at least one `DiscoveryJobTarget` with status `success` and
`finished_at >= now - sla_days`. The default of 7 days suits daily/weekly reporting and should
be tuned to actual scan cadence; a monthly-scan estate should raise it rather than live with a
permanently red tile.

---

## API

### Module 1

| Endpoint | Purpose | Roles |
|---|---|---|
| `GET /api/v1/lifecycle/events` | Paginated, filterable event list | any authenticated |
| `GET /api/v1/lifecycle/metrics` | Dashboard tiles, time series, coverage | any authenticated |
| `POST /api/v1/lifecycle/events/{id}/disposition` | Set verdict + note + ticket | admin, security_analyst |
| `POST /api/v1/lifecycle/events/disposition-bulk` | Bulk verdict | admin, security_analyst |
| `GET/POST /api/v1/expected-accounts` | List / create suppression rules | admin, security_analyst |
| `PATCH/DELETE /api/v1/expected-accounts/{id}` | Update / deactivate | admin |

Event filters: `event_type`, `is_privileged`, `risk`, `disposition`, `scope` (os/db),
`platform`, `asset_id`, `date_from`, `date_to`, `collection_mode`.

**Auditors get read but not disposition.** An auditor who can clear their own findings is not
an auditor. Creating a suppression rule requires `approved_by`, so it is deliberately not
available to read-only roles.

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
    Platform.rhel: "os",      Platform.centos: "os",     Platform.ubuntu: "os",
    Platform.sles: "os",      Platform.solaris: "os",    Platform.aix: "os",
    Platform.hpux: "os",      Platform.windows: "os",
    Platform.mysql: "db",     Platform.mssql: "db",      Platform.mongodb: "db",
    Platform.oracle_db: "db", Platform.postgresql: "db", Platform.redis: "db",
}
```

### Metrics payload

```
{
  window_days,
  totals: {created, created_privileged, created_normal,
           disappeared, renamed, pending, pending_privileged},
  by_risk: {critical, high, medium, low},
  by_scope: {os: {...}, db: {...}},
  by_platform: [{platform, created, privileged}],
  timeseries: [{date, normal, privileged}],
  coverage: {sla_days, assets_total, assets_in_sla, assets_stale,
             assets_never_scanned, coverage_pct}
}
```

---

## Dashboard

- **Main Dashboard:** two tiles — *New accounts (30d)* with PID sub-count, and
  *Pending PID creations* with the coverage figure rendered **inside the same tile**.
- **`/lifecycle` page:** stacked area chart of creations over time split normal vs PID; an
  OS / DB / All toggle; a filterable event table with disposition actions; disappeared and
  renamed events shown alongside creations; a coverage banner when `assets_stale > 0`.

**Hero metric is `pending_privileged`, qualified by coverage.** Total creations rises forever
and carries no next action. "7 new privileged accounts nobody has looked at" has an action
attached — and it must never be shown without stating how much of the estate was actually
scanned. A green zero beside "12 assets not scanned in 30 days" tells the truth; a green zero
alone is worse than showing nothing, because someone will report it upward as assurance.

### Auto-notification

A `created` event with `is_privileged_at_event = True` and `disposition = pending` raises a
`Notification` (`kind="lifecycle.privileged_account_created"`), one per account, with severity
mapped from `risk_at_event`:

| `risk_at_event` | Notification severity |
|---|---|
| `critical` | `critical` |
| `high` | `warning` |
| `medium` / `low` | no notification — dashboard and report only |

Auto-suppressed events never notify.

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

1. Generate → store gzipped artifact + `coverage_snapshot` on `ReportRun`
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
| Expected-account rule evaluation throws | Event written with `disposition = pending` (fail toward visibility, never toward suppression) |
| One schedule throws | Caught per-schedule; other schedules still run |
| Report generation fails | `ReportRun.status = failed` + `error_detail`; error notification |
| Email delivery fails | Run stays `success`; `delivery_error` populated |
| Backfill migration fails | Transactional rollback; table stays empty; forward detection unaffected |

Suppression failing open toward `pending` is deliberate: a bug in rule matching must produce
extra review work, never silent concealment.

---

## Testing

TDD throughout, following the established pattern.

| Area | Tests | Notes |
|---|---|---|
| `diff_accounts` (pure) | ~12 | Every transition, empty sets, first scan, rename consuming a created+disappeared pair |
| **The four guards** | 4 | Highest-value tests in the set — these produce false "account deleted" alarms |
| `event_risk` (pure) | 5 | Each branch, plus null criticality/environment |
| `rule_matches` (pure) | 6 | Glob semantics, scope targeting, expiry, inactive, principal-type narrowing, no-regex assertion |
| Rename gating | 3 | Windows enabled, Unix UID explicitly not, narrowed profile skips |
| Backfill | 4 | Baseline vs created split, exact-timestamp grouping, disposition values, idempotency |
| Coverage | 3 | In-SLA, stale, never-scanned |
| API | ~8 | Filters, pagination, disposition, bulk, auditor RBAC denial, suppression-rule approval required |
| Reports | ~6 | Since-last-run window, gzip roundtrip, deterministic content, coverage snapshot embedded |
| Scheduler | 3 | Due detection, isolation on failure |

---

## Limitations (documented, not defects)

- **"Created" means "first observed by ADPCT".** An account created *and* deleted between two
  scans is never seen. Detection latency equals the scan interval. This is a detective control,
  not a real-time preventive one — the UI must say *first seen*, never imply the creation was
  witnessed.
- **No actor attribution.** Scan-delta cannot say *who* created an account. Answering "was this
  creation authorized?" requires correlating against change tickets manually (hence
  `ticket_reference`), or a future audit-event ingestion module (Windows Event 4720, Linux
  auditd, Oracle unified audit, MSSQL audit).
- **Rename detection is Windows-only initially.** Unix UIDs are reused after deletion, so
  UID-based matching could merge two different accounts into one event. Platforms are added to
  `RENAME_DETECTION_PLATFORMS` only on proof of identifier immutability.
- **Backfilled events carry today's classification and risk**, not the values at true creation
  time — that data does not exist retroactively. Labelled `not_reviewed_backfill` so they are
  never mistaken for reviewed history.
- **Assets with no `criticality` or `environment` under-report risk**, falling to the
  non-high-value branch of `event_risk`. Asset classification hygiene is a prerequisite for
  trustworthy severity.
- **Disappearance and rename detection are suppressed on narrowed scan profiles**, so estates
  that scan exclusively with `probe_selection` set will not receive those events.
- **`reappeared` is not counted as a creation** in report totals; it is reported as its own
  event type. A rebuilt server returning known accounts should not inflate creation counts.
- **Unique-constraint NULL hole.** `account_id` is nullable (`SET NULL`), and Postgres does not
  treat NULLs as conflicting in unique constraints. Harmless while accounts are never deleted;
  revisit if account deletion is ever introduced.
- **No retention policy.** The event table grows without bound. Audit retention is typically
  1–7 years depending on regulation; a pruning job is deliberately out of scope here and should
  be sized once real event volumes are observed.
- **Scan cadence versus report cadence is not validated.** Weekly scans with a daily report
  produce six empty reports per week. The UI should warn on the mismatch; enforcement is out of
  scope.

---

## Explicitly out of scope

- **User Access Review (UAR) campaigns** — reviewer assignment, per-account certify/revoke
  decisions, due dates, escalation, sign-off evidence. Deferred to its own spec. Attach point:
  a campaign scopes over `AccountLifecycleEvent` rows via the Module 1 service function,
  requiring no change to Module 2.
- **Real-time audit-event ingestion** — see Limitations.
- **Automated remediation** — disabling or deleting rogue accounts.
- **A new privileged/normal classifier** — PID reuses `PRIVILEGED_CLASSES`.
- **Event retention/pruning** — see Limitations.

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
