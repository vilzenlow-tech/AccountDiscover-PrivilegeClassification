# Account Lifecycle Tracking — Session Summary & Plan Map

**Date:** 2026-08-08
**Status:** Design approved, all plans written, **no code written yet**
**Artifacts:** 1 spec, 3 implementation plans, 22 tasks total

---

## 1. What was asked

> "I want to have 2 new modules, it able to track whenever account is created in OS and DB.
> There are dashboard that can be track account creations. Within the dashboard, It will display
> where is normal account or PID."
>
> Follow-up on the module split:
> "1 detect new account creation, 2nd, able to generate the report, including User Access Review
> to be review periodically. Report can be schedule in daily, monthly or custom basis."

### The two modules, as confirmed

| Module | Purpose |
|---|---|
| **Module 1 — Detection** | Detect when accounts are created on OS and DB targets; show them on a dashboard classified as **normal account** or **PID** |
| **Module 2 — Reporting** | Generate those findings as reports, schedulable daily / monthly / custom, including periodic **User Access Review** |

---

## 2. What changed during design, and why

Three things were reframed before planning. Each changed what gets built.

### 2.1 PID already exists — no second classifier

**PID = Privileged ID.** The tool already computes this via `PrivilegeClass` / `PRIVILEGED_CLASSES`.
So "normal vs PID" is a **reuse**, not a new feature. Building a second classifier would let the
dashboard disagree with the Accounts page, which destroys trust in both.

*Discovered problem:* `PRIVILEGED_CLASSES` is currently defined in **three** places
(`api/v1/accounts.py`, `api/v1/exports.py`, `services/activity.py`) with `sensitive_non_admin`
inconsistently included. Plan 1 Task 1 consolidates it into `models/enums.py`.

### 2.2 "Report" and "User Access Review" are two different controls

These sound similar and are architecturally unrelated:

| | What it is | Normal cadence |
|---|---|---|
| **Scheduled report** | A file generated on a cron and delivered. Passive — nobody must act. | Daily / weekly |
| **User Access Review (UAR)** | A stateful workflow: scope frozen into a campaign, named reviewers assigned, each must decide Certify / Revoke / Modify by a due date, with escalation and sign-off evidence. | Quarterly / semi-annual |

A **daily UAR campaign is not a real thing** — no reviewer certifies access every day, and campaign
fatigue is the main cause of rubber-stamped certifications, which manufacture false assurance. A
**daily new-PID report** is completely standard.

**Result:** scheduled reporting is in scope now; **UAR is deferred to its own spec** with four
prerequisites listed below.

### 2.3 This is three subsystems, not two

Splitting by delivery layer rather than by request wording produced plans that each ship working,
testable software:

- Detection engine + API → **Plan 1**
- Dashboard → **Plan 2**
- Scheduled reporting → **Plan 3**

OS vs DB became a **filter dimension** (`PLATFORM_SCOPE`), not duplicated code — one engine, two
views, no risk of the two drifting apart.

---

## 3. Module → Plan mapping

```
Module 1: Detect new account creation
├── Plan 1 — Detection backend      (9 tasks)  ← engine, guards, API
└── Plan 2 — Dashboard frontend     (6 tasks)  ← chart, tiles, event table

Module 2: Reporting + User Access Review
├── Plan 3 — Scheduled reporting    (7 tasks)  ← schedules, artifacts, delivery
└── UAR campaigns                   (deferred) ← blocked, see §7
```

| Plan | File | Tasks | Depends on |
|---|---|---|---|
| 1 | `plans/2026-08-08-account-lifecycle-detection-backend.md` | 9 | — |
| 2 | `plans/2026-08-08-account-lifecycle-dashboard-frontend.md` | 6 | Plan 1 |
| 3 | `plans/2026-08-08-scheduled-reporting.md` | 7 | Plan 1 |

Plans 2 and 3 are independent of each other — run in either order, or in parallel.

**Spec:** `specs/2026-08-08-account-lifecycle-tracking-design.md`

---

## 4. Task map

### Plan 1 — Detection backend

| # | Task | Delivers |
|---|---|---|
| 1 | Foundation | Enums, `AccountLifecycleEvent`, `ExpectedAccountRule`, `Account.native_id` + `lifecycle_state`, migration **0014**, canonical `PRIVILEGED_CLASSES` |
| 2 | Pure diff engine | `diff_accounts()` + rename detection — 12 tests |
| 3 | Pure risk + matching | `event_risk()`, `rule_matches()` (glob) — 17 tests |
| 4 | Native identifiers | Windows SID, Oracle `USER_ID`, MSSQL sid, Postgres oid |
| 5 | Event recording | Scan wiring + **four guards** — 11 tests |
| 6 | Backfill | Migration **0015** from `discovered_at` |
| 7 | Coverage service | `compute_coverage()` — 7 tests |
| 8 | Lifecycle API | Events, metrics, disposition — 9 tests |
| 9 | Suppression + alerts | Expected-account API, risk-driven notifications — 9 tests |

### Plan 2 — Dashboard frontend

| # | Task | Delivers |
|---|---|---|
| 1 | Tooling + API | Vitest, types, RTK Query endpoints, `lifecycle:dispose` permission |
| 2 | Chart geometry | Pure `stackedAreaGeometry()` — 13 tests |
| 3 | Components | SVG chart, coverage notice |
| 4 | Events page | Chart, filters, table, disposition actions |
| 5 | Expected accounts page | Suppression-rule management |
| 6 | Wiring | Routes, nav, dashboard tiles |

### Plan 3 — Scheduled reporting

| # | Task | Delivers |
|---|---|---|
| 1 | Models | `ReportSchedule`, `ReportRun`, migration **0016** |
| 2 | Window computation | Pure `report_window()` — 7 tests |
| 3 | Generation | Rows, CSV/XLSX, gzip, coverage snapshot — 6 tests |
| 4 | Delivery | Notification + optional vault-backed SMTP — 4 tests |
| 5 | Execution | Celery task + scheduler dispatcher — 3 tests |
| 6 | API | CRUD, run-now, history, download — 7 tests |
| 7 | UI | Schedule management page |

---

## 5. Decisions log

Confirmed during design:

| # | Decision | Why |
|---|---|---|
| 1 | PID = Privileged ID, reuse `PRIVILEGED_CLASSES` | No second classifier that can disagree |
| 2 | Detection by **scan-delta only** | No audit-log ingestion or agent changes; works on all 14 platforms today |
| 3 | First scan of an asset = **baseline**, not creations | Prevents a day-one flood on onboarding |
| 4 | Append-only event table, backfilled from `discovered_at` | Immutable audit evidence + retroactive history |
| 5 | In-app notification + download; **email optional** | No SMTP exists today; in-app always works |
| 6 | Artifacts stored **gzipped in the DB** | Frozen bytes = reproducible evidence |
| 7 | New PID auto-raises a notification | Push control, not a page someone must remember |
| 8 | Disappeared accounts shown alongside creations | Closes an existing data gap |
| 9 | **Disposition enum**, not `acknowledged` boolean | A bool only supports "% acknowledged" (clicking diligence); a disposition supports "% of privileged creations that were unauthorized" (control effectiveness) |
| 10 | Backfilled events = `not_reviewed_backfill` | Marking a year of unexamined history as reviewed fabricates assurance |
| 11 | **Coverage shown beside every count** | "0 new PIDs" is otherwise indistinguishable from "we scanned nothing" |
| 12 | `Account.native_id` for rename detection | Avoids spurious delete+create pairs |
| 13 | `risk_at_event` from privilege × asset criticality | Flat alerting causes fatigue; fatigue causes an ignored control |
| 14 | Expected-account rules: approved, attributed, expiring | Provisioning creates legitimate accounts forever |

Made during planning (overridable):

| # | Decision | Why |
|---|---|---|
| 15 | **No charting library** — hand-rolled SVG | Every runtime npm package is supply-chain surface in a security tool; the chart is ~60 lines of maths, isolated in one file for easy swap |
| 16 | **Vitest added** (devDependency only) | No frontend test runner existed, making TDD impossible for chart maths — the part that fails silently. Dev-only, never ships |

---

## 6. Design principles carried through all three plans

**Frozen verdicts.** `is_privileged_at_event` and `risk_at_event` are computed once and never
recomputed. An account created as normal and escalated three months later must still report as a
*normal* creation on its creation date — otherwise privilege escalation becomes invisible, and a Q2
report changes its numbers when re-run in Q4.

**Asymmetric guards.** Creation detection is permissive; disappearance detection is strict. A
missed disappearance is a delay; a false one is a fire drill that teaches people to ignore the
report. Four guards gate disappearance only:

1. Only diff a **successful** scan
2. Never diff an **empty** result (more likely a permissions problem than an account-less host)
3. **Narrowed profiles** (`probe_selection` set) skip disappearance entirely
4. **Mock-mode** events are tagged and excluded from reports, metrics, and notifications

**Gap-free report windows.** Reports cover "since last successful run", not "last 24 hours". One
silently failed Tuesday would otherwise mean Tuesday's accounts are never reported to anyone, ever.

**Suppression never means "not recorded".** A suppressed event is written with
`disposition = auto_suppressed` and the rule id. It leaves the review queue; it never leaves the
evidence trail. Rule-matching failures fail toward `pending` — a bug must create extra work, never
silent concealment.

**Pure core, thin DB shell.** `diff_accounts`, `event_risk`, `rule_matches`, `report_window`, and
`stackedAreaGeometry` have no DB or clock dependency and are unit-testable in milliseconds.

---

## 7. Deferred: User Access Review

UAR was requested but is **blocked on four prerequisites that do not exist in the codebase**:

1. An authoritative **reviewer mapping** — who certifies which accounts (line manager, system
   owner, application owner)?
2. **Account → owner attribution.** `Account.owner` is a free-text nullable string today, which is
   not a sufficient basis for routing certification decisions.
3. Required **campaign frequency** per account class and the governing standard
   (SOX / MAS TRM / ISO 27001 / PCI-DSS).
4. Whether revoke decisions must **trigger remediation** (ticket, webhook) or are evidence-only.

Item 2 is the real blocker and is worth solving before the UAR spec is written.

**Attach point already designed:** a campaign scopes over `AccountLifecycleEvent` rows via the
Plan 1 service function, requiring no change to Plan 3.

---

## 8. Open items for the user

| Item | Impact | Default if unanswered |
|---|---|---|
| **Charting library** | Plan 2 Task 2–3 | Hand-rolled SVG, no dependency |
| **`sensitive_non_admin`** | Plan 1 Task 1 — consolidating drops it from the privileged set, so the Accounts page privileged count will **fall** | Excluded (matches 2 of the 3 existing definitions) |
| **Event retention** | Table grows unbounded; audit retention is typically 1–7 years | Documented as a limitation, no pruning job |
| **Asset classification hygiene** | Assets with no `criticality` / `environment` under-report risk | Documented as a limitation |

---

## 9. Known limitations (documented, not defects)

- **"Created" means "first observed by ADPCT".** An account created *and* deleted between two scans
  is never seen; latency equals the scan interval. This is a detective control, not a real-time
  preventive one — the UI says *first seen*, never implying the creation was witnessed.
- **No actor attribution.** Scan-delta cannot say *who* created an account. Correlating to a change
  ticket is manual (hence `ticket_reference`), or needs a future audit-event ingestion module
  (Windows Event 4720, Linux auditd, Oracle unified audit, MSSQL audit).
- **Rename detection is Windows-only initially.** Unix UIDs are reused after deletion, so UID-based
  matching could merge two different accounts into one event.
- **Backfilled events carry today's classification**, not the value at true creation time.
- **PostgreSQL/MySQL/MongoDB have no native password policy or creation date** — a MongoDB or
  Postgres account surfaces with no platform creation timestamp.

---

## 10. Execution order

```
Plan 1  (9 tasks)  →  Plan 2  (6 tasks)   ┐
                   →  Plan 3  (7 tasks)   ┘  independent of each other
                   →  UAR spec  (blocked on §7)
```

Recommended: **subagent-driven development** — a fresh subagent per task with spec-compliance and
code-quality review between each, the same process used for the 12-task data-integrity plan
completed earlier.
