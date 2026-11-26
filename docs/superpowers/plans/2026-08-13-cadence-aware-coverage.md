# Cadence-Aware Detection Coverage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stop the detection-readiness banner reporting "automatic" when the only covering schedule fires once a year. Coverage must account for **how often** a schedule runs, not merely that one exists.

**Architecture:** A pure cadence module derives each schedule's worst-case interval from its cron expression by sampling consecutive fire times. `compute_schedule_coverage` records, per asset, the *fastest* covering schedule, and reports assets whose best cadence exceeds the coverage SLA as a new `infrequent` detection mode. The banner renders that as an amber warning naming the actual cadence.

**Tech Stack:** Python 3.11, FastAPI, SQLAlchemy 2.0, APScheduler, React 18, RTK Query, Vitest.

**Depends on:** branch `codex/account-lifecycle-tracking` with the continuous-detection plan (`2026-08-12-continuous-detection.md`) implemented.

---

## The defect, measured

`compute_schedule_coverage` counts an asset as covered when **any** enabled schedule selects it and the profile supports its platform. It never asks how often that schedule fires. Verified against the live database:

| Schedule | Cron | Profile | Assets covered | Worst gap |
|---|---|---|---|---|
| Test Scan | `55 20 28 6 *` | Full Scan | **13** | **366 days** |
| Linux Schedule Scan - Daily | `0 2 * * *` | Linux Scan | 2 | 1 day |
| DB Schedule Scan - Daily | `28 10 * * *` | Database Scan | 5 | 1 day |

Because "Test Scan" uses an unrestricted profile, it covers all 13 discovery-enabled assets, so the API returns:

```
detection_mode: automatic   assets_scheduled: 13   assets_unscheduled: 0
```

**5 Windows assets and 1 AIX asset are reached by no daily schedule at all** — their only recurring coverage fires once a year — and the banner shows green. That is manufactured assurance: a red banner prompts action, a false green actively stops someone looking. Windows is where privileged IDs concentrate, so the blind spot lands on the highest-value targets.

**Not the cause:** platform filtering already works. `_profile_supports_asset`
(`schedule_coverage.py:55`) correctly rejects assets outside `profile.platforms`.
The gap is cadence-blindness alone.

## Global Constraints

- Python 3.11 via `backend/.venv/bin/python`. System `python3` is 3.9 and **will fail** on `X | Y` unions.
- Backend tests **require `COLLECTOR_MODE=mock`**, otherwise collector tests attempt real SSH:
  `cd backend && APP_ENV=dev COLLECTOR_MODE=mock DATABASE_URL="sqlite:///./test_cadence.db" PYTHONPATH=. .venv/bin/python -m pytest tests/ -q`
- **Baseline: 873 passed, 2 skipped.** The 2 skips need live MySQL/Mongo lab credentials.
- Postgres-gated tests need `LIFECYCLE_BACKFILL_TEST_DATABASE_URL` on a database named **exactly** `lifecycle_backfill_test`.
- Frontend: `npm run test -- --run` (baseline **239 passed**) and `./node_modules/.bin/tsc --noEmit` must exit 0.
- **No new dependencies.** APScheduler's `CronTrigger` is already a dependency and provides fire-time iteration.
- All cron expressions are interpreted at `SCHEDULE_TIMEZONE` (GMT+8), matching `ScheduledScan`.
- NEVER commit secrets, credentials, or `.env` files.
- Keep files under 500 lines.
- Commit messages end with:
  `Co-Authored-By: RuFlo <ruv@ruv.net>`

## File Structure

| File | Responsibility |
|---|---|
| `backend/app/services/schedule_cadence.py` (create) | **Pure** cron → worst-case interval, SLA comparison |
| `backend/app/services/schedule_coverage.py` (modify) | Track fastest covering schedule per asset; emit `infrequent` |
| `backend/app/schemas/scan.py` (modify) | New coverage fields |
| `frontend/src/api/types.ts` (modify) | New fields + `infrequent` in the mode union |
| `frontend/src/pages/lifecycle/DetectionReadiness.tsx` (modify) | Amber `infrequent` message naming the cadence |

---

### Task 1: Pure cadence computation (TDD)

**Files:**
- Create: `backend/app/services/schedule_cadence.py`
- Create: `backend/tests/test_schedule_cadence.py`

**Interfaces:**
- Produces:
  - `max_fire_interval_days(cron_expr: str, *, now: datetime | None = None, samples: int = 6) -> float | None`
  - `cadence_meets_sla(interval_days: float | None, sla_days: int) -> bool`

**Why worst-case, not average:** a schedule firing Mondays and Tuesdays fires
twice a week but leaves a **6-day hole**. Detection latency is governed by the
longest gap, so the average would flatter a schedule that is unfit for purpose.

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_schedule_cadence.py`:

```python
"""Cadence: how long can an asset go unscanned between fires?

Coverage that ignores frequency reports an annual scan as 'automatic'. These
expected values were measured against APScheduler's CronTrigger at GMT+8.
"""
from datetime import UTC, datetime

import pytest

from app.services.schedule_cadence import cadence_meets_sla, max_fire_interval_days

NOW = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    "cron_expr, expected_days",
    [
        ("0 * * * *", 1.0 / 24),   # hourly
        ("0 2 * * *", 1.0),        # daily
        ("28 10 * * *", 1.0),      # daily, different minute
        ("0 2 * * 1", 7.0),        # weekly
        ("0 2 1 * *", 31.0),       # monthly (worst month)
        ("55 20 28 6 *", 366.0),   # annual — the schedule that caused this plan
    ],
)
def test_known_cron_expressions_yield_their_worst_gap(cron_expr, expected_days):
    assert max_fire_interval_days(cron_expr, now=NOW) == pytest.approx(
        expected_days, rel=0.02
    )


def test_worst_gap_not_average_for_clustered_schedules():
    # Monday + Tuesday fires twice weekly but leaves a 6-day hole.
    assert max_fire_interval_days("0 2 * * 1,2", now=NOW) == pytest.approx(6.0, rel=0.02)


def test_invalid_cron_returns_none():
    assert max_fire_interval_days("not a cron", now=NOW) is None


def test_empty_cron_returns_none():
    assert max_fire_interval_days("", now=NOW) is None


def test_hourly_meets_a_seven_day_sla():
    assert cadence_meets_sla(1.0 / 24, 7) is True


def test_daily_meets_a_seven_day_sla():
    assert cadence_meets_sla(1.0, 7) is True


def test_boundary_equal_to_sla_meets_it():
    assert cadence_meets_sla(7.0, 7) is True


def test_monthly_does_not_meet_a_seven_day_sla():
    assert cadence_meets_sla(31.0, 7) is False


def test_annual_does_not_meet_a_seven_day_sla():
    assert cadence_meets_sla(366.0, 7) is False


def test_unknown_cadence_fails_closed():
    # An uncomputable cadence must never be treated as adequate.
    assert cadence_meets_sla(None, 7) is False


def test_zero_or_negative_sla_is_never_met_rather_than_raising():
    assert cadence_meets_sla(1.0, 0) is False
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && APP_ENV=dev COLLECTOR_MODE=mock DATABASE_URL="sqlite:///./test_cadence.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_schedule_cadence.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.schedule_cadence'`

- [ ] **Step 3: Implement**

Create `backend/app/services/schedule_cadence.py`:

```python
"""How often does a schedule actually fire?

Detection latency is bounded by the longest gap between scans, so coverage that
counts only "a schedule exists" reports an annual scan as adequate. Pure: no DB,
no settings, no I/O.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from apscheduler.triggers.cron import CronTrigger

SCHEDULE_TIMEZONE = timezone(timedelta(hours=8), "GMT+8")

# Enough consecutive fires to expose a weekly or monthly hole without walking a
# pathological expression forever.
_DEFAULT_SAMPLES = 6


def max_fire_interval_days(
    cron_expr: str,
    *,
    now: datetime | None = None,
    samples: int = _DEFAULT_SAMPLES,
) -> float | None:
    """Worst-case days between consecutive fires, or None if unknowable.

    Worst case rather than average: a Monday+Tuesday schedule fires twice a week
    but leaves a six-day hole, and it is the hole that bounds detection latency.
    """
    if not cron_expr or not cron_expr.strip():
        return None
    try:
        trigger = CronTrigger.from_crontab(cron_expr, timezone=SCHEDULE_TIMEZONE)
    except (ValueError, TypeError):
        return None

    start = (now or datetime.now(SCHEDULE_TIMEZONE)).astimezone(SCHEDULE_TIMEZONE)
    previous = trigger.get_next_fire_time(None, start)
    if previous is None:
        return None

    worst = timedelta(0)
    for _ in range(max(samples, 1)):
        nxt = trigger.get_next_fire_time(previous, previous + timedelta(seconds=1))
        if nxt is None:
            break
        worst = max(worst, nxt - previous)
        previous = nxt

    if worst <= timedelta(0):
        return None
    return worst.total_seconds() / 86400.0


def cadence_meets_sla(interval_days: float | None, sla_days: int) -> bool:
    """Whether a cadence is fast enough for the coverage SLA.

    An unknown cadence fails closed: reporting a schedule we cannot evaluate as
    adequate is exactly the false assurance this module exists to prevent.
    """
    if interval_days is None or sla_days <= 0:
        return False
    return interval_days <= float(sla_days)
```

- [ ] **Step 4: Run to verify pass**

Run: `cd backend && APP_ENV=dev COLLECTOR_MODE=mock DATABASE_URL="sqlite:///./test_cadence.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_schedule_cadence.py -q`
Expected: 14 passed

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/schedule_cadence.py backend/tests/test_schedule_cadence.py
git commit -m "feat: pure cron cadence computation using worst-case fire gap

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 2: Cadence-aware coverage

**Files:**
- Modify: `backend/app/services/schedule_coverage.py`
- Modify: `backend/tests/test_schedule_coverage.py`

**Interfaces:**
- Consumes: `max_fire_interval_days`, `cadence_meets_sla` (Task 1)
- Produces: `compute_schedule_coverage(db, *, sla_days: int | None = None)` returning the existing keys plus `sla_days`, `assets_within_sla`, `assets_infrequent`, `infrequent_asset_ids`, `slowest_interval_days`; `detection_mode` gains `infrequent`

- [ ] **Step 1: Write the failing tests**

Append to `backend/tests/test_schedule_coverage.py`:

```python
def test_annual_only_coverage_reports_infrequent_not_automatic():
    """The defect this plan fixes: an annual schedule is not automatic detection."""
    from app.services.schedule_coverage import summarise_coverage

    summary = summarise_coverage(
        asset_ids=["a1", "a2"],
        best_interval_by_asset={"a1": 366.0, "a2": 366.0},
        sla_days=7,
        ready_schedule_count=1,
    )
    assert summary["detection_mode"] == "infrequent"
    assert summary["assets_infrequent"] == 2
    assert summary["assets_within_sla"] == 0


def test_daily_coverage_reports_automatic():
    from app.services.schedule_coverage import summarise_coverage

    summary = summarise_coverage(
        asset_ids=["a1"],
        best_interval_by_asset={"a1": 1.0},
        sla_days=7,
        ready_schedule_count=1,
    )
    assert summary["detection_mode"] == "automatic"
    assert summary["assets_within_sla"] == 1


def test_uncovered_assets_outrank_infrequent_ones():
    # 'partial' is worse news than 'infrequent'; report the worse one.
    from app.services.schedule_coverage import summarise_coverage

    summary = summarise_coverage(
        asset_ids=["a1", "a2"],
        best_interval_by_asset={"a1": 366.0},
        sla_days=7,
        ready_schedule_count=1,
    )
    assert summary["detection_mode"] == "partial"
    assert summary["assets_unscheduled"] == 1


def test_fastest_covering_schedule_wins():
    from app.services.schedule_coverage import summarise_coverage

    summary = summarise_coverage(
        asset_ids=["a1"],
        best_interval_by_asset={"a1": 1.0},
        sla_days=7,
        ready_schedule_count=2,
    )
    assert summary["detection_mode"] == "automatic"


def test_slowest_interval_is_reported_for_the_banner():
    from app.services.schedule_coverage import summarise_coverage

    summary = summarise_coverage(
        asset_ids=["a1", "a2"],
        best_interval_by_asset={"a1": 1.0, "a2": 366.0},
        sla_days=7,
        ready_schedule_count=2,
    )
    assert summary["detection_mode"] == "infrequent"
    assert summary["slowest_interval_days"] == pytest.approx(366.0)


def test_no_assets_still_reports_no_assets():
    from app.services.schedule_coverage import summarise_coverage

    summary = summarise_coverage(
        asset_ids=[], best_interval_by_asset={}, sla_days=7, ready_schedule_count=0
    )
    assert summary["detection_mode"] == "no_assets"


def test_unknown_cadence_counts_as_infrequent_not_covered():
    from app.services.schedule_coverage import summarise_coverage

    summary = summarise_coverage(
        asset_ids=["a1"],
        best_interval_by_asset={"a1": None},
        sla_days=7,
        ready_schedule_count=1,
    )
    assert summary["detection_mode"] == "infrequent"
```

`pytest` is already imported at the top of this file (line 10), so no import change
is needed. These cases exercise the pure `summarise_coverage` only — they take no
`db_session` fixture, because cadence summarisation must be testable without a
database.

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && APP_ENV=dev COLLECTOR_MODE=mock DATABASE_URL="sqlite:///./test_cadence.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_schedule_coverage.py -q`
Expected: FAIL — `ImportError: cannot import name 'summarise_coverage'`

- [ ] **Step 3: Extract the summary as a pure function**

In `backend/app/services/schedule_coverage.py`, add the imports:

```python
from app.config import get_settings
from app.services.schedule_cadence import cadence_meets_sla, max_fire_interval_days
```

Add this pure function above `compute_schedule_coverage`:

```python
def summarise_coverage(
    *,
    asset_ids: list,
    best_interval_by_asset: dict,
    sla_days: int,
    ready_schedule_count: int,
) -> dict:
    """Turn per-asset cadence into the coverage summary.

    Precedence is deliberate: an asset with no schedule at all is worse news
    than one scanned too slowly, so 'partial' outranks 'infrequent'.
    """
    unscheduled = [str(a) for a in asset_ids if a not in best_interval_by_asset]
    infrequent = [
        str(a)
        for a, interval in best_interval_by_asset.items()
        if not cadence_meets_sla(interval, sla_days)
    ]
    known_intervals = [i for i in best_interval_by_asset.values() if i is not None]

    total = len(asset_ids)
    within_sla = total - len(unscheduled) - len(infrequent)

    if total == 0:
        detection_mode = "no_assets"
    elif len(unscheduled) == total:
        detection_mode = "manual_only"
    elif unscheduled:
        detection_mode = "partial"
    elif infrequent:
        detection_mode = "infrequent"
    else:
        detection_mode = "automatic"

    return {
        "assets_total": total,
        "assets_scheduled": total - len(unscheduled),
        "assets_unscheduled": len(unscheduled),
        "assets_within_sla": within_sla,
        "assets_infrequent": len(infrequent),
        "sla_days": sla_days,
        "slowest_interval_days": max(known_intervals) if known_intervals else None,
        "enabled_schedule_count": ready_schedule_count,
        "unscheduled_asset_ids": unscheduled[:_UNSCHEDULED_ID_CAP],
        "infrequent_asset_ids": infrequent[:_UNSCHEDULED_ID_CAP],
        "detection_mode": detection_mode,
    }
```

- [ ] **Step 4: Feed cadence into the DB-facing function**

Replace the body of `compute_schedule_coverage` with:

```python
def compute_schedule_coverage(db: Session, *, sla_days: int | None = None) -> dict:
    """Report how much of the estate has automatic recurring discovery.

    An asset is adequately covered only when its FASTEST covering schedule fires
    at least once per SLA window. A schedule that exists but fires annually is
    reported as 'infrequent', never as automatic.
    """
    if sla_days is None:
        sla_days = get_settings().lifecycle_coverage_sla_days

    schedules = db.query(ScheduledScan).all()
    best_interval_by_asset: dict[uuid.UUID, float | None] = {}
    ready_schedule_count = 0

    for schedule in schedules:
        asset_ids_for_schedule = eligible_asset_ids_for_schedule(db, schedule)
        if not asset_ids_for_schedule:
            continue
        ready_schedule_count += 1
        interval = max_fire_interval_days(schedule.cron)
        for asset_id in asset_ids_for_schedule:
            current = best_interval_by_asset.get(asset_id, "missing")
            if current == "missing":
                best_interval_by_asset[asset_id] = interval
            elif interval is not None and (current is None or interval < current):
                # Fastest covering schedule wins.
                best_interval_by_asset[asset_id] = interval

    asset_ids = [
        row[0]
        for row in db.query(Asset.id).filter(Asset.discovery_enabled.is_(True)).all()
    ]
    return summarise_coverage(
        asset_ids=asset_ids,
        best_interval_by_asset=best_interval_by_asset,
        sla_days=sla_days,
        ready_schedule_count=ready_schedule_count,
    )
```

- [ ] **Step 5: Run tests**

Run: `cd backend && APP_ENV=dev COLLECTOR_MODE=mock DATABASE_URL="sqlite:///./test_cadence.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_schedule_coverage.py -q`
Expected: all pass, including the 7 new cases.

Then the full suite. Expected: no new failures against the 873 baseline. Existing
tests asserting `detection_mode == "automatic"` for daily schedules must still
pass — if one now reports `infrequent`, check the fixture's cron before changing
the assertion.

- [ ] **Step 6: Commit**

```bash
git add backend/app/services/schedule_coverage.py backend/tests/test_schedule_coverage.py
git commit -m "fix: coverage counts how often a schedule fires, not just that it exists

An annual schedule covering every asset reported detection_mode=automatic,
so 5 Windows and 1 AIX asset scanned once a year showed a green banner.
Coverage now records each asset's fastest covering schedule and reports
'infrequent' when the best cadence exceeds the SLA window.

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 3: Expose the new fields through the API

**Files:**
- Modify: `backend/app/schemas/scan.py`
- Modify: `backend/tests/test_detection_readiness_api.py`

**Interfaces:**
- Consumes: `compute_schedule_coverage` (Task 2)
- Produces: `ScheduleCoverageOut` with the cadence fields

- [ ] **Step 1: Write the failing tests**

Append to `backend/tests/test_detection_readiness_api.py`:

```python
def test_coverage_response_exposes_cadence_fields(client, admin_token):
    r = client.get(
        "/api/v1/schedules/coverage",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert r.status_code == 200
    body = r.json()
    for field in (
        "sla_days",
        "assets_within_sla",
        "assets_infrequent",
        "infrequent_asset_ids",
        "slowest_interval_days",
    ):
        assert field in body, f"missing {field}"


def test_coverage_detection_mode_allows_infrequent(client, admin_token):
    r = client.get(
        "/api/v1/schedules/coverage",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert r.json()["detection_mode"] in {
        "no_assets",
        "manual_only",
        "partial",
        "infrequent",
        "automatic",
    }
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && APP_ENV=dev COLLECTOR_MODE=mock DATABASE_URL="sqlite:///./test_cadence.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_detection_readiness_api.py -q`
Expected: FAIL — `missing sla_days`

- [ ] **Step 3: Extend the schema**

In `backend/app/schemas/scan.py`, replace `ScheduleCoverageOut` with:

```python
class ScheduleCoverageOut(BaseModel):
    assets_total: int
    assets_scheduled: int
    assets_unscheduled: int
    assets_within_sla: int
    assets_infrequent: int
    sla_days: int
    # None when no covering schedule has a computable cadence.
    slowest_interval_days: float | None = None
    enabled_schedule_count: int
    unscheduled_asset_ids: list[str]
    infrequent_asset_ids: list[str]
    # no_assets | manual_only | partial | infrequent | automatic
    detection_mode: str
```

- [ ] **Step 4: Run tests**

Run: `cd backend && APP_ENV=dev COLLECTOR_MODE=mock DATABASE_URL="sqlite:///./test_cadence.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_detection_readiness_api.py -q`
Expected: all pass.

Then the full suite. Expected: no new failures.

- [ ] **Step 5: Verify against the live database**

```bash
cd "/Users/vilzen/Documents/Account Discovery Tool" && docker compose exec backend python -c "
from app.db import SessionLocal
from app.services.schedule_coverage import compute_schedule_coverage
with SessionLocal() as db:
    c = compute_schedule_coverage(db)
    print('mode          :', c['detection_mode'])
    print('within sla    :', c['assets_within_sla'], '/', c['assets_total'])
    print('infrequent    :', c['assets_infrequent'])
    print('slowest (days):', c['slowest_interval_days'])
"
```

Expected: `mode: infrequent`, `within sla: 7 / 13`, `infrequent: 6`,
`slowest (days): ~366` — the 5 Windows and 1 AIX assets reached only by the
annual "Test Scan".

- [ ] **Step 6: Commit**

```bash
git add backend/app/schemas/scan.py backend/tests/test_detection_readiness_api.py
git commit -m "feat: expose cadence fields on the schedule coverage endpoint

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 4: Banner reports slow coverage

**Files:**
- Modify: `frontend/src/api/types.ts`
- Modify: `frontend/src/pages/lifecycle/DetectionReadiness.tsx`
- Modify: `frontend/src/pages/lifecycle/detectionReadiness.test.ts`

**Interfaces:**
- Consumes: the cadence fields (Task 3)
- Produces: `detectionReadinessMessage` handling `infrequent`; `describeCadence(days) -> string`

- [ ] **Step 1: Write the failing tests**

Append to `frontend/src/pages/lifecycle/detectionReadiness.test.ts`:

First add `describeCadence` to the **existing** import block (around line 30, the one
that already pulls in `detectionReadinessMessage`) — do not add a second import
statement at the foot of the file:

```ts
  describeCadence,
  detectionReadinessMessage,
```

Then append the new cases:

```ts
const slow = {
  assets_total: 13,
  assets_scheduled: 13,
  assets_unscheduled: 0,
  assets_within_sla: 7,
  assets_infrequent: 6,
  sla_days: 7,
  slowest_interval_days: 366,
  enabled_schedule_count: 3,
  unscheduled_asset_ids: [] as string[],
  infrequent_asset_ids: ['a', 'b'],
  detection_mode: 'infrequent' as const,
}

describe('infrequent coverage', () => {
  it('warns in amber rather than reporting green', () => {
    const m = detectionReadinessMessage(slow)
    expect(m.tone).toBe('amber')
  })

  it('names how many assets are scanned too slowly', () => {
    expect(detectionReadinessMessage(slow).detail).toContain('6')
  })

  it('states the actual cadence so the reader can judge it', () => {
    expect(detectionReadinessMessage(slow).detail.toLowerCase()).toContain('year')
  })

  it('offers the fix', () => {
    expect(detectionReadinessMessage(slow).showEnable).toBe(true)
  })

  it('does not claim automatic discovery is configured', () => {
    expect(detectionReadinessMessage(slow).headline.toLowerCase()).not.toContain(
      'automatic discovery is configured',
    )
  })
})

describe('describeCadence', () => {
  it('renders sub-daily cadences in hours', () => {
    expect(describeCadence(1 / 24)).toContain('hour')
  })

  it('renders a daily cadence', () => {
    expect(describeCadence(1)).toContain('day')
  })

  it('renders a weekly cadence', () => {
    expect(describeCadence(7)).toContain('week')
  })

  it('renders a yearly cadence', () => {
    expect(describeCadence(366)).toContain('year')
  })

  it('handles an unknown cadence without printing null', () => {
    expect(describeCadence(null).toLowerCase()).toContain('unknown')
  })
})
```

- [ ] **Step 2: Run to verify failure**

Run: `cd frontend && npm run test -- --run src/pages/lifecycle/detectionReadiness.test.ts`
Expected: FAIL — `describeCadence` is not exported.

- [ ] **Step 3: Extend the type**

In `frontend/src/api/types.ts`, replace `ScheduleCoverage` with:

```ts
export type ScheduleCoverage = {
  assets_total: number
  assets_scheduled: number
  assets_unscheduled: number
  assets_within_sla: number
  assets_infrequent: number
  sla_days: number
  slowest_interval_days: number | null
  enabled_schedule_count: number
  unscheduled_asset_ids: string[]
  infrequent_asset_ids: string[]
  detection_mode: 'no_assets' | 'manual_only' | 'partial' | 'infrequent' | 'automatic'
}
```

- [ ] **Step 4: Handle the new mode**

In `frontend/src/pages/lifecycle/DetectionReadiness.tsx`, add above
`detectionReadinessMessage`:

```tsx
/** Human cadence for a gap expressed in days. */
export function describeCadence(days: number | null): string {
  if (days === null || !Number.isFinite(days) || days <= 0) return 'an unknown interval'
  if (days < 1) {
    const hours = Math.max(1, Math.round(days * 24))
    return `every ${hours} hour${hours === 1 ? '' : 's'}`
  }
  if (days < 7) {
    const whole = Math.round(days)
    return `every ${whole} day${whole === 1 ? '' : 's'}`
  }
  if (days < 31) {
    const weeks = Math.round(days / 7)
    return `every ${weeks} week${weeks === 1 ? '' : 's'}`
  }
  if (days < 300) {
    const months = Math.round(days / 30)
    return `every ${months} month${months === 1 ? '' : 's'}`
  }
  const years = Math.max(1, Math.round(days / 365))
  return `about once a year${years > 1 ? ` (every ${years} years)` : ''}`
}
```

Insert this branch **before** the final green return in `detectionReadinessMessage`:

```tsx
  if (coverage.detection_mode === 'infrequent') {
    return {
      tone: 'amber',
      headline: 'Some assets are scanned too infrequently',
      detail:
        `${coverage.assets_infrequent} of ${coverage.assets_total} assets are only covered by a ` +
        `schedule that runs ${describeCadence(coverage.slowest_interval_days)}, against a ` +
        `${coverage.sla_days}-day target. A privileged account created on them could go ` +
        'unnoticed for that long.',
      showEnable: true,
    }
  }
```

Update the final green return so it states the guarantee rather than merely the count:

```tsx
  return {
    tone: 'green',
    headline: 'Automatic discovery is configured',
    detail:
      `All ${coverage.assets_total} assets are scanned at least every ` +
      `${coverage.sla_days} days by ${coverage.enabled_schedule_count} recurring scan(s).`,
    showEnable: false,
  }
```

- [ ] **Step 5: Verify**

Run: `cd frontend && npm run test -- --run`
Expected: 249 passed (239 baseline + 10 new).

Run: `cd frontend && ./node_modules/.bin/tsc --noEmit`
Expected: exit 0.

- [ ] **Step 6: Verify in the running app**

With the stack up, open `https://localhost/lifecycle` and confirm the banner reads
**amber**, naming 6 assets and "about once a year" — not green.

- [ ] **Step 7: Commit**

```bash
git add frontend/src/api/types.ts frontend/src/pages/lifecycle/DetectionReadiness.tsx frontend/src/pages/lifecycle/detectionReadiness.test.ts
git commit -m "feat: readiness banner reports slow coverage instead of false green

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

## Acceptance checklist

- [ ] `max_fire_interval_days("55 20 28 6 *")` ≈ 366; `("0 2 * * *")` == 1.0; `("0 * * * *")` ≈ 0.0417
- [ ] `max_fire_interval_days("0 2 * * 1,2")` ≈ 6.0 — worst gap, not average
- [ ] An invalid cron yields `None`, and `cadence_meets_sla(None, 7)` is `False`
- [ ] Against the live database, `detection_mode` becomes **`infrequent`**, not `automatic`
- [ ] `assets_within_sla` is 7 of 13; `assets_infrequent` is 6; `slowest_interval_days` ≈ 366
- [ ] The lifecycle banner renders **amber**, naming the count and the cadence
- [ ] An asset covered by both a daily and an annual schedule counts as within SLA
- [ ] Uncovered assets still report `partial`/`manual_only` in preference to `infrequent`
- [ ] Backend: no new failures against the 873 baseline (with `COLLECTOR_MODE=mock`)
- [ ] Frontend: 249 passed; `tsc --noEmit` exits 0

## Deliberately out of scope

- **Gap 1 — scheduling the hourly `Account Inventory` profile.** This plan makes slow coverage *visible*; it does not make coverage faster. Fixing Gap 1 is what actually shortens detection latency, and the two are independent.
- **Gap 2 — rendering the banner on the Dashboard.** One-line change, tracked separately.
- **Per-asset cadence display.** The banner reports the worst cadence across the estate; a per-asset table is a later refinement.
- **Blackout windows.** `BlackoutIn`/`BlackoutOut` exist in the schemas and can suppress runs; this plan does not subtract blackout time from effective cadence.

## A caution for the implementer

`summarise_coverage` uses the sentinel string `"missing"` to distinguish "asset has
no covering schedule" from "asset is covered by a schedule whose cadence is
unknown (`None`)". Those two cases must stay distinct: the first is `partial`,
the second is `infrequent`. Collapsing them would restore a variant of the same
false-assurance bug.
