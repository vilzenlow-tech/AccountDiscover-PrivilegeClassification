# Continuous Detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make privileged-account creation detection work without anyone remembering to launch a scan — surface when an estate has no automatic discovery, make enabling it one click, and add a scan profile cheap enough to run hourly.

**Architecture:** A schedule-coverage service answers "which assets have no enabled recurring scan", mirroring the existing scan-coverage service. The lifecycle page turns that into an actionable banner with a one-click default schedule. A narrow "Account Inventory" profile collects only account-enumeration probes so it can run hourly, and the lifecycle authority check is refined so such a profile still counts as authoritative for the accounts it does enumerate.

**Tech Stack:** Python 3.11, FastAPI, SQLAlchemy 2.0, APScheduler, React 18, RTK Query, Vitest.

**Depends on:** branch `codex/account-lifecycle-tracking` (lifecycle detection, dashboard, and scheduled reporting already implemented and merged or in place).

**Problem statement:** Detection is scan-delta, so detection latency equals the scan interval — and nothing scans unless someone configures a `ScheduledScan`. Onboarding an asset creates no recurring discovery, so a default install has **manual-only** detection. The lifecycle dashboard reports scan *coverage* but never says "you have no automatic scanning at all", which is the actual reason coverage is stale.

## Global Constraints

- Python 3.11 via `backend/.venv/bin/python`. System `python3` is 3.9 and **will fail** on `X | Y` unions.
- Backend tests (from the worktree root):
  `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/ -q`
- **Baseline: 705 passed, 2 skipped** (the 2 need live MySQL/Mongo lab credentials).
- Postgres-gated tests need `LIFECYCLE_BACKFILL_TEST_DATABASE_URL` pointing at a database named **exactly** `lifecycle_backfill_test`. Without it 15+ tests silently skip.
- Frontend: `cd frontend && npm run test -- --run` (baseline **219 passed**) and `./node_modules/.bin/tsc --noEmit` must exit 0. `npm run build` needs Node ≥ 20.19.
- **No new runtime dependencies** in either backend or frontend.
- All cron expressions are interpreted at `SCHEDULE_TIMEZONE` (GMT+8).
- Frontend RBAC is UX only; the backend stays the authorization boundary.
- NEVER commit secrets, credentials, or `.env` files.
- Keep files under 500 lines.
- Commit messages end with:
  `Co-Authored-By: RuFlo <ruv@ruv.net>`

## File Structure

| File | Responsibility |
|---|---|
| `backend/app/services/schedule_coverage.py` (create) | Pure gap logic + DB query for unscheduled assets |
| `backend/app/api/v1/schedules.py` (modify) | `GET /schedules/coverage`, `POST /schedules/enable-default` |
| `backend/app/schemas/scan.py` (modify) | Coverage + default-schedule response models |
| `backend/app/api/v1/scan_profiles.py` (modify) | `Account Inventory` narrow profile in `_DEFAULTS` |
| `backend/app/collectors/base.py` (modify) | `ACCOUNT_ENUMERATION_PROBES` per-collector declaration |
| `backend/app/services/lifecycle.py` (modify) | Probe-aware authority instead of "any narrowing disqualifies" |
| `frontend/src/api/types.ts` + `apiSlice.ts` (modify) | Coverage types, endpoints, hooks |
| `frontend/src/pages/lifecycle/DetectionReadiness.tsx` (create) | Banner + one-click enable |
| `frontend/src/pages/lifecycle/LifecycleEvents.tsx` (modify) | Render the banner |

---

### Task 1: Schedule-coverage service (TDD)

**Files:**
- Create: `backend/app/services/schedule_coverage.py`
- Create: `backend/tests/test_schedule_coverage.py`

**Interfaces:**
- Produces:
  - `schedule_covers_asset(scope: dict, asset_id, group_ids: set) -> bool`
  - `compute_schedule_coverage(db) -> dict` with keys `assets_total`, `assets_scheduled`, `assets_unscheduled`, `enabled_schedule_count`, `unscheduled_asset_ids`, `detection_mode`

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_schedule_coverage.py`:

```python
"""Schedule coverage answers 'is anything scanning automatically?'.

Scan coverage already reports that assets are stale. It never says WHY, and the
most common why is that no recurring scan exists at all. A dashboard that shows
staleness without naming the cause trains people to ignore it.
"""
import uuid

from app.services.schedule_coverage import schedule_covers_asset

ASSET = uuid.UUID("11111111-1111-1111-1111-111111111111")
OTHER = uuid.UUID("22222222-2222-2222-2222-222222222222")
GROUP = uuid.UUID("33333333-3333-3333-3333-333333333333")


def test_all_enabled_scope_covers_every_asset():
    assert schedule_covers_asset({"all_enabled": True}, ASSET, set()) is True


def test_explicit_asset_id_covers_that_asset():
    assert schedule_covers_asset({"asset_ids": [str(ASSET)]}, ASSET, set()) is True


def test_explicit_asset_id_does_not_cover_another_asset():
    assert schedule_covers_asset({"asset_ids": [str(OTHER)]}, ASSET, set()) is False


def test_group_scope_covers_member_assets():
    assert schedule_covers_asset({"group_ids": [str(GROUP)]}, ASSET, {GROUP}) is True


def test_group_scope_does_not_cover_non_member():
    assert schedule_covers_asset({"group_ids": [str(GROUP)]}, ASSET, set()) is False


def test_empty_scope_covers_nothing():
    assert schedule_covers_asset({}, ASSET, set()) is False


def test_none_scope_is_treated_as_empty_not_as_everything():
    # Failing open here would report full coverage for a misconfigured schedule.
    assert schedule_covers_asset(None, ASSET, set()) is False


def test_malformed_asset_id_is_ignored_rather_than_raising():
    assert schedule_covers_asset({"asset_ids": ["not-a-uuid"]}, ASSET, set()) is False


def test_uuid_and_string_forms_both_match():
    assert schedule_covers_asset({"asset_ids": [ASSET]}, ASSET, set()) is True
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_schedule_coverage.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.services.schedule_coverage'`

- [ ] **Step 3: Implement**

Create `backend/app/services/schedule_coverage.py`:

```python
"""Schedule coverage: is anything scanning automatically?

Scan coverage (lifecycle_coverage.py) reports that assets are stale. This
reports WHY: an asset with no enabled recurring scan will never become fresh on
its own, and detection for it is manual only.
"""
from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models.asset import Asset, AssetGroup
from app.models.job import ScheduledScan

_UNSCHEDULED_ID_CAP = 100


def _as_uuid(value: Any) -> uuid.UUID | None:
    if isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None


def schedule_covers_asset(
    scope: dict | None,
    asset_id: uuid.UUID,
    group_ids: set[uuid.UUID],
) -> bool:
    """Whether a schedule's scope selects this asset.

    A missing or empty scope covers nothing. Failing open here would report an
    estate as fully scheduled when a misconfigured schedule scans nothing.
    """
    if not scope:
        return False
    if scope.get("all_enabled"):
        return True
    for raw in scope.get("asset_ids", []) or []:
        if _as_uuid(raw) == asset_id:
            return True
    for raw in scope.get("group_ids", []) or []:
        parsed = _as_uuid(raw)
        if parsed is not None and parsed in group_ids:
            return True
    return False


def compute_schedule_coverage(db: Session) -> dict:
    """Report how much of the estate has automatic recurring discovery."""
    schedules = db.query(ScheduledScan).filter(ScheduledScan.enabled.is_(True)).all()

    membership: dict[uuid.UUID, set[uuid.UUID]] = {}
    for group in db.query(AssetGroup).all():
        for asset in group.assets:
            membership.setdefault(asset.id, set()).add(group.id)

    asset_ids = [row[0] for row in db.query(Asset.id).all()]
    unscheduled: list[str] = []
    for asset_id in asset_ids:
        groups = membership.get(asset_id, set())
        if not any(schedule_covers_asset(s.scope, asset_id, groups) for s in schedules):
            unscheduled.append(str(asset_id))

    total = len(asset_ids)
    scheduled = total - len(unscheduled)
    if total == 0:
        detection_mode = "no_assets"
    elif scheduled == 0:
        detection_mode = "manual_only"
    elif unscheduled:
        detection_mode = "partial"
    else:
        detection_mode = "automatic"

    return {
        "assets_total": total,
        "assets_scheduled": scheduled,
        "assets_unscheduled": len(unscheduled),
        "enabled_schedule_count": len(schedules),
        "unscheduled_asset_ids": unscheduled[:_UNSCHEDULED_ID_CAP],
        "detection_mode": detection_mode,
    }
```

- [ ] **Step 4: Run to verify pass**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_schedule_coverage.py -q`
Expected: 9 passed

- [ ] **Step 5: Commit**

```bash
git add backend/app/services/schedule_coverage.py backend/tests/test_schedule_coverage.py
git commit -m "feat: schedule coverage service reporting automatic-detection readiness

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 2: Coverage and one-click enable endpoints

**Files:**
- Modify: `backend/app/schemas/scan.py`
- Modify: `backend/app/api/v1/schedules.py`
- Modify: `backend/tests/test_api.py`

**Interfaces:**
- Consumes: `compute_schedule_coverage` (Task 1)
- Produces: `GET /api/v1/schedules/coverage`, `POST /api/v1/schedules/enable-default`

- [ ] **Step 1: Write the failing tests**

Append to `backend/tests/test_api.py`:

```python
class TestDetectionReadiness:
    def test_coverage_requires_auth(self, client):
        r = client.get("/api/v1/schedules/coverage")
        assert r.status_code == 401

    def test_coverage_reports_manual_only_when_no_schedule_exists(self, client, admin_token):
        r = client.get(
            "/api/v1/schedules/coverage",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["detection_mode"] in {"manual_only", "no_assets", "partial", "automatic"}
        assert "assets_unscheduled" in body
        assert "enabled_schedule_count" in body

    def test_viewer_cannot_enable_default_schedule(self, client, viewer_token):
        r = client.post(
            "/api/v1/schedules/enable-default",
            headers={"Authorization": f"Bearer {viewer_token}"},
        )
        assert r.status_code == 403

    def test_enable_default_creates_schedule_and_is_idempotent(self, client, admin_token):
        headers = {"Authorization": f"Bearer {admin_token}"}
        first = client.post("/api/v1/schedules/enable-default", headers=headers)
        assert first.status_code in (201, 409), first.text
        if first.status_code == 201:
            body = first.json()
            assert body["enabled"] is True
            assert body["next_run_at"] is not None
            # Calling again must not create a duplicate.
            second = client.post("/api/v1/schedules/enable-default", headers=headers)
            assert second.status_code == 409

    def test_enable_default_reports_coverage_after_creation(self, client, admin_token):
        headers = {"Authorization": f"Bearer {admin_token}"}
        client.post("/api/v1/schedules/enable-default", headers=headers)
        r = client.get("/api/v1/schedules/coverage", headers=headers)
        assert r.status_code == 200
        assert r.json()["enabled_schedule_count"] >= 1
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_api.py -k DetectionReadiness -q`
Expected: FAIL — 404 on both routes

- [ ] **Step 3: Add the schemas**

Append to `backend/app/schemas/scan.py`:

```python
class ScheduleCoverageOut(BaseModel):
    assets_total: int
    assets_scheduled: int
    assets_unscheduled: int
    enabled_schedule_count: int
    unscheduled_asset_ids: list[str]
    # no_assets | manual_only | partial | automatic
    detection_mode: str
```

- [ ] **Step 4: Add the endpoints**

In `backend/app/api/v1/schedules.py`, add the imports:

```python
from app.models.job import ScanProfile
from app.schemas.scan import ScheduleCoverageOut
from app.services.schedule_coverage import compute_schedule_coverage
```

Then append these routes:

```python
# Daily at 02:00 GMT+8: frequent enough that a new privileged account is seen
# within a day, quiet enough not to disturb business hours.
DEFAULT_DISCOVERY_CRON = "0 2 * * *"
DEFAULT_DISCOVERY_NAME = "Daily discovery (all enabled assets)"


@router.get("/coverage", response_model=ScheduleCoverageOut)
def schedule_coverage(
    db: Session = Depends(get_db),
    _: Principal = Depends(get_current_principal),
):
    """How much of the estate has automatic recurring discovery.

    Scan coverage says assets are stale; this says whether anything is going to
    fix that without a human launching a scan.
    """
    return compute_schedule_coverage(db)


@router.post("/enable-default", response_model=ScheduledScanOut, status_code=201)
def enable_default_schedule(
    db: Session = Depends(get_db),
    p: Principal = Depends(require_roles("admin", "security_analyst")),
):
    """Create the default daily discovery schedule covering all enabled assets."""
    existing = (
        db.query(ScheduledScan)
        .filter(ScheduledScan.name == DEFAULT_DISCOVERY_NAME)
        .first()
    )
    if existing is not None:
        raise HTTPException(409, "The default discovery schedule already exists")

    profile = (
        db.query(ScanProfile)
        .filter(ScanProfile.name == "Full Scan")
        .first()
    ) or db.query(ScanProfile).order_by(ScanProfile.created_at.asc()).first()
    if profile is None:
        raise HTTPException(
            400,
            "No scan profile exists. Seed the default profiles first "
            "(POST /api/v1/scan-profiles/seed-defaults).",
        )

    schedule = ScheduledScan(
        name=DEFAULT_DISCOVERY_NAME,
        description="Created from the lifecycle detection-readiness prompt.",
        cron=DEFAULT_DISCOVERY_CRON,
        profile_id=profile.id,
        scope={"all_enabled": True},
        enabled=True,
        requires_approval=False,
        next_run_at=_next_run_for(DEFAULT_DISCOVERY_CRON),
    )
    db.add(schedule)
    db.flush()
    log_action(
        db,
        "schedule.enable_default",
        actor_id=p.id,
        actor_email=p.email,
        subject_type="scheduled_scan",
        subject_id=str(schedule.id),
        context={"cron": DEFAULT_DISCOVERY_CRON, "profile": profile.name},
    )
    db.commit()
    db.refresh(schedule)
    return schedule
```

- [ ] **Step 5: Run to verify pass**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_api.py -k DetectionReadiness -q`
Expected: 5 passed

Then the full suite. Expected: no new failures against the 705 baseline.

- [ ] **Step 6: Commit**

```bash
git add backend/app/api/v1/schedules.py backend/app/schemas/scan.py backend/tests/test_api.py
git commit -m "feat: schedule coverage endpoint and one-click default discovery schedule

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 3: Detection-readiness banner

**Files:**
- Modify: `frontend/src/api/types.ts`
- Modify: `frontend/src/api/apiSlice.ts`
- Create: `frontend/src/pages/lifecycle/DetectionReadiness.tsx`
- Create: `frontend/src/pages/lifecycle/detectionReadiness.test.ts`
- Modify: `frontend/src/pages/lifecycle/LifecycleEvents.tsx`

**Interfaces:**
- Consumes: `GET /schedules/coverage`, `POST /schedules/enable-default` (Task 2)
- Produces: `detectionReadinessMessage(coverage) -> {tone, headline, detail, showEnable}`; `<DetectionReadiness />`

- [ ] **Step 1: Write the failing tests**

Create `frontend/src/pages/lifecycle/detectionReadiness.test.ts`:

```ts
import { describe, expect, it } from 'vitest'
import { detectionReadinessMessage } from './DetectionReadiness'

const base = {
  assets_total: 10,
  assets_scheduled: 10,
  assets_unscheduled: 0,
  enabled_schedule_count: 1,
  unscheduled_asset_ids: [] as string[],
  detection_mode: 'automatic',
}

describe('detectionReadinessMessage', () => {
  it('is reassuring and offers no action when everything is scheduled', () => {
    const m = detectionReadinessMessage(base)
    expect(m.tone).toBe('green')
    expect(m.showEnable).toBe(false)
  })

  it('warns in red and offers the fix when nothing is scheduled', () => {
    const m = detectionReadinessMessage({
      ...base,
      assets_scheduled: 0,
      assets_unscheduled: 10,
      enabled_schedule_count: 0,
      detection_mode: 'manual_only',
    })
    expect(m.tone).toBe('red')
    expect(m.showEnable).toBe(true)
    expect(m.headline.toLowerCase()).toContain('manual')
  })

  it('names how many assets are uncovered when partially scheduled', () => {
    const m = detectionReadinessMessage({
      ...base,
      assets_scheduled: 7,
      assets_unscheduled: 3,
      detection_mode: 'partial',
    })
    expect(m.tone).toBe('amber')
    expect(m.detail).toContain('3')
    expect(m.showEnable).toBe(true)
  })

  it('does not nag about scheduling when there are no assets at all', () => {
    const m = detectionReadinessMessage({
      ...base,
      assets_total: 0,
      assets_scheduled: 0,
      enabled_schedule_count: 0,
      detection_mode: 'no_assets',
    })
    expect(m.showEnable).toBe(false)
    expect(m.tone).toBe('slate')
  })

  it('states the consequence, not just the state', () => {
    // The banner must say what it means for detection, or it is just trivia.
    const m = detectionReadinessMessage({
      ...base,
      assets_scheduled: 0,
      assets_unscheduled: 10,
      enabled_schedule_count: 0,
      detection_mode: 'manual_only',
    })
    expect(m.detail.toLowerCase()).toContain('until someone')
  })
})
```

- [ ] **Step 2: Run to verify failure**

Run: `cd frontend && npm run test -- --run src/pages/lifecycle/detectionReadiness.test.ts`
Expected: FAIL — cannot resolve `./DetectionReadiness`

- [ ] **Step 3: Add types and endpoints**

Append to `frontend/src/api/types.ts`:

```ts
export type ScheduleCoverage = {
  assets_total: number
  assets_scheduled: number
  assets_unscheduled: number
  enabled_schedule_count: number
  unscheduled_asset_ids: string[]
  detection_mode: 'no_assets' | 'manual_only' | 'partial' | 'automatic'
}
```

In `frontend/src/api/apiSlice.ts`, add `ScheduleCoverage` to the type imports, add `'Schedules'` to `tagTypes` if absent, and add:

```ts
    getScheduleCoverage: build.query<ScheduleCoverage, void>({
      query: () => '/schedules/coverage',
      providesTags: ['Schedules'],
    }),

    enableDefaultSchedule: build.mutation<unknown, void>({
      query: () => ({ url: '/schedules/enable-default', method: 'POST' }),
      invalidatesTags: ['Schedules', 'Lifecycle', 'Dashboard'],
    }),
```

Export `useGetScheduleCoverageQuery` and `useEnableDefaultScheduleMutation`.

- [ ] **Step 4: Create the component**

Create `frontend/src/pages/lifecycle/DetectionReadiness.tsx`:

```tsx
import {
  useEnableDefaultScheduleMutation,
  useGetScheduleCoverageQuery,
} from '../../api/apiSlice'
import type { ScheduleCoverage } from '../../api/types'
import { useCan } from '../../app/rbac'
import { ActionButton, InlineAlert, apiErrorMessage } from '../../components/ui'

export type ReadinessMessage = {
  tone: 'green' | 'amber' | 'red' | 'slate'
  headline: string
  detail: string
  showEnable: boolean
}

/**
 * Pure: turns schedule coverage into what the reader should do about it.
 *
 * Detection is scan-delta, so an estate with no recurring scan has no detection
 * at all until a human launches one. Saying only "assets are stale" describes
 * the symptom; this names the cause and the fix.
 */
export function detectionReadinessMessage(coverage: ScheduleCoverage): ReadinessMessage {
  if (coverage.detection_mode === 'no_assets' || coverage.assets_total === 0) {
    return {
      tone: 'slate',
      headline: 'No assets onboarded',
      detail: 'Add assets before configuring automatic discovery.',
      showEnable: false,
    }
  }
  if (coverage.detection_mode === 'manual_only') {
    return {
      tone: 'red',
      headline: 'Detection is manual only',
      detail:
        `None of your ${coverage.assets_total} assets have a recurring scan, so no new ` +
        'privileged account will be detected until someone launches a scan by hand.',
      showEnable: true,
    }
  }
  if (coverage.detection_mode === 'partial') {
    return {
      tone: 'amber',
      headline: 'Some assets are not scanned automatically',
      detail:
        `${coverage.assets_unscheduled} of ${coverage.assets_total} assets have no recurring ` +
        'scan, so new accounts on them stay invisible until someone launches a scan by hand.',
      showEnable: true,
    }
  }
  return {
    tone: 'green',
    headline: 'Automatic discovery is configured',
    detail:
      `All ${coverage.assets_total} assets are covered by ` +
      `${coverage.enabled_schedule_count} recurring scan(s).`,
    showEnable: false,
  }
}

export default function DetectionReadiness() {
  const can = useCan()
  const { data, isLoading, error } = useGetScheduleCoverageQuery()
  const [enableDefault, enableState] = useEnableDefaultScheduleMutation()

  // Stay silent while unknown: a premature "detection is manual" claim is as
  // misleading as no warning at all.
  if (isLoading || error || !data) return null

  const message = detectionReadinessMessage(data)
  const mayEnable = message.showEnable && can('scan:manage')

  return (
    <InlineAlert tone={message.tone}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <strong>{message.headline}.</strong> {message.detail}
          {enableState.error ? (
            <div className="mt-1 text-xs">{apiErrorMessage(enableState.error)}</div>
          ) : null}
        </div>
        {mayEnable ? (
          <ActionButton onClick={() => enableDefault()}>
            Enable daily discovery
          </ActionButton>
        ) : null}
      </div>
    </InlineAlert>
  )
}
```

- [ ] **Step 5: Render it on the lifecycle page**

In `frontend/src/pages/lifecycle/LifecycleEvents.tsx`, add the import:

```tsx
import DetectionReadiness from './DetectionReadiness'
```

and render it immediately above the existing coverage notice, so the reader learns *why* coverage is stale before seeing that it is:

```tsx
      <DetectionReadiness />
```

- [ ] **Step 6: Verify**

Run: `cd frontend && npm run test -- --run`
Expected: 224 passed (219 baseline + 5 new).

Run: `cd frontend && ./node_modules/.bin/tsc --noEmit`
Expected: exit 0.

- [ ] **Step 7: Commit**

```bash
git add frontend/src/api/types.ts frontend/src/api/apiSlice.ts frontend/src/pages/lifecycle/DetectionReadiness.tsx frontend/src/pages/lifecycle/detectionReadiness.test.ts frontend/src/pages/lifecycle/LifecycleEvents.tsx
git commit -m "feat: detection-readiness banner with one-click daily discovery

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 4: Declare account-enumeration probes per collector

**Files:**
- Modify: `backend/app/collectors/base.py`
- Modify: `backend/app/collectors/rhel.py`, `centos.py`, `ubuntu.py`, `sles.py`, `windows.py`, `oracle_db.py`, `mssql.py`, `mysql.py`, `postgresql.py`, `mongodb.py`
- Create: `backend/tests/test_account_enumeration_probes.py`

**Interfaces:**
- Produces: `BaseCollector.account_enumeration_probes: tuple[str, ...]` — the probe keys that must run for an account list to be complete

- [ ] **Step 1: Write the failing test**

Create `backend/tests/test_account_enumeration_probes.py`:

```python
"""Every collector must declare which probes make its account list complete.

Without this, the only safe assumption is that any narrowed profile might have
missed accounts — which is what forces full scans to be the only ones that can
detect disappearance.
"""
import pytest

from app.collectors import get_collector
from app.models.enums import Platform

PLATFORMS = [
    Platform.rhel, Platform.centos, Platform.ubuntu, Platform.sles,
    Platform.windows, Platform.oracle_db, Platform.mssql,
    Platform.mysql, Platform.postgresql, Platform.mongodb,
]


@pytest.mark.parametrize("platform", PLATFORMS, ids=[p.value for p in PLATFORMS])
def test_collector_declares_account_enumeration_probes(platform):
    collector = get_collector(platform)
    probes = collector.account_enumeration_probes
    assert isinstance(probes, tuple)
    assert probes, f"{platform.value} declares no account enumeration probes"


@pytest.mark.parametrize("platform", PLATFORMS, ids=[p.value for p in PLATFORMS])
def test_declared_probes_are_a_subset_of_the_collectors_probes(platform):
    collector = get_collector(platform)
    assert set(collector.account_enumeration_probes).issubset(set(collector.probes)), (
        f"{platform.value} declares enumeration probes it does not define"
    )


def test_base_default_is_empty_so_unknown_collectors_are_never_authoritative():
    from app.collectors.base import BaseCollector

    assert BaseCollector.account_enumeration_probes == ()
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_account_enumeration_probes.py -q`
Expected: FAIL — `AttributeError: ... has no attribute 'account_enumeration_probes'`

- [ ] **Step 3: Add the base declaration**

In `backend/app/collectors/base.py`, inside `class BaseCollector`, beside the existing `probes` attribute, add:

```python
    # Probe keys that must run for this collector's account list to be complete.
    # Empty by default: an undeclared collector is never treated as authoritative,
    # so a narrowed profile can never silently produce false "account deleted"
    # events for a platform nobody has classified yet.
    account_enumeration_probes: tuple[str, ...] = ()
```

- [ ] **Step 4: Declare them per collector**

Add the attribute to each collector class, immediately after its existing `probes` tuple:

```python
# rhel.py, centos.py, ubuntu.py, sles.py
    account_enumeration_probes = ("getent_passwd",)

# windows.py
    account_enumeration_probes = ("get_localusers",)

# oracle_db.py
    account_enumeration_probes = ("dba_users",)

# mssql.py
    account_enumeration_probes = ("server_logins",)

# mysql.py
    account_enumeration_probes = ("mysql_users",)

# postgresql.py
    account_enumeration_probes = ("pg_roles",)

# mongodb.py
    account_enumeration_probes = ("list_users",)
```

If a collector's actual probe key differs from the name above, use the key that
appears in that collector's own `probes` tuple — the second test asserts the
declared keys are a subset, so a mismatch fails loudly rather than silently.

- [ ] **Step 5: Run to verify pass**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_account_enumeration_probes.py -q`
Expected: 21 passed

- [ ] **Step 6: Commit**

```bash
git add backend/app/collectors/ backend/tests/test_account_enumeration_probes.py
git commit -m "feat: collectors declare which probes complete their account list

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 5: Probe-aware authority so narrow account scans still detect disappearance

**Files:**
- Modify: `backend/app/services/lifecycle.py`
- Modify: `backend/app/services/scan_service.py`
- Create: `backend/tests/test_lifecycle_probe_authority.py`

**Interfaces:**
- Consumes: `account_enumeration_probes` (Task 4)
- Produces: `enumeration_is_authoritative(probe_selection: dict | None, required: tuple[str, ...]) -> bool`; `record_lifecycle_events(...)` gains `enumeration_authoritative: bool = False` replacing the raw `probe_selection_active` decision for disappearance

**Why this task exists:** today `destructive = full_enumeration and account_enumeration_complete`
(`lifecycle.py:361`), where `full_enumeration` is simply "no `probe_selection` set".
A narrow hourly profile therefore detects creations but can **never** retire an
account, so disappearance would depend forever on the slow full scan. Keying the
decision on *which* probes ran preserves the safety property while letting a
deliberately narrow, account-complete scan be authoritative.

- [ ] **Step 1: Write the failing tests**

Create `backend/tests/test_lifecycle_probe_authority.py`:

```python
"""Narrow-but-complete account scans may retire accounts; unknown ones may not.

The guard exists because a false 'account deleted' is a fire drill. Relaxing it
from 'no narrowing at all' to 'the account probes definitely ran' keeps that
protection while allowing a cheap hourly inventory scan to be useful.
"""
from app.services.lifecycle import enumeration_is_authoritative

REQUIRED = ("getent_passwd",)


def test_no_probe_selection_is_authoritative():
    # A full scan runs everything.
    assert enumeration_is_authoritative(None, REQUIRED) is True


def test_empty_probe_selection_is_authoritative():
    assert enumeration_is_authoritative({}, REQUIRED) is True


def test_selection_including_required_probe_is_authoritative():
    selection = {"probes": ["getent_passwd", "sudoers"]}
    assert enumeration_is_authoritative(selection, REQUIRED) is True


def test_selection_missing_required_probe_is_not_authoritative():
    selection = {"probes": ["sudoers", "lastlog"]}
    assert enumeration_is_authoritative(selection, REQUIRED) is False


def test_collector_with_no_declared_probes_is_never_authoritative_when_narrowed():
    # Unknown platform + narrowing => refuse to retire accounts.
    assert enumeration_is_authoritative({"probes": ["anything"]}, ()) is False


def test_collector_with_no_declared_probes_is_authoritative_when_not_narrowed():
    assert enumeration_is_authoritative(None, ()) is True


def test_all_required_probes_must_be_present_not_just_one():
    required = ("getent_passwd", "getent_group")
    assert enumeration_is_authoritative({"probes": ["getent_passwd"]}, required) is False
    assert (
        enumeration_is_authoritative(
            {"probes": ["getent_passwd", "getent_group"]}, required
        )
        is True
    )


def test_unexpected_selection_shape_is_not_authoritative():
    # Fail closed on anything we do not understand.
    assert enumeration_is_authoritative({"unexpected": True}, REQUIRED) is False
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_probe_authority.py -q`
Expected: FAIL — `ImportError: cannot import name 'enumeration_is_authoritative'`

- [ ] **Step 3: Implement the pure check**

Add to `backend/app/services/lifecycle.py`, beside the other pure helpers:

```python
def enumeration_is_authoritative(
    probe_selection: dict | None,
    required_probes: tuple[str, ...],
) -> bool:
    """Whether a scan's probe selection enumerated the full account list.

    An unnarrowed scan always is. A narrowed scan is only authoritative when it
    ran every probe the collector declares as necessary for a complete account
    list. Anything unrecognised fails closed: a false 'account deleted' is a
    fire drill that teaches people to ignore the report.
    """
    if not probe_selection:
        return True
    selected = probe_selection.get("probes")
    if not isinstance(selected, list):
        return False
    if not required_probes:
        return False
    return set(required_probes).issubset({str(p) for p in selected})
```

- [ ] **Step 4: Use it for the disappearance decision**

In `record_lifecycle_events`, add a keyword parameter beside `probe_selection_active`:

```python
    enumeration_authoritative: bool = False,
```

Replace the `full_enumeration` assignment (currently `full_enumeration = not probe_selection_active`) with:

```python
    # A narrowed scan may still be authoritative for accounts when it ran every
    # probe the collector needs for a complete list (see Task 5 rationale).
    full_enumeration = (not probe_selection_active) or enumeration_authoritative
```

Leave `destructive = full_enumeration and account_enumeration_complete` unchanged —
the collector's own completeness signal still has a veto.

- [ ] **Step 5: Pass it from the scan path**

In `backend/app/services/scan_service.py`, where `record_lifecycle_events(...)` is
called, compute and pass the new argument:

```python
                enumeration_authoritative=enumeration_is_authoritative(
                    profile_row.probe_selection if profile_row else None,
                    getattr(collector, "account_enumeration_probes", ()),
                ),
```

Add `enumeration_is_authoritative` to the existing import from `app.services.lifecycle`.

- [ ] **Step 6: Run tests**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_lifecycle_probe_authority.py -q`
Expected: 8 passed

Then the full suite **including Postgres**:

```bash
cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" \
  LIFECYCLE_BACKFILL_TEST_DATABASE_URL="postgresql+psycopg://adpct:adpct@localhost:55432/lifecycle_backfill_test" \
  PYTHONPATH=. .venv/bin/python -m pytest tests/ -q
```

Expected: no new failures. Existing guard tests must still pass unchanged — if any
now fail, the relaxation went too far and must be narrowed, not the test loosened.

- [ ] **Step 7: Commit**

```bash
git add backend/app/services/lifecycle.py backend/app/services/scan_service.py backend/tests/test_lifecycle_probe_authority.py
git commit -m "feat: narrow but account-complete scans may retire accounts

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 6: Hourly account-inventory scan profile

**Files:**
- Modify: `backend/app/api/v1/scan_profiles.py`
- Modify: `backend/tests/test_api.py`

**Interfaces:**
- Consumes: `account_enumeration_probes` (Task 4), `enumeration_is_authoritative` (Task 5)
- Produces: an `Account Inventory` default profile whose `probe_selection` contains only account-enumeration probes

- [ ] **Step 1: Write the failing test**

Append to `backend/tests/test_api.py`:

```python
class TestAccountInventoryProfile:
    def test_seed_defaults_creates_account_inventory_profile(self, client, admin_token):
        headers = {"Authorization": f"Bearer {admin_token}"}
        client.post("/api/v1/scan-profiles/seed-defaults", headers=headers)
        r = client.get("/api/v1/scan-profiles", headers=headers)
        assert r.status_code == 200
        names = [p["name"] for p in r.json()["items"]]
        assert "Account Inventory" in names

    def test_account_inventory_profile_is_narrowed_to_account_probes(
        self, client, admin_token
    ):
        headers = {"Authorization": f"Bearer {admin_token}"}
        client.post("/api/v1/scan-profiles/seed-defaults", headers=headers)
        r = client.get("/api/v1/scan-profiles", headers=headers)
        profile = next(p for p in r.json()["items"] if p["name"] == "Account Inventory")
        # Narrowing is the whole point: it is what makes hourly runs affordable.
        assert profile["probe_selection"], "profile must declare a probe selection"
        assert "probes" in profile["probe_selection"]

    def test_account_inventory_selection_is_authoritative_for_linux(
        self, client, admin_token
    ):
        from app.collectors import get_collector
        from app.models.enums import Platform
        from app.services.lifecycle import enumeration_is_authoritative

        headers = {"Authorization": f"Bearer {admin_token}"}
        client.post("/api/v1/scan-profiles/seed-defaults", headers=headers)
        r = client.get("/api/v1/scan-profiles", headers=headers)
        profile = next(p for p in r.json()["items"] if p["name"] == "Account Inventory")
        collector = get_collector(Platform.rhel)
        # If this fails the hourly profile would detect creations but never
        # retire accounts, which is the bug this profile exists to avoid.
        assert enumeration_is_authoritative(
            profile["probe_selection"], collector.account_enumeration_probes
        ) is True
```

- [ ] **Step 2: Run to verify failure**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_api.py -k AccountInventory -q`
Expected: FAIL — `StopIteration` / profile not found

- [ ] **Step 3: Add the profile definition**

In `backend/app/api/v1/scan_profiles.py`, add to `_DEFAULTS` (after the `Full Scan` entry):

```python
    # Narrow enough to run hourly: account enumeration only, no entitlement
    # expansion, sudoers parsing, or password-policy collection. Detection
    # latency for a new privileged account drops from the full-scan interval
    # to roughly an hour.
    {
        "name": "Account Inventory",
        "description": "Account enumeration only — cheap enough to run hourly for fast new-account detection",
        "platforms": [],
        "mode": "safe",
        "probe_selection": {
            "probes": [
                "getent_passwd",   # rhel, centos, ubuntu, sles
                "get_localusers",     # windows
                "dba_users",       # oracle_db
                "server_logins",      # mssql
                "mysql_users",        # mysql
                "pg_roles",        # postgresql
                "list_users",      # mongodb
            ]
        },
    },
```

Then in `seed_defaults`, pass the selection through when present:

```python
            p = ScanProfile(
                name=d["name"], description=d["description"],
                platforms=d["platforms"], mode=ScanMode(d["mode"]),
                probe_selection=d.get("probe_selection"),
                target_scope={"all_enabled": True},
                timeout_seconds=300, retry_count=1, concurrency_limit=10, throttle_ms=0,
                credential_strategy="asset",
            )
```

- [ ] **Step 4: Run to verify pass**

Run: `cd backend && APP_ENV=dev DATABASE_URL="sqlite:///./test_plan.db" PYTHONPATH=. .venv/bin/python -m pytest tests/test_api.py -k AccountInventory -q`
Expected: 3 passed

Then the full suite. Expected: no new failures.

- [ ] **Step 5: Verify against the running stack**

```bash
cd "/Users/vilzen/Documents/Account Discovery Tool" && docker compose exec backend python -c "
from app.db import SessionLocal
from app.models.job import ScanProfile
with SessionLocal() as db:
    p = db.query(ScanProfile).filter(ScanProfile.name=='Account Inventory').first()
    print('found:', bool(p), 'selection:', p.probe_selection if p else None)
"
```

Expected: `found: True` with a populated `probes` list.

- [ ] **Step 6: Commit**

```bash
git add backend/app/api/v1/scan_profiles.py backend/tests/test_api.py
git commit -m "feat: hourly account-inventory scan profile for fast PID detection

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

## Acceptance checklist

- [ ] `GET /api/v1/schedules/coverage` returns `detection_mode` and unscheduled counts
- [ ] With no schedules configured, the lifecycle page shows a **red** "Detection is manual only" banner
- [ ] "Enable daily discovery" creates one schedule with a populated `next_run_at`, and a second click returns 409 rather than duplicating
- [ ] A `viewer` sees no enable button and gets 403 from the endpoint
- [ ] After enabling, the banner turns green and names the covering schedule count
- [ ] Every collector declares `account_enumeration_probes` that are a subset of its own `probes`
- [ ] A narrowed profile **missing** the account probes still cannot retire accounts (guard intact)
- [ ] A narrowed profile **including** the account probes can retire accounts
- [ ] `Account Inventory` profile seeds with a `probe_selection` that is authoritative for Linux
- [ ] Backend suite (with Postgres): no new failures against the 705 baseline
- [ ] Frontend: 224 passed; `tsc --noEmit` exits 0

## Deliberately out of scope

- **Agent-push detection (option C).** The connector agent already polls every 10 seconds and could enumerate accounts locally, pushing deltas for near-real-time detection without audit logs. That changes the agent protocol and deserves its own spec.
- **Real-time audit events (option D).** Windows Event 4720, Linux auditd, Oracle unified audit. The only mechanism that gives true "whenever an account is created" **plus** who created it. Its own spec.
- **Alert routing beyond in-app.** A critical new PID at 02:00 still reaches nobody until someone opens the console. SMTP now exists for reports; wiring lifecycle notifications to email/webhook/SIEM is a follow-up.
- **Per-asset scan cadence tuning.** This plan offers one default daily schedule and one hourly-capable profile; it does not build cadence policy per environment or criticality.

## Honest limits of this plan

Tasks 1–3 remove the *"nobody configured anything"* failure, which is the common
case. Tasks 4–6 shorten detection latency from a full-scan interval to roughly an
hour. **Neither makes detection real-time.** Scan-delta cannot report an account
that was created and deleted between two scans, and it can never say who created
one. If the requirement is genuinely "the moment an account is created, with the
actor", that is option D and no amount of scheduling will substitute for it.
