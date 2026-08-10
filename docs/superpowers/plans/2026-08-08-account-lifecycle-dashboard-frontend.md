# Account Lifecycle Dashboard (Frontend) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Surface account lifecycle events in the console — a creations-over-time chart split normal vs PID, a filterable event table with disposition actions, suppression-rule management, and dashboard tiles that never show a count without its coverage.

**Architecture:** RTK Query endpoints added to the existing `apiSlice`, a pure geometry function that turns the metrics timeseries into SVG paths (unit-tested with Vitest), and pages built from the existing `EnterpriseDesign` primitives. No charting dependency is added — the chart is hand-rolled SVG isolated in one component so it can be swapped later.

**Tech Stack:** React 18, TypeScript, Redux Toolkit Query, React Router, Tailwind, Vite, Vitest.

**Depends on:** Plan `2026-08-08-account-lifecycle-detection-backend.md` must be complete — this plan consumes `/api/v1/lifecycle/*` and `/api/v1/expected-accounts`.

**Source spec:** `docs/superpowers/specs/2026-08-08-account-lifecycle-tracking-design.md`

## Global Constraints

- Frontend root is `frontend/`. All paths below are relative to the repo root.
- Verify command after every task: `cd frontend && npm run build` (runs `tsc` then `vite build`). It must exit 0.
- Test command (after Task 1): `cd frontend && npm run test -- --run`
- Lint: `cd frontend && npm run lint` must not introduce new errors.
- **No new runtime dependencies.** Vitest and `@vitest/coverage-v8` are `devDependencies` only — they never ship in the bundle. The chart is hand-rolled SVG on purpose.
- Import UI primitives from `../../components/ui` (which re-exports `EnterpriseDesign`), never from `EnterpriseDesign` directly in pages.
- Frontend RBAC is **UX only** — the backend remains the authorization boundary. Hiding a button is never a substitute for the API's `require_roles`.
- Money/counts are never rendered without coverage context; see Task 4.
- NEVER commit secrets, credentials, or `.env` files.
- Keep files under 500 lines.
- Commit messages end with:
  `Co-Authored-By: RuFlo <ruv@ruv.net>`

## File Structure

| File | Responsibility |
|---|---|
| `frontend/package.json` (modify) | Vitest devDependency + `test` script |
| `frontend/vitest.config.ts` (create) | Vitest config |
| `frontend/src/api/types.ts` (modify) | `LifecycleEvent`, `LifecycleMetrics`, `ExpectedAccountRule` types |
| `frontend/src/api/apiSlice.ts` (modify) | Lifecycle + expected-account endpoints, `Lifecycle` tag |
| `frontend/src/app/rbac.ts` (modify) | `lifecycle:dispose` permission |
| `frontend/src/pages/lifecycle/chartGeometry.ts` (create) | **Pure** SVG path math |
| `frontend/src/pages/lifecycle/chartGeometry.test.ts` (create) | Geometry unit tests |
| `frontend/src/pages/lifecycle/LifecycleChart.tsx` (create) | SVG chart component |
| `frontend/src/pages/lifecycle/CoverageNotice.tsx` (create) | Coverage banner + tiles |
| `frontend/src/pages/lifecycle/LifecycleEvents.tsx` (create) | Main page: chart, filters, table, disposition |
| `frontend/src/pages/lifecycle/ExpectedAccounts.tsx` (create) | Suppression-rule management |
| `frontend/src/pages/Dashboard.tsx` (modify) | Two lifecycle tiles |
| `frontend/src/components/AppShell.tsx` (modify) | Nav entries |
| `frontend/src/App.tsx` (modify) | Routes |

---

### Task 1: Test tooling, API types, and endpoints

**Files:**
- Modify: `frontend/package.json`
- Create: `frontend/vitest.config.ts`
- Modify: `frontend/src/api/types.ts`
- Modify: `frontend/src/api/apiSlice.ts`
- Modify: `frontend/src/app/rbac.ts`

**Interfaces:**
- Produces: types `LifecycleEvent`, `LifecycleMetrics`, `LifecycleCoverage`, `ExpectedAccountRule`, `ExpectedAccountRuleCreate`; hooks `useGetLifecycleEventsQuery`, `useGetLifecycleMetricsQuery`, `useSetDispositionMutation`, `useSetDispositionBulkMutation`, `useGetExpectedAccountsQuery`, `useCreateExpectedAccountMutation`, `useDeactivateExpectedAccountMutation`; permission `'lifecycle:dispose'`

- [ ] **Step 1: Install Vitest**

Run:

```bash
cd frontend && npm install --save-dev vitest@^2.1.8
```

- [ ] **Step 2: Add the test script**

In `frontend/package.json`, add to `"scripts"`:

```json
    "test": "vitest"
```

- [ ] **Step 3: Create the Vitest config**

Create `frontend/vitest.config.ts`:

```ts
import { defineConfig } from 'vitest/config'

export default defineConfig({
  test: {
    // Pure logic only — no DOM environment needed. Geometry is math, and math
    // is the part of a chart that silently renders wrong without tests.
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
})
```

- [ ] **Step 4: Verify the runner works**

Run: `cd frontend && npm run test -- --run`
Expected: exits 0 with "No test files found" (no tests exist yet).

- [ ] **Step 5: Add the API types**

Append to `frontend/src/api/types.ts`:

```ts
export type LifecycleEventType =
  | 'baseline'
  | 'created'
  | 'disappeared'
  | 'reappeared'
  | 'renamed'

export type EventDisposition =
  | 'pending'
  | 'not_applicable'
  | 'not_reviewed_backfill'
  | 'auto_suppressed'
  | 'expected_provisioned'
  | 'unauthorized_revoked'
  | 'false_positive_rename'
  | 'accepted_risk'

export type EventRisk = 'critical' | 'high' | 'medium' | 'low'

export type LifecycleEvent = {
  id: string
  account_id: string | null
  asset_id: string | null
  account_name: string
  previous_account_name: string | null
  auth_source: string
  platform: string
  native_id: string | null
  event_type: LifecycleEventType
  detected_at: string
  privilege_classification_at_event: string
  is_privileged_at_event: boolean
  principal_type_at_event: string
  enabled_status_at_event: string
  asset_criticality_at_event: string | null
  asset_environment_at_event: string | null
  risk_at_event: EventRisk
  collection_mode: string | null
  disposition: EventDisposition
  disposition_at: string | null
  disposition_by: string | null
  disposition_note: string | null
  ticket_reference: string | null
}

export type LifecycleCoverage = {
  sla_days: number
  assets_total: number
  assets_in_sla: number
  assets_stale: number
  assets_never_scanned: number
  coverage_pct: number
  stale_asset_ids: string[]
}

export type LifecycleTimeseriesPoint = {
  date: string
  normal: number
  privileged: number
}

export type LifecycleMetrics = {
  window_days: number
  totals: {
    created: number
    created_privileged: number
    created_normal: number
    disappeared: number
    renamed: number
    pending: number
    pending_privileged: number
  }
  by_risk: Record<EventRisk, number>
  by_scope: Record<'os' | 'db', { created: number; privileged: number }>
  by_platform: Array<{ platform: string; created: number; privileged: number }>
  timeseries: LifecycleTimeseriesPoint[]
  coverage: LifecycleCoverage
}

export type DispositionRequest = {
  disposition: Exclude<
    EventDisposition,
    'pending' | 'not_applicable' | 'not_reviewed_backfill' | 'auto_suppressed'
  >
  note?: string | null
  ticket_reference?: string | null
}

export type ExpectedAccountRule = {
  id: string
  name: string
  description: string | null
  scope: string
  target: Record<string, unknown>
  account_name_glob: string
  match_principal_types: string[] | null
  approved_by: string
  approved_at: string
  expires_at: string | null
  active: boolean
}

export type ExpectedAccountRuleCreate = {
  name: string
  description?: string | null
  scope: string
  target?: Record<string, unknown>
  account_name_glob: string
  match_principal_types?: string[] | null
  approved_by: string
  expires_at?: string | null
}
```

- [ ] **Step 6: Add the endpoints**

In `frontend/src/api/apiSlice.ts`, add the new types to the existing type import block:

```ts
  LifecycleEvent,
  LifecycleMetrics,
  DispositionRequest,
  ExpectedAccountRule,
  ExpectedAccountRuleCreate,
```

Add `'Lifecycle'` and `'ExpectedAccounts'` to `tagTypes`:

```ts
  tagTypes: ['Scans', 'Scan', 'Assets', 'Accounts', 'Profiles', 'Tags', 'Connectors', 'Credentials', 'Dashboard', 'Findings', 'Policies', 'Users', 'Lifecycle', 'ExpectedAccounts'],
```

Add these endpoints inside `endpoints: (build) => ({ ... })`:

```ts
    getLifecycleEvents: build.query<Page<LifecycleEvent>, Record<string, unknown> | void>({
      query: (params) => ({ url: '/lifecycle/events', params: params ?? { limit: 50 } }),
      providesTags: ['Lifecycle'],
    }),

    getLifecycleMetrics: build.query<LifecycleMetrics, { window_days?: number } | void>({
      query: (params) => ({ url: '/lifecycle/metrics', params: params ?? {} }),
      providesTags: ['Lifecycle'],
    }),

    setDisposition: build.mutation<LifecycleEvent, { id: string; body: DispositionRequest }>({
      query: ({ id, body }) => ({
        url: `/lifecycle/events/${id}/disposition`,
        method: 'POST',
        body,
      }),
      invalidatesTags: ['Lifecycle', 'Dashboard'],
    }),

    setDispositionBulk: build.mutation<
      { updated: number },
      DispositionRequest & { event_ids: string[] }
    >({
      query: (body) => ({ url: '/lifecycle/events/disposition-bulk', method: 'POST', body }),
      invalidatesTags: ['Lifecycle', 'Dashboard'],
    }),

    getExpectedAccounts: build.query<Page<ExpectedAccountRule>, Record<string, unknown> | void>({
      query: (params) => ({ url: '/expected-accounts', params: params ?? { limit: 100 } }),
      providesTags: ['ExpectedAccounts'],
    }),

    createExpectedAccount: build.mutation<ExpectedAccountRule, ExpectedAccountRuleCreate>({
      query: (body) => ({ url: '/expected-accounts', method: 'POST', body }),
      invalidatesTags: ['ExpectedAccounts', 'Lifecycle'],
    }),

    deactivateExpectedAccount: build.mutation<void, string>({
      query: (id) => ({ url: `/expected-accounts/${id}`, method: 'DELETE' }),
      invalidatesTags: ['ExpectedAccounts'],
    }),
```

Add the hooks to the exported destructuring block at the end of the file:

```ts
  useGetLifecycleEventsQuery,
  useGetLifecycleMetricsQuery,
  useSetDispositionMutation,
  useSetDispositionBulkMutation,
  useGetExpectedAccountsQuery,
  useCreateExpectedAccountMutation,
  useDeactivateExpectedAccountMutation,
```

- [ ] **Step 7: Add the RBAC permission**

In `frontend/src/app/rbac.ts`, add `| 'lifecycle:dispose'` to the `Permission` union, then grant it in `ROLE_PERMISSIONS` to `admin` and `security_analyst` only. `auditor` and `viewer` must **not** receive it — an auditor who can clear their own findings is not an auditor.

- [ ] **Step 8: Verify the build**

Run: `cd frontend && npm run build`
Expected: exits 0.

- [ ] **Step 9: Commit**

```bash
git add frontend/package.json frontend/package-lock.json frontend/vitest.config.ts frontend/src/api/types.ts frontend/src/api/apiSlice.ts frontend/src/app/rbac.ts
git commit -m "feat: lifecycle API types, endpoints and test tooling

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 2: Pure chart geometry (TDD)

**Files:**
- Create: `frontend/src/pages/lifecycle/chartGeometry.ts`
- Create: `frontend/src/pages/lifecycle/chartGeometry.test.ts`

**Interfaces:**
- Consumes: `LifecycleTimeseriesPoint` from Task 1
- Produces: `stackedAreaGeometry(points: LifecycleTimeseriesPoint[], opts: GeometryOptions): ChartGeometry` where `ChartGeometry` has `width`, `height`, `maxY`, `normalPath: string`, `privilegedPath: string`, `xTicks: Tick[]`, `yTicks: Tick[]`, `isEmpty: boolean`

- [ ] **Step 1: Write the failing tests**

Create `frontend/src/pages/lifecycle/chartGeometry.test.ts`:

```ts
import { describe, expect, it } from 'vitest'
import { niceMax, stackedAreaGeometry } from './chartGeometry'

const OPTS = { width: 600, height: 200, padding: 20 }

describe('niceMax', () => {
  it('never returns zero, so an all-zero series still has an axis', () => {
    expect(niceMax(0)).toBeGreaterThan(0)
  })

  it('rounds up to a readable bound', () => {
    expect(niceMax(7)).toBe(10)
    expect(niceMax(11)).toBe(20)
    expect(niceMax(23)).toBe(30)
  })

  it('is monotonic', () => {
    expect(niceMax(5)).toBeLessThanOrEqual(niceMax(50))
  })
})

describe('stackedAreaGeometry', () => {
  it('flags an empty series instead of producing NaN paths', () => {
    const g = stackedAreaGeometry([], OPTS)
    expect(g.isEmpty).toBe(true)
    expect(g.normalPath).toBe('')
    expect(g.privilegedPath).toBe('')
  })

  it('produces paths for a single point without dividing by zero', () => {
    const g = stackedAreaGeometry([{ date: '2026-08-01', normal: 3, privileged: 1 }], OPTS)
    expect(g.isEmpty).toBe(false)
    expect(g.normalPath).not.toContain('NaN')
    expect(g.privilegedPath).not.toContain('NaN')
  })

  it('scales the y axis to the stacked total, not the larger single series', () => {
    const g = stackedAreaGeometry(
      [{ date: '2026-08-01', normal: 6, privileged: 6 }],
      OPTS,
    )
    // Stacked total is 12, so the axis must clear 12 — not stop at 6.
    expect(g.maxY).toBeGreaterThanOrEqual(12)
  })

  it('stacks privileged above normal', () => {
    const g = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 2, privileged: 2 },
        { date: '2026-08-02', normal: 2, privileged: 2 },
      ],
      OPTS,
    )
    // Smaller y is higher on screen: the privileged band must sit above normal.
    expect(firstY(g.privilegedPath)).toBeLessThan(firstY(g.normalPath))
  })

  it('spreads x across the plot area in series order', () => {
    const g = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 1, privileged: 0 },
        { date: '2026-08-02', normal: 1, privileged: 0 },
        { date: '2026-08-03', normal: 1, privileged: 0 },
      ],
      OPTS,
    )
    const xs = allX(g.normalPath)
    expect(xs[0]).toBeCloseTo(OPTS.padding, 1)
    expect(Math.max(...xs)).toBeCloseTo(OPTS.width - OPTS.padding, 1)
  })

  it('keeps every point inside the padded plot area', () => {
    const g = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 10, privileged: 5 },
        { date: '2026-08-02', normal: 1, privileged: 0 },
      ],
      OPTS,
    )
    for (const y of allY(g.privilegedPath)) {
      expect(y).toBeGreaterThanOrEqual(OPTS.padding - 0.01)
      expect(y).toBeLessThanOrEqual(OPTS.height - OPTS.padding + 0.01)
    }
  })

  it('returns one x tick per point, labelled by date', () => {
    const points = [
      { date: '2026-08-01', normal: 1, privileged: 0 },
      { date: '2026-08-02', normal: 1, privileged: 0 },
    ]
    const g = stackedAreaGeometry(points, OPTS)
    expect(g.xTicks).toHaveLength(2)
    expect(g.xTicks[0].label).toBe('2026-08-01')
  })

  it('handles an all-zero series without collapsing the axis', () => {
    const g = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 0, privileged: 0 },
        { date: '2026-08-02', normal: 0, privileged: 0 },
      ],
      OPTS,
    )
    expect(g.maxY).toBeGreaterThan(0)
    expect(g.normalPath).not.toContain('NaN')
  })

  it('closes each area path so it fills rather than drawing a line', () => {
    const g = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 1, privileged: 1 },
        { date: '2026-08-02', normal: 2, privileged: 1 },
      ],
      OPTS,
    )
    expect(g.normalPath.trim().endsWith('Z')).toBe(true)
    expect(g.privilegedPath.trim().endsWith('Z')).toBe(true)
  })
})

// ── helpers ───────────────────────────────────────────────────────────────────

function coords(path: string): Array<{ x: number; y: number }> {
  return [...path.matchAll(/[ML]\s*(-?[\d.]+)\s+(-?[\d.]+)/g)].map((m) => ({
    x: Number(m[1]),
    y: Number(m[2]),
  }))
}

function firstY(path: string): number {
  return coords(path)[0].y
}

function allX(path: string): number[] {
  return coords(path).map((c) => c.x)
}

function allY(path: string): number[] {
  return coords(path).map((c) => c.y)
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cd frontend && npm run test -- --run`
Expected: FAIL — cannot resolve `./chartGeometry`

- [ ] **Step 3: Implement the geometry**

Create `frontend/src/pages/lifecycle/chartGeometry.ts`:

```ts
import type { LifecycleTimeseriesPoint } from '../../api/types'

export type GeometryOptions = {
  width: number
  height: number
  padding: number
}

export type Tick = { x?: number; y?: number; label: string }

export type ChartGeometry = {
  width: number
  height: number
  maxY: number
  normalPath: string
  privilegedPath: string
  xTicks: Array<{ x: number; label: string }>
  yTicks: Array<{ y: number; label: string }>
  isEmpty: boolean
}

/**
 * Round a maximum up to a readable axis bound. Never returns 0 — an all-zero
 * series must still render an axis rather than collapse to a divide-by-zero.
 */
export function niceMax(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 1
  const magnitude = 10 ** Math.floor(Math.log10(value))
  return Math.ceil(value / magnitude) * magnitude
}

/**
 * Turn a daily normal/privileged series into two stacked SVG area paths.
 *
 * Pure: no DOM, no clock, no React. The y axis is scaled to the STACKED total,
 * not to the larger individual series — scaling to the max of either band makes
 * a stacked chart overflow its own plot area.
 */
export function stackedAreaGeometry(
  points: LifecycleTimeseriesPoint[],
  opts: GeometryOptions,
): ChartGeometry {
  const { width, height, padding } = opts
  const base: ChartGeometry = {
    width,
    height,
    maxY: 1,
    normalPath: '',
    privilegedPath: '',
    xTicks: [],
    yTicks: [],
    isEmpty: true,
  }
  if (points.length === 0) return base

  const maxY = niceMax(Math.max(...points.map((p) => p.normal + p.privileged)))
  const plotW = width - padding * 2
  const plotH = height - padding * 2
  const bottom = height - padding

  const xAt = (i: number) =>
    points.length === 1 ? padding + plotW / 2 : padding + (plotW * i) / (points.length - 1)
  const yAt = (value: number) => bottom - (plotH * value) / maxY

  const areaPath = (upper: (p: LifecycleTimeseriesPoint) => number,
                    lower: (p: LifecycleTimeseriesPoint) => number): string => {
    const top = points
      .map((p, i) => `${i === 0 ? 'M' : 'L'} ${xAt(i).toFixed(2)} ${yAt(upper(p)).toFixed(2)}`)
      .join(' ')
    const back = points
      .slice()
      .reverse()
      .map((p, ri) => {
        const i = points.length - 1 - ri
        return `L ${xAt(i).toFixed(2)} ${yAt(lower(p)).toFixed(2)}`
      })
      .join(' ')
    return `${top} ${back} Z`
  }

  return {
    width,
    height,
    maxY,
    normalPath: areaPath((p) => p.normal, () => 0),
    privilegedPath: areaPath((p) => p.normal + p.privileged, (p) => p.normal),
    xTicks: points.map((p, i) => ({ x: xAt(i), label: p.date })),
    yTicks: [0, maxY / 2, maxY].map((v) => ({ y: yAt(v), label: String(Math.round(v)) })),
    isEmpty: false,
  }
}
```

- [ ] **Step 4: Run to verify pass**

Run: `cd frontend && npm run test -- --run`
Expected: 13 passed

- [ ] **Step 5: Commit**

```bash
git add frontend/src/pages/lifecycle/chartGeometry.ts frontend/src/pages/lifecycle/chartGeometry.test.ts
git commit -m "feat: pure stacked-area chart geometry with tests

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 3: Chart and coverage components

**Files:**
- Create: `frontend/src/pages/lifecycle/LifecycleChart.tsx`
- Create: `frontend/src/pages/lifecycle/CoverageNotice.tsx`

**Interfaces:**
- Consumes: `stackedAreaGeometry` (Task 2), `LifecycleMetrics`/`LifecycleCoverage` (Task 1)
- Produces: `<LifecycleChart points={...} />`, `<CoverageNotice coverage={...} />`

- [ ] **Step 1: Create the chart component**

Create `frontend/src/pages/lifecycle/LifecycleChart.tsx`:

```tsx
import type { LifecycleTimeseriesPoint } from '../../api/types'
import { stackedAreaGeometry } from './chartGeometry'

const WIDTH = 720
const HEIGHT = 220
const PADDING = 28

/**
 * Hand-rolled SVG so the console adds no charting dependency. All the maths
 * lives in chartGeometry.ts and is unit-tested; this file is presentation only.
 */
export default function LifecycleChart({ points }: { points: LifecycleTimeseriesPoint[] }) {
  const g = stackedAreaGeometry(points, { width: WIDTH, height: HEIGHT, padding: PADDING })

  if (g.isEmpty) {
    return (
      <div className="px-4 py-10 text-center text-sm text-slate-500">
        No account creations recorded in this window.
      </div>
    )
  }

  // Label every nth tick so dense windows stay readable.
  const step = Math.ceil(g.xTicks.length / 8)

  return (
    <div className="overflow-x-auto px-4 py-4">
      <svg
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        width="100%"
        height={HEIGHT}
        role="img"
        aria-label="Account creations over time, split by normal and privileged"
      >
        {g.yTicks.map((t) => (
          <g key={`y-${t.label}`}>
            <line
              x1={PADDING}
              x2={WIDTH - PADDING}
              y1={t.y}
              y2={t.y}
              stroke="#e2e8f0"
              strokeWidth={1}
            />
            <text x={4} y={t.y + 4} fontSize={10} fill="#64748b">
              {t.label}
            </text>
          </g>
        ))}

        <path d={g.normalPath} fill="#bfdbfe" stroke="#60a5fa" strokeWidth={1} />
        <path d={g.privilegedPath} fill="#fecaca" stroke="#ef4444" strokeWidth={1} />

        {g.xTicks.map((t, i) =>
          i % step === 0 ? (
            <text
              key={t.label}
              x={t.x}
              y={HEIGHT - 6}
              fontSize={10}
              fill="#64748b"
              textAnchor="middle"
            >
              {t.label.slice(5)}
            </text>
          ) : null,
        )}
      </svg>

      <div className="mt-2 flex gap-4 px-1 text-xs text-slate-600">
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-blue-200 ring-1 ring-blue-400" />
          Normal accounts
        </span>
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-red-200 ring-1 ring-red-500" />
          Privileged (PID)
        </span>
      </div>
    </div>
  )
}
```

- [ ] **Step 2: Create the coverage notice**

Create `frontend/src/pages/lifecycle/CoverageNotice.tsx`:

```tsx
import type { LifecycleCoverage } from '../../api/types'
import { InlineAlert } from '../../components/ui'

/**
 * A creation count without coverage is not evidence: "0 new privileged
 * accounts" is otherwise indistinguishable from "we scanned nothing".
 */
export default function CoverageNotice({ coverage }: { coverage: LifecycleCoverage }) {
  if (coverage.assets_total === 0) {
    return <InlineAlert tone="slate">No assets are registered, so nothing has been scanned.</InlineAlert>
  }
  if (coverage.assets_stale === 0) {
    return (
      <InlineAlert tone="green">
        All {coverage.assets_total} assets scanned within {coverage.sla_days} days — counts below
        cover the full estate.
      </InlineAlert>
    )
  }
  return (
    <InlineAlert tone="amber">
      <strong>{coverage.assets_stale}</strong> of {coverage.assets_total} assets have no successful
      scan in the last {coverage.sla_days} days
      {coverage.assets_never_scanned > 0
        ? ` (${coverage.assets_never_scanned} never scanned)`
        : ''}
      . Coverage is {coverage.coverage_pct}% — the counts below describe only what was scanned, not
      the whole estate.
    </InlineAlert>
  )
}
```

- [ ] **Step 3: Verify the build**

Run: `cd frontend && npm run build`
Expected: exits 0.

- [ ] **Step 4: Commit**

```bash
git add frontend/src/pages/lifecycle/LifecycleChart.tsx frontend/src/pages/lifecycle/CoverageNotice.tsx
git commit -m "feat: dependency-free lifecycle chart and coverage notice

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 4: Lifecycle events page

**Files:**
- Create: `frontend/src/pages/lifecycle/LifecycleEvents.tsx`

**Interfaces:**
- Consumes: hooks from Task 1; `LifecycleChart`, `CoverageNotice` from Task 3
- Produces: default-exported `LifecycleEvents` page component

- [ ] **Step 1: Create the page**

Create `frontend/src/pages/lifecycle/LifecycleEvents.tsx`:

```tsx
import { useMemo, useState } from 'react'
import {
  useGetLifecycleEventsQuery,
  useGetLifecycleMetricsQuery,
  useSetDispositionMutation,
} from '../../api/apiSlice'
import type { EventRisk, LifecycleEvent } from '../../api/types'
import { useCan } from '../../app/rbac'
import {
  ActionButton,
  Badge,
  DataPanel,
  DataTable,
  ErrorState,
  LoadingPanel,
  MetricTile,
  NativeSelect,
  PageFrame,
  apiErrorMessage,
  type Column,
} from '../../components/ui'
import CoverageNotice from './CoverageNotice'
import LifecycleChart from './LifecycleChart'

const RISK_TONE: Record<EventRisk, string> = {
  critical: 'red',
  high: 'amber',
  medium: 'blue',
  low: 'slate',
}

const EVENT_TYPE_OPTIONS = [
  { value: '', label: 'All event types' },
  { value: 'created', label: 'Created' },
  { value: 'disappeared', label: 'Disappeared' },
  { value: 'renamed', label: 'Renamed' },
  { value: 'reappeared', label: 'Reappeared' },
  { value: 'baseline', label: 'Baseline' },
]

const SCOPE_OPTIONS = [
  { value: '', label: 'OS and databases' },
  { value: 'os', label: 'Operating systems' },
  { value: 'db', label: 'Databases' },
]

const DISPOSITION_OPTIONS = [
  { value: '', label: 'Any disposition' },
  { value: 'pending', label: 'Pending review' },
  { value: 'auto_suppressed', label: 'Auto-suppressed' },
  { value: 'not_reviewed_backfill', label: 'Backfilled (never reviewed)' },
  { value: 'expected_provisioned', label: 'Expected / provisioned' },
  { value: 'unauthorized_revoked', label: 'Unauthorized / revoked' },
  { value: 'false_positive_rename', label: 'False positive (rename)' },
  { value: 'accepted_risk', label: 'Accepted risk' },
]

const VERDICTS = [
  { value: 'expected_provisioned', label: 'Expected / provisioned' },
  { value: 'unauthorized_revoked', label: 'Unauthorized / revoked' },
  { value: 'false_positive_rename', label: 'False positive (rename)' },
  { value: 'accepted_risk', label: 'Accepted risk' },
] as const

export default function LifecycleEvents() {
  const can = useCan()
  const [eventType, setEventType] = useState('')
  const [scope, setScope] = useState('')
  const [disposition, setDisposition] = useState('pending')
  const [privilegedOnly, setPrivilegedOnly] = useState(false)

  const params = useMemo(() => {
    const p: Record<string, unknown> = { limit: 100 }
    if (eventType) p.event_type = eventType
    if (scope) p.scope = scope
    if (disposition) p.disposition = disposition
    if (privilegedOnly) p.is_privileged = true
    return p
  }, [eventType, scope, disposition, privilegedOnly])

  const metrics = useGetLifecycleMetricsQuery({ window_days: 30 })
  const events = useGetLifecycleEventsQuery(params)
  const [setEventDisposition, dispositionState] = useSetDispositionMutation()

  if (metrics.isLoading || events.isLoading) return <LoadingPanel label="Loading lifecycle events" />
  if (metrics.error) return <ErrorState detail={apiErrorMessage(metrics.error)} onRetry={metrics.refetch} />
  if (events.error) return <ErrorState detail={apiErrorMessage(events.error)} onRetry={events.refetch} />

  const m = metrics.data
  const rows = events.data?.items ?? []

  const columns: Column<LifecycleEvent>[] = [
    {
      key: 'detected_at',
      header: 'First seen',
      render: (r) => new Date(r.detected_at).toLocaleString(),
    },
    {
      key: 'account_name',
      header: 'Account',
      render: (r) => (
        <span className="font-medium text-slate-900">
          {r.account_name}
          {r.previous_account_name ? (
            <span className="ml-1 text-xs text-slate-500">(was {r.previous_account_name})</span>
          ) : null}
        </span>
      ),
    },
    { key: 'platform', header: 'Platform', render: (r) => r.platform },
    { key: 'event_type', header: 'Event', render: (r) => <Badge>{r.event_type}</Badge> },
    {
      key: 'class',
      header: 'Classification',
      render: (r) => (
        <Badge tone={r.is_privileged_at_event ? 'red' : 'slate'}>
          {r.is_privileged_at_event ? 'PID' : 'Normal'}
        </Badge>
      ),
    },
    {
      key: 'risk',
      header: 'Risk',
      render: (r) => <Badge tone={RISK_TONE[r.risk_at_event]}>{r.risk_at_event}</Badge>,
    },
    {
      key: 'disposition',
      header: 'Disposition',
      render: (r) =>
        r.disposition === 'pending' ? (
          <Badge tone="amber">pending</Badge>
        ) : (
          <span className="text-xs text-slate-600">{r.disposition}</span>
        ),
    },
    {
      key: 'actions',
      header: 'Set verdict',
      render: (r) =>
        can('lifecycle:dispose') && r.disposition === 'pending' ? (
          <NativeSelect
            value=""
            placeholder="Choose…"
            options={VERDICTS.map((v) => ({ value: v.value, label: v.label }))}
            onChange={(v) =>
              setEventDisposition({
                id: r.id,
                body: { disposition: v as (typeof VERDICTS)[number]['value'] },
              })
            }
          />
        ) : (
          <span className="text-xs text-slate-400">—</span>
        ),
    },
  ]

  return (
    <PageFrame
      eyebrow="Governance"
      title="Account lifecycle"
      subtitle="Accounts first seen, disappeared, or renamed on OS and database targets. Detection is scan-delta, so timestamps are when ADPCT first observed the account, not when it was created."
    >
      <CoverageNotice coverage={m.coverage} />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Pending PID reviews"
          value={m.totals.pending_privileged}
          detail={`Coverage ${m.coverage.coverage_pct}% of ${m.coverage.assets_total} assets`}
          tone={m.totals.pending_privileged > 0 ? 'red' : 'green'}
        />
        <MetricTile
          label="New privileged (30d)"
          value={m.totals.created_privileged}
          detail="Accounts first seen with a privileged classification"
          tone="amber"
        />
        <MetricTile
          label="New normal (30d)"
          value={m.totals.created_normal}
          detail="Non-privileged accounts first seen"
          tone="blue"
        />
        <MetricTile
          label="Disappeared / renamed"
          value={m.totals.disappeared + m.totals.renamed}
          detail={`${m.totals.disappeared} gone, ${m.totals.renamed} renamed`}
          tone="slate"
        />
      </div>

      <DataPanel
        title="Creations over time"
        detail={`Last ${m.window_days} days — OS ${m.by_scope.os.created}, DB ${m.by_scope.db.created}`}
      >
        <LifecycleChart points={m.timeseries} />
      </DataPanel>

      <DataPanel title="Events" detail={`${events.data?.total ?? 0} matching events`}>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-200 bg-slate-50/60 px-4 py-3">
          <NativeSelect value={eventType} options={EVENT_TYPE_OPTIONS} onChange={setEventType} />
          <NativeSelect value={scope} options={SCOPE_OPTIONS} onChange={setScope} />
          <NativeSelect
            value={disposition}
            options={DISPOSITION_OPTIONS}
            onChange={setDisposition}
          />
          <label className="flex items-center gap-2 text-sm text-slate-700">
            <input
              type="checkbox"
              checked={privilegedOnly}
              onChange={(e) => setPrivilegedOnly(e.target.checked)}
            />
            Privileged only
          </label>
          <ActionButton onClick={() => events.refetch()}>Refresh</ActionButton>
        </div>
        {dispositionState.error ? (
          <div className="px-4 pt-3">
            <ErrorState detail={apiErrorMessage(dispositionState.error)} />
          </div>
        ) : null}
        <DataTable
          columns={columns}
          rows={rows}
          getRowKey={(r) => r.id}
          empty="No lifecycle events match these filters."
          minWidth={1080}
        />
      </DataPanel>
    </PageFrame>
  )
}
```

- [ ] **Step 2: Verify the build**

Run: `cd frontend && npm run build`
Expected: exits 0. If `ActionButton`'s props differ, check its signature in `frontend/src/components/EnterpriseDesign.tsx` and adjust the call — do not change the component.

- [ ] **Step 3: Commit**

```bash
git add frontend/src/pages/lifecycle/LifecycleEvents.tsx
git commit -m "feat: lifecycle events page with filters and disposition actions

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 5: Expected-account rules page

**Files:**
- Create: `frontend/src/pages/lifecycle/ExpectedAccounts.tsx`

**Interfaces:**
- Consumes: `useGetExpectedAccountsQuery`, `useCreateExpectedAccountMutation`, `useDeactivateExpectedAccountMutation` from Task 1
- Produces: default-exported `ExpectedAccounts` page component

- [ ] **Step 1: Create the page**

Create `frontend/src/pages/lifecycle/ExpectedAccounts.tsx`:

```tsx
import { useState } from 'react'
import {
  useCreateExpectedAccountMutation,
  useDeactivateExpectedAccountMutation,
  useGetExpectedAccountsQuery,
} from '../../api/apiSlice'
import type { ExpectedAccountRule } from '../../api/types'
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

const SCOPE_OPTIONS = [
  { value: 'global', label: 'All assets' },
  { value: 'platform', label: 'One platform' },
  { value: 'asset', label: 'One asset' },
  { value: 'tag', label: 'Assets with a tag' },
]

export default function ExpectedAccounts() {
  const can = useCan()
  const editable = can('lifecycle:dispose')
  const { data, isLoading, error, refetch } = useGetExpectedAccountsQuery({ limit: 100 })
  const [createRule, createState] = useCreateExpectedAccountMutation()
  const [deactivateRule] = useDeactivateExpectedAccountMutation()

  const [name, setName] = useState('')
  const [glob, setGlob] = useState('')
  const [scope, setScope] = useState('global')
  const [approvedBy, setApprovedBy] = useState('')
  const [expiresAt, setExpiresAt] = useState('')

  if (isLoading) return <LoadingPanel label="Loading expected-account rules" />
  if (error) return <ErrorState detail={apiErrorMessage(error)} onRetry={refetch} />

  const rows = data?.items ?? []

  const submit = async () => {
    await createRule({
      name,
      scope,
      account_name_glob: glob,
      approved_by: approvedBy,
      expires_at: expiresAt ? new Date(expiresAt).toISOString() : null,
    }).unwrap()
    setName('')
    setGlob('')
    setApprovedBy('')
    setExpiresAt('')
  }

  const columns: Column<ExpectedAccountRule>[] = [
    { key: 'name', header: 'Rule', render: (r) => r.name },
    {
      key: 'glob',
      header: 'Matches',
      render: (r) => <code className="text-xs">{r.account_name_glob}</code>,
    },
    { key: 'scope', header: 'Scope', render: (r) => r.scope },
    { key: 'approved_by', header: 'Approved by', render: (r) => r.approved_by },
    {
      key: 'expires_at',
      header: 'Expires',
      render: (r) =>
        r.expires_at ? (
          new Date(r.expires_at).toLocaleDateString()
        ) : (
          <Badge tone="amber">never</Badge>
        ),
    },
    {
      key: 'active',
      header: 'Status',
      render: (r) => <Badge tone={r.active ? 'green' : 'slate'}>{r.active ? 'active' : 'inactive'}</Badge>,
    },
    {
      key: 'actions',
      header: '',
      render: (r) =>
        editable && r.active ? (
          <ActionButton onClick={() => deactivateRule(r.id)}>Deactivate</ActionButton>
        ) : null,
    },
  ]

  return (
    <PageFrame
      eyebrow="Governance"
      title="Expected accounts"
      subtitle="Approved patterns for accounts that provisioning pipelines create legitimately. Matching creations are still recorded as evidence — they are marked auto-suppressed and leave the review queue, never the audit trail."
    >
      <InlineAlert tone="blue">
        A suppression is an approval, not a filter. Every rule records who approved it, and rules
        with an expiry are strongly preferred — an unexpiring rule hides accounts indefinitely.
      </InlineAlert>

      {editable ? (
        <DataPanel title="Add a rule" detail="Patterns are globs (svc_*), never regular expressions.">
          <div className="grid gap-4 px-4 py-4 md:grid-cols-2 lg:grid-cols-3">
            <Field label="Rule name" required>
              <TextInput value={name} onChange={(e) => setName(e.target.value)} placeholder="Backup service accounts" />
            </Field>
            <Field label="Account name glob" required hint="e.g. svc_* or app-*-prod">
              <TextInput value={glob} onChange={(e) => setGlob(e.target.value)} placeholder="svc_*" />
            </Field>
            <Field label="Scope">
              <NativeSelect value={scope} options={SCOPE_OPTIONS} onChange={setScope} />
            </Field>
            <Field label="Approved by" required hint="Named approver, recorded permanently">
              <TextInput value={approvedBy} onChange={(e) => setApprovedBy(e.target.value)} placeholder="ciso@example.com" />
            </Field>
            <Field label="Expires" hint="Leave blank for no expiry (discouraged)">
              <TextInput type="date" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} />
            </Field>
            <div className="flex items-end">
              <ActionButton onClick={submit} disabled={!name || !glob || !approvedBy}>
                Create rule
              </ActionButton>
            </div>
          </div>
          {createState.error ? (
            <div className="px-4 pb-4">
              <ErrorState detail={apiErrorMessage(createState.error)} />
            </div>
          ) : null}
        </DataPanel>
      ) : null}

      <DataPanel title="Rules" detail={`${data?.total ?? 0} rules`}>
        <DataTable
          columns={columns}
          rows={rows}
          getRowKey={(r) => r.id}
          empty="No expected-account rules defined."
          minWidth={900}
        />
      </DataPanel>
    </PageFrame>
  )
}
```

- [ ] **Step 2: Verify the build**

Run: `cd frontend && npm run build`
Expected: exits 0. If `ActionButton` does not accept `disabled`, drop the prop and guard inside `submit` instead.

- [ ] **Step 3: Commit**

```bash
git add frontend/src/pages/lifecycle/ExpectedAccounts.tsx
git commit -m "feat: expected-account suppression rule management page

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

### Task 6: Routes, navigation, and dashboard tiles

**Files:**
- Modify: `frontend/src/App.tsx`
- Modify: `frontend/src/components/AppShell.tsx`
- Modify: `frontend/src/pages/Dashboard.tsx`

**Interfaces:**
- Consumes: `LifecycleEvents` (Task 4), `ExpectedAccounts` (Task 5), `useGetLifecycleMetricsQuery` (Task 1)

- [ ] **Step 1: Register the routes**

In `frontend/src/App.tsx`, add the imports beside the other page imports:

```tsx
import LifecycleEvents from './pages/lifecycle/LifecycleEvents'
import ExpectedAccounts from './pages/lifecycle/ExpectedAccounts'
```

Add the routes inside the same `<Route>` block that contains `accounts` and `findings`:

```tsx
      <Route path="lifecycle" element={<LifecycleEvents />} />
      <Route path="expected-accounts" element={<ExpectedAccounts />} />
```

- [ ] **Step 2: Add navigation entries**

In `frontend/src/components/AppShell.tsx`, add to the **Governance** group's `items` array:

```tsx
      { to: '/lifecycle', label: 'Account Lifecycle' },
      { to: '/expected-accounts', label: 'Expected Accounts' },
```

- [ ] **Step 3: Add the dashboard tiles**

In `frontend/src/pages/Dashboard.tsx`, add the import:

```tsx
import { useGetLifecycleMetricsQuery } from '../api/apiSlice'
```

Call the hook alongside the existing metrics hook:

```tsx
  const lifecycle = useGetLifecycleMetricsQuery({ window_days: 30 })
```

Add two tiles to the existing metric-tile grid. The pending tile carries coverage in its own detail line, because a zero with no coverage context reads as assurance when it may only mean nothing was scanned:

```tsx
        <MetricTile
          label="Pending PID reviews"
          value={lifecycle.data?.totals.pending_privileged ?? '—'}
          detail={
            lifecycle.data
              ? `Coverage ${lifecycle.data.coverage.coverage_pct}% · ${lifecycle.data.coverage.assets_stale} assets stale`
              : 'Loading coverage…'
          }
          tone={(lifecycle.data?.totals.pending_privileged ?? 0) > 0 ? 'red' : 'green'}
        />
        <MetricTile
          label="New accounts (30d)"
          value={lifecycle.data?.totals.created ?? '—'}
          detail={
            lifecycle.data
              ? `${lifecycle.data.totals.created_privileged} privileged · ${lifecycle.data.totals.created_normal} normal`
              : 'Loading…'
          }
          tone="blue"
        />
```

- [ ] **Step 4: Verify the build and tests**

Run: `cd frontend && npm run build`
Expected: exits 0.

Run: `cd frontend && npm run test -- --run`
Expected: 13 passed.

Run: `cd frontend && npm run lint`
Expected: no new errors.

- [ ] **Step 5: Verify in the browser**

Start the stack and confirm each item:

```bash
cd "/Users/vilzen/Documents/Account Discovery Tool" && docker compose up -d --build frontend backend
```

Then open `http://localhost` and check:
1. **Account Lifecycle** appears under Governance in the sidebar
2. `/lifecycle` renders the coverage banner, four tiles, the chart, and the events table
3. The chart legend shows both bands and the SVG does not overflow its panel
4. Changing the event-type and scope filters refetches the table
5. As an admin, the "Set verdict" dropdown appears on pending rows and setting one updates the row
6. `/expected-accounts` renders and rule creation is rejected without an approver

- [ ] **Step 6: Commit**

```bash
git add frontend/src/App.tsx frontend/src/components/AppShell.tsx frontend/src/pages/Dashboard.tsx
git commit -m "feat: lifecycle routes, navigation and coverage-qualified dashboard tiles

Co-Authored-By: RuFlo <ruv@ruv.net>"
```

---

## Acceptance checklist

- [ ] `npm run build` exits 0
- [ ] `npm run test -- --run` reports 13 passing geometry tests
- [ ] `package.json` gained **no** new `dependencies` — only `devDependencies`
- [ ] The chart renders from `/lifecycle/metrics` with normal and privileged bands stacked, privileged on top
- [ ] An all-zero or empty timeseries renders an empty-state message, not a broken SVG
- [ ] Every screen showing a creation count also shows coverage
- [ ] A `viewer` sees no "Set verdict" control and no rule-creation form
- [ ] Dashboard shows "Pending PID reviews" with coverage in its detail line

## Out of scope for this plan

- **Scheduled reporting UI** — Plan 3 adds `ReportSchedule` management; this plan does not touch `/reports`.
- **Bulk disposition UI** — the `useSetDispositionBulkMutation` hook is wired in Task 1 but no bulk-select UI is built. Add it once real event volumes show it is needed.
- **Component/DOM tests** — Vitest runs in `node` environment for pure logic only. Adding `@testing-library/react` and `jsdom` would be a separate decision.
