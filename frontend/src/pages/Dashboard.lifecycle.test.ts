// @vitest-environment jsdom
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import type { DashboardMetrics, LifecycleMetrics } from '../api/types'

const mocks = vi.hoisted(() => ({
  lifecycle: {} as Record<string, unknown>,
  lifecycleArgs: [] as unknown[],
}))

vi.mock('../api/apiSlice', () => ({
  useGetDashboardMetricsQuery: () => ({ data: dashboardMetrics, isLoading: false, isError: false, refetch: vi.fn() }),
  useGetLifecycleMetricsQuery: (args: unknown) => {
    mocks.lifecycleArgs.push(args)
    return mocks.lifecycle
  },
  useGetScansQuery: () => ({ data: { items: [], total: 0, limit: 8, offset: 0 }, isLoading: false }),
  useGetConnectorsQuery: () => ({ data: { items: [], total: 0, limit: 50, offset: 0 }, isLoading: false, isError: false, refetch: vi.fn() }),
  useGetConnectorAgentsQuery: () => ({ data: { items: [], total: 0, limit: 50, offset: 0 }, isLoading: false, isError: false, refetch: vi.fn() }),
}))

import Dashboard from './Dashboard'

const dashboardMetrics: DashboardMetrics = {
  total_assets: 10,
  total_accounts: 25,
  privileged_accounts: 4,
  newly_privileged_last_7d: 1,
  dormant_privileged: 0,
  shared_privileged: 0,
  unknown_review_required: 0,
  last_scan_at: '2026-08-08T12:00:00Z',
  open_alerts: 0,
  by_platform: {},
  by_classification: {},
  local_admin_sprawl: [],
}

function lifecycleMetrics(overrides: Partial<LifecycleMetrics['totals']> = {}, stale = 0): LifecycleMetrics {
  return {
    window_days: 30,
    totals: {
      created: 12,
      created_privileged: 3,
      created_normal: 9,
      disappeared: 2,
      renamed: 1,
      pending: 5,
      pending_privileged: 2,
      ...overrides,
    },
    by_risk: { critical: 1, high: 2, medium: 4, low: 5 },
    by_scope: { os: { created: 7, privileged: 2 }, db: { created: 5, privileged: 1 } },
    by_platform: [{ platform: 'ubuntu', created: 12, privileged: 3 }],
    timeseries: [{ date: '2026-08-08', normal: 9, privileged: 3 }],
    coverage: {
      as_of: '2026-08-08T12:00:00Z',
      basis: 'latest_eligible_account_enumeration_freshness',
      basis_definition: 'Latest eligible account-enumeration scan per asset.',
      sla_days: 7,
      assets_total: 10,
      assets_in_sla: 10 - stale,
      assets_stale: stale,
      assets_never_scanned: 0,
      coverage_pct: (10 - stale) * 10,
      stale_asset_ids: Array.from({ length: stale }, (_, index) => `asset-${index + 1}`),
    },
  }
}

function renderDashboard(): HTMLElement {
  const markup = renderToStaticMarkup(
    createElement(MemoryRouter, null, createElement(Dashboard)),
  )
  const root = document.createElement('div')
  root.innerHTML = markup
  return root
}

function tile(root: HTMLElement, label: string): HTMLElement {
  const labelNode = [...root.querySelectorAll('div')]
    .find((node) => node.textContent?.trim() === label)
  const result = labelNode?.closest<HTMLElement>('div.rounded-lg')
  if (!result) throw new Error(`Metric tile not found: ${label}`)
  return result
}

function valueTone(tileElement: HTMLElement): string {
  return tileElement.querySelector<HTMLElement>('.text-2xl')?.className ?? ''
}

function tileValue(tileElement: HTMLElement): string {
  return tileElement.querySelector<HTMLElement>('.text-2xl')?.textContent?.trim() ?? ''
}

function tileDetail(tileElement: HTMLElement): string {
  return tileElement.querySelector<HTMLElement>('.text-xs.leading-5')?.textContent?.trim() ?? ''
}

beforeEach(() => {
  mocks.lifecycleArgs = []
  mocks.lifecycle = { data: lifecycleMetrics(), isLoading: false, isError: false }
})

describe('dashboard lifecycle metrics', () => {
  it('requests the bounded 30-day lifecycle window and shows red pending reviews', () => {
    const root = renderDashboard()
    const pending = tile(root, 'Pending PID reviews')

    expect(mocks.lifecycleArgs).toEqual([{ window_days: 30 }])
    expect(tileValue(pending)).toBe('2')
    expect(tileDetail(pending)).toBe('Current freshness 100% · 0 assets stale')
    expect(valueTone(pending)).toContain('text-red-700')
  })

  it('renders exact zero values and green pending assurance only for a non-empty fully fresh estate', () => {
    mocks.lifecycle = {
      data: lifecycleMetrics({
        created: 0,
        created_privileged: 0,
        created_normal: 0,
        pending: 0,
        pending_privileged: 0,
      }, 0),
      isLoading: false,
      isError: false,
    }

    const root = renderDashboard()
    const pending = tile(root, 'Pending PID reviews')
    const created = tile(root, 'New accounts (30d)')

    expect(tileValue(pending)).toBe('0')
    expect(tileValue(created)).toBe('0')
    expect(tileDetail(pending)).toBe('Current freshness 100% · 0 assets stale')
    expect(tileDetail(created)).toBe('0 privileged · 0 normal · current freshness 100% · 0 assets stale')
    expect(valueTone(pending)).toContain('text-emerald-700')
    expect(valueTone(created)).toContain('text-blue-700')
  })

  it('uses amber for zero pending reviews when current freshness has stale assets', () => {
    mocks.lifecycle = { data: lifecycleMetrics({ pending_privileged: 0 }, 2), isLoading: false, isError: false }

    const root = renderDashboard()
    const pending = tile(root, 'Pending PID reviews')
    const created = tile(root, 'New accounts (30d)')

    expect(tileValue(pending)).toBe('0')
    expect(tileValue(created)).toBe('12')
    expect(tileDetail(pending)).toBe('Current freshness 80% · 2 assets stale')
    expect(valueTone(pending)).toContain('text-amber-700')
    expect(tileDetail(created)).toBe('3 privileged · 9 normal · current freshness 80% · 2 assets stale')
    expect(valueTone(created)).toContain('text-blue-700')
  })

  it('keeps the existing dashboard visible while lifecycle metrics load', () => {
    mocks.lifecycle = { isLoading: true, isError: false }

    const root = renderDashboard()
    const pending = tile(root, 'Pending PID reviews')
    const created = tile(root, 'New accounts (30d)')

    expect(root.textContent).toContain('Total assets')
    expect(root.textContent).toContain('10')
    expect(tileValue(pending)).toBe('—')
    expect(tileValue(created)).toBe('—')
    expect(tileDetail(pending)).toBe('Lifecycle metrics and current freshness are loading.')
    expect(tileDetail(created)).toBe('Lifecycle metrics and current freshness are loading.')
    expect(valueTone(pending)).toContain('text-amber-700')
    expect(valueTone(created)).toContain('text-amber-700')
  })

  it('keeps the existing dashboard visible and marks lifecycle metrics unavailable after an error', () => {
    mocks.lifecycle = {
      isLoading: false,
      isError: true,
      error: { status: 503, data: { detail: 'Lifecycle service unavailable' } },
    }

    const root = renderDashboard()
    const pending = tile(root, 'Pending PID reviews')
    const created = tile(root, 'New accounts (30d)')

    expect(root.textContent).toContain('Total accounts')
    expect(tileValue(pending)).toBe('—')
    expect(tileValue(created)).toBe('—')
    expect(tileDetail(pending)).toBe('Lifecycle metrics unavailable · Lifecycle service unavailable')
    expect(tileDetail(created)).toBe('Lifecycle metrics unavailable · Lifecycle service unavailable')
    expect(valueTone(pending)).toContain('text-red-700')
    expect(valueTone(created)).toContain('text-red-700')
  })

  it('fails closed when a refetch errors while cached lifecycle data is present', () => {
    mocks.lifecycle = {
      data: lifecycleMetrics({ pending_privileged: 0 }),
      isLoading: false,
      isFetching: false,
      isError: true,
      error: { status: 503, data: { detail: 'Current lifecycle refresh failed' } },
    }

    const root = renderDashboard()
    const pending = tile(root, 'Pending PID reviews')
    const created = tile(root, 'New accounts (30d)')

    expect(tileValue(pending)).toBe('—')
    expect(tileValue(created)).toBe('—')
    expect(tileDetail(pending)).toBe('Lifecycle metrics unavailable · Current lifecycle refresh failed')
    expect(tileDetail(created)).toBe('Lifecycle metrics unavailable · Current lifecycle refresh failed')
    expect(valueTone(pending)).toContain('text-red-700')
    expect(valueTone(created)).toContain('text-red-700')
    expect(pending.textContent).not.toContain('Current freshness 100%')
  })

  it('withholds cached lifecycle values while the current freshness snapshot is refreshing', () => {
    mocks.lifecycle = {
      data: lifecycleMetrics({ pending_privileged: 0 }),
      isLoading: false,
      isFetching: true,
      isError: false,
    }

    const root = renderDashboard()
    const pending = tile(root, 'Pending PID reviews')
    const created = tile(root, 'New accounts (30d)')

    expect(tileValue(pending)).toBe('—')
    expect(tileValue(created)).toBe('—')
    expect(tileDetail(pending)).toBe('Lifecycle metrics are refreshing; values are withheld until current freshness is confirmed.')
    expect(tileDetail(created)).toBe('Lifecycle metrics are refreshing; values are withheld until current freshness is confirmed.')
    expect(valueTone(pending)).toContain('text-amber-700')
    expect(valueTone(created)).toContain('text-amber-700')
  })

  it('does not treat an empty eligible estate as evidence of green zero counts', () => {
    const emptyEstate = lifecycleMetrics({
      created: 0,
      created_privileged: 0,
      created_normal: 0,
      pending: 0,
      pending_privileged: 0,
    })
    emptyEstate.coverage = {
      ...emptyEstate.coverage,
      assets_total: 0,
      assets_in_sla: 0,
      assets_stale: 0,
      coverage_pct: 0,
    }
    mocks.lifecycle = { data: emptyEstate, isLoading: false, isFetching: false, isError: false }

    const root = renderDashboard()
    const pending = tile(root, 'Pending PID reviews')
    const created = tile(root, 'New accounts (30d)')

    expect(tileValue(pending)).toBe('—')
    expect(tileValue(created)).toBe('—')
    expect(tileDetail(pending)).toBe('No eligible assets are available for current freshness assessment.')
    expect(tileDetail(created)).toBe('No eligible assets are available for current freshness assessment.')
    expect(valueTone(pending)).toContain('text-amber-700')
    expect(valueTone(created)).toContain('text-amber-700')
  })

  it('does not present counts or green assurance when coverage is omitted', () => {
    const incomplete = { ...lifecycleMetrics({ pending_privileged: 0 }), coverage: undefined }
    mocks.lifecycle = { data: incomplete as unknown as LifecycleMetrics, isLoading: false, isError: false }

    const root = renderDashboard()
    const pending = tile(root, 'Pending PID reviews')
    const created = tile(root, 'New accounts (30d)')

    expect(tileValue(pending)).toBe('—')
    expect(tileValue(created)).toBe('—')
    expect(tileDetail(pending)).toBe('Lifecycle metrics unavailable · current freshness was not returned.')
    expect(tileDetail(created)).toBe('Lifecycle metrics unavailable · current freshness was not returned.')
    expect(valueTone(pending)).toContain('text-amber-700')
    expect(valueTone(created)).toContain('text-amber-700')
    expect(pending.textContent).not.toContain('0 assets stale')
  })
})
