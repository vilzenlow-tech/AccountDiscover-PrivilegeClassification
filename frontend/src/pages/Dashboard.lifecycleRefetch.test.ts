// @vitest-environment jsdom
import { configureStore } from '@reduxjs/toolkit'
import { act, createElement } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { Provider } from 'react-redux'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '../api/apiSlice'
import type { DashboardMetrics, LifecycleMetrics } from '../api/types'
import Dashboard from './Dashboard'

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const dashboard: DashboardMetrics = {
  total_assets: 1,
  total_accounts: 1,
  privileged_accounts: 0,
  newly_privileged_last_7d: 0,
  dormant_privileged: 0,
  shared_privileged: 0,
  unknown_review_required: 0,
  last_scan_at: '2026-08-10T12:00:00Z',
  open_alerts: 0,
  by_platform: {},
  by_classification: {},
  local_admin_sprawl: [],
}

const lifecycle: LifecycleMetrics = {
  window_days: 30,
  totals: {
    created: 0,
    created_privileged: 0,
    created_normal: 0,
    disappeared: 0,
    renamed: 0,
    pending: 0,
    pending_privileged: 0,
  },
  by_risk: { critical: 0, high: 0, medium: 0, low: 0 },
  by_scope: { os: { created: 0, privileged: 0 }, db: { created: 0, privileged: 0 } },
  by_platform: [],
  timeseries: [],
  coverage: {
    as_of: '2026-08-10T12:00:00Z',
    basis: 'latest_eligible_account_enumeration_freshness',
    basis_definition: 'Latest eligible account enumeration freshness.',
    sla_days: 7,
    assets_total: 1,
    assets_in_sla: 1,
    assets_stale: 0,
    assets_never_scanned: 0,
    coverage_pct: 100,
    stale_asset_ids: [],
  },
}

function createStore() {
  return configureStore({
    reducer: {
      [api.reducerPath]: api.reducer,
      auth: () => ({ accessToken: null, refreshToken: null }),
    },
    middleware: (getDefaultMiddleware) => getDefaultMiddleware().concat(api.middleware),
  })
}

type TestStore = ReturnType<typeof createStore>
let store: TestStore
let root: Root | undefined
let container: HTMLDivElement | undefined
let requests: Request[]

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

function responseFor(request: Request): Response {
  const { pathname } = new URL(request.url)
  if (pathname.endsWith('/dashboard/metrics')) return jsonResponse(dashboard)
  if (pathname.endsWith('/lifecycle/metrics')) return jsonResponse(lifecycle)
  if (pathname.endsWith('/scans')) return jsonResponse({ items: [], total: 0, limit: 8, offset: 0 })
  if (pathname.endsWith('/connectors')) return jsonResponse({ items: [], total: 0, limit: 1000, offset: 0 })
  if (pathname.endsWith('/connector-agents')) return jsonResponse({ items: [], total: 0, limit: 200, offset: 0 })
  throw new Error(`Unexpected request: ${request.method} ${request.url}`)
}

function lifecycleRequestCount(): number {
  return requests.filter((request) => new URL(request.url).pathname.endsWith('/lifecycle/metrics')).length
}

async function waitFor(predicate: () => boolean, label: string) {
  for (let attempt = 0; attempt < 50; attempt += 1) {
    if (predicate()) return
    await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)) })
  }
  throw new Error(`Timed out waiting for ${label}`)
}

async function mountDashboard() {
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  await act(async () => {
    root!.render(createElement(
      Provider,
      { store, children: createElement(MemoryRouter, null, createElement(Dashboard)) },
    ))
  })
}

async function unmountDashboard() {
  if (root) await act(async () => root!.unmount())
  container?.remove()
  root = undefined
  container = undefined
}

beforeEach(() => {
  store = createStore()
  requests = []
  const NativeRequest = globalThis.Request
  class RealmSafeRequest extends NativeRequest {
    constructor(input: RequestInfo | URL, init?: RequestInit) {
      const compatibleInit = { ...init }
      delete compatibleInit.signal
      super(input, compatibleInit)
    }
  }
  vi.stubGlobal('Request', RealmSafeRequest)
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = input instanceof Request ? input.clone() : new Request(input, init)
    requests.push(request)
    return responseFor(request)
  }))
})

afterEach(async () => {
  await unmountDashboard()
  store.dispatch(api.util.resetApiState())
  vi.unstubAllGlobals()
})

describe('Dashboard lifecycle freshness validation', () => {
  it('refetches lifecycle metrics when the dashboard remounts inside the RTK Query cache window', async () => {
    await mountDashboard()
    await waitFor(() => lifecycleRequestCount() === 1, 'the initial lifecycle request')
    await waitFor(() => container?.textContent?.includes('Current freshness 100%') === true, 'the initial lifecycle response')
    await unmountDashboard()

    await mountDashboard()
    await waitFor(() => lifecycleRequestCount() === 2, 'a remount lifecycle request')

    expect(lifecycleRequestCount()).toBe(2)
  })
})
