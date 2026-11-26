// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot } from 'react-dom/client'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import type {
  LifecycleEvent,
  LifecycleMetrics,
} from '../../api/types'

const mocks = vi.hoisted(() => ({
  roles: ['admin'] as string[],
  events: {} as Record<string, unknown>,
  metrics: {} as Record<string, unknown>,
  mutationState: {} as Record<string, unknown>,
  scheduleCoverage: {} as Record<string, unknown>,
  setDisposition: vi.fn(),
  lastEventParams: undefined as unknown,
}))

vi.mock('../../api/apiSlice', () => ({
  useGetLifecycleEventsQuery: (params: unknown) => {
    mocks.lastEventParams = params
    return mocks.events
  },
  useGetLifecycleMetricsQuery: () => mocks.metrics,
  useGetScheduleCoverageQuery: () => mocks.scheduleCoverage,
  useEnableDefaultScheduleMutation: () => [vi.fn(), {}],
  useSetDispositionMutation: () => [mocks.setDisposition, mocks.mutationState],
}))

vi.mock('../../app/rbac', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../app/rbac')>()
  return {
    ...actual,
    useCan: () => {
      const permissions = actual.permissionsForRoles(mocks.roles)
      return (permission: Parameters<typeof permissions.has>[0]) => permissions.has(permission)
    },
  }
})

import LifecycleEvents from './LifecycleEvents'
import {
  createDispositionController,
  createLifecyclePageHandlers,
  lifecycleEventParams,
  lifecyclePageLabel,
  lifecyclePageReducer,
  type LifecyclePageState,
} from './lifecycleEventsModel'

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean })
  .IS_REACT_ACT_ENVIRONMENT = true

const coverage = {
  as_of: '2026-08-08T12:00:00Z',
  basis: 'latest_eligible_account_enumeration_freshness' as const,
  basis_definition: 'Latest eligible account-enumeration scan per asset.',
  sla_days: 7,
  assets_total: 10,
  assets_in_sla: 8,
  assets_stale: 2,
  assets_never_scanned: 1,
  coverage_pct: 80,
  stale_asset_ids: ['asset-stale', 'asset-never'],
}

const metrics: LifecycleMetrics = {
  window_days: 30,
  totals: {
    created: 12,
    created_privileged: 3,
    created_normal: 9,
    disappeared: 2,
    renamed: 1,
    pending: 5,
    pending_privileged: 2,
  },
  by_risk: { critical: 1, high: 2, medium: 4, low: 5 },
  by_scope: {
    os: { created: 7, privileged: 2 },
    db: { created: 5, privileged: 1 },
  },
  by_platform: [{ platform: 'ubuntu', created: 12, privileged: 3 }],
  timeseries: [
    { date: '2026-08-07', normal: 4, privileged: 1 },
    { date: '2026-08-08', normal: 5, privileged: 2 },
  ],
  coverage,
}

function event(overrides: Partial<LifecycleEvent>): LifecycleEvent {
  return {
    id: 'event-pending',
    account_id: 'account-1',
    asset_id: 'asset-1',
    asset_id_at_event: 'asset-1',
    asset_hostname_at_event: 'db-prod-1',
    asset_ip_address_at_event: '192.0.2.10',
    account_name: 'new_admin',
    previous_account_name: null,
    auth_source: 'local',
    platform: 'ubuntu',
    native_id: '1001',
    event_type: 'created',
    detected_at: '2026-08-08T11:00:00Z',
    job_id: 'job-1',
    job_target_id: 'target-1',
    connector_agent_job_id: null,
    connector_agent_result_id: null,
    privilege_classification_at_event: 'full_admin',
    is_privileged_at_event: true,
    principal_type_at_event: 'human',
    enabled_status_at_event: 'enabled',
    asset_criticality_at_event: 'critical',
    asset_environment_at_event: 'production',
    risk_at_event: 'critical',
    collection_mode: 'live',
    disposition: 'pending',
    disposition_at: null,
    disposition_by: null,
    disposition_note: null,
    ticket_reference: null,
    suppressed_by_rule_id: null,
    ...overrides,
  }
}

function renderPage(): string {
  return renderToStaticMarkup(
    createElement(MemoryRouter, null, createElement(LifecycleEvents)),
  )
}

function buttonTag(markup: string, label: string): string {
  return markup.match(new RegExp(`<button[^>]*>${label}</button>`))?.[0] ?? ''
}

function ready(events = [event({})], total = events.length, offset = 0) {
  mocks.metrics = { data: metrics, isLoading: false, refetch: vi.fn() }
  mocks.scheduleCoverage = { isLoading: true, refetch: vi.fn() }
  const page = { items: events, total, limit: 100, offset }
  mocks.events = {
    data: page,
    currentData: page,
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }
}

describe('lifecycle page model', () => {
  it('builds the default bounded pending page query', () => {
    expect(lifecycleEventParams({
      eventType: '', scope: '', disposition: 'pending', privilegedOnly: false, offset: 0,
    })).toEqual({ limit: 100, offset: 0, disposition: 'pending' })
  })

  it('routes filter callbacks through the reducer and resets the page offset', () => {
    let state: LifecyclePageState = {
      eventType: '', scope: '', disposition: 'pending', privilegedOnly: false, offset: 100,
    }
    const handlers = createLifecyclePageHandlers(
      (action) => { state = lifecyclePageReducer(state, action) },
      { metrics: vi.fn(), events: vi.fn() },
    )

    handlers.setEventType('renamed')
    expect(state.offset).toBe(0)
    state = { ...state, offset: 100 }
    handlers.setScope('db')
    expect(state.offset).toBe(0)
    state = { ...state, offset: 100 }
    handlers.setDisposition('')
    expect(state.offset).toBe(0)
    state = { ...state, offset: 100 }
    handlers.setPrivilegedOnly(true)
    expect(state.offset).toBe(0)

    expect(state).toEqual({
      eventType: 'renamed', scope: 'db', disposition: '', privilegedOnly: true, offset: 0,
    })
    expect(lifecycleEventParams(state)).toEqual({
      limit: 100, offset: 0, event_type: 'renamed', scope: 'db', is_privileged: true,
    })
  })

  it('keeps previous and next callbacks inside page bounds', () => {
    let state: LifecyclePageState = {
      eventType: '', scope: '', disposition: 'pending', privilegedOnly: false, offset: 0,
    }
    const handlers = createLifecyclePageHandlers(
      (action) => { state = lifecyclePageReducer(state, action) },
      { metrics: vi.fn(), events: vi.fn() },
    )

    handlers.previousPage()
    expect(state.offset).toBe(0)
    handlers.nextPage(220)
    expect(state.offset).toBe(100)
    handlers.nextPage(220)
    expect(state.offset).toBe(200)
    handlers.nextPage(220)
    expect(state.offset).toBe(200)
    handlers.previousPage()
    expect(state.offset).toBe(100)
  })

  it('refreshes lifecycle and detection-readiness queries through the page callback', () => {
    const metricsRefetch = vi.fn()
    const eventsRefetch = vi.fn()
    const readinessRefetch = vi.fn()
    const handlers = createLifecyclePageHandlers(vi.fn(), {
      metrics: metricsRefetch,
      events: eventsRefetch,
      readiness: readinessRefetch,
    })

    handlers.refresh()

    expect(metricsRefetch).toHaveBeenCalledOnce()
    expect(eventsRefetch).toHaveBeenCalledOnce()
    expect(readinessRefetch).toHaveBeenCalledOnce()
  })

  it.each([
    [0, 0, 0, 'Showing 0 of 0 matching events'],
    [0, 100, 220, 'Showing 1–100 of 220 matching events'],
    [200, 20, 220, 'Showing 201–220 of 220 matching events'],
  ])('describes the visible page range honestly', (offset, visible, total, expected) => {
    expect(lifecyclePageLabel(offset, visible, total)).toBe(expected)
  })

  it('serializes concurrent verdicts and clears the active row after success', async () => {
    const active: Array<string | null> = []
    const failures: Array<string | null> = []
    const controller = createDispositionController(
      (id) => active.push(id),
      (identity) => failures.push(identity),
    )
    let resolve!: () => void
    const pending = new Promise<void>((done) => { resolve = done })
    const trigger = vi.fn()
      .mockReturnValueOnce({ unwrap: () => pending })
      .mockReturnValue({ unwrap: () => Promise.resolve() })

    const first = controller.submit(
      trigger,
      { id: 'event-1', identity: 'admin on db-prod-1' },
      'accepted_risk',
    )
    const blocked = controller.submit(
      trigger,
      { id: 'event-2', identity: 'admin on db-prod-2' },
      'unauthorized_revoked',
    )
    await blocked

    expect(trigger).toHaveBeenCalledOnce()
    expect(controller.getActiveEventId()).toBe('event-1')
    expect(active).toEqual(['event-1'])
    resolve()
    await first
    expect(controller.getActiveEventId()).toBeNull()
    expect(active).toEqual(['event-1', null])
    expect(failures).toEqual([null])
  })

  it('retains failed identity, then clears it on the next successful attempt', async () => {
    const active: Array<string | null> = []
    const failures: Array<string | null> = []
    const controller = createDispositionController(
      (id) => active.push(id),
      (identity) => failures.push(identity),
    )
    const trigger = vi.fn()
      .mockReturnValueOnce({ unwrap: () => Promise.reject(new Error('network failure')) })
      .mockReturnValueOnce({ unwrap: () => Promise.resolve() })

    await expect(controller.submit(
      trigger,
      { id: 'event-7', identity: 'new_admin on db-prod-1 (192.0.2.10)' },
      'accepted_risk',
    )).resolves.toBeUndefined()
    expect(trigger).toHaveBeenCalledWith({
      id: 'event-7', body: { disposition: 'accepted_risk' },
    })
    expect(controller.getActiveEventId()).toBeNull()
    expect(active).toEqual(['event-7', null])
    expect(failures).toEqual([null, 'new_admin on db-prod-1 (192.0.2.10)'])

    await controller.submit(
      trigger,
      { id: 'event-8', identity: 'new_admin on db-prod-2 (192.0.2.11)' },
      'expected_provisioned',
    )
    expect(failures).toEqual([null, 'new_admin on db-prod-1 (192.0.2.10)', null])
  })
})

describe('LifecycleEvents', () => {
  beforeEach(() => {
    mocks.roles = ['admin']
    mocks.mutationState = {}
    mocks.setDisposition.mockReset()
    mocks.lastEventParams = undefined
    ready()
  })

  it('renders a loading state while either lifecycle request is pending', () => {
    mocks.metrics = { isLoading: true, refetch: vi.fn() }
    expect(renderPage()).toContain('Loading lifecycle events')
  })

  it.each([
    ['metrics', { status: 503, data: { detail: 'Metrics unavailable' } }],
    ['events', { status: 502, data: { detail: 'Events unavailable' } }],
  ])('surfaces a %s error even while the other request is loading', (source, error) => {
    if (source === 'metrics') {
      mocks.metrics = { error, isLoading: false, refetch: vi.fn() }
      mocks.events = { isLoading: true, refetch: vi.fn() }
    } else {
      mocks.metrics = { data: metrics, isLoading: true, refetch: vi.fn() }
      mocks.events = { error, isLoading: false, refetch: vi.fn() }
    }
    expect(renderPage()).toContain(source === 'metrics' ? 'Metrics unavailable' : 'Events unavailable')
  })

  it('treats a successful metrics response without data as unavailable', () => {
    mocks.metrics = { isLoading: false, refetch: vi.fn() }
    expect(renderPage()).toContain('Lifecycle metrics unavailable')
  })

  it('never renders stale rows while current query arguments are fetching', () => {
    const stalePage = {
      items: [event({ account_name: 'stale_account' })], total: 1, limit: 100, offset: 0,
    }
    mocks.events = {
      data: stalePage,
      currentData: undefined,
      isLoading: false,
      isFetching: true,
      refetch: vi.fn(),
    }

    const markup = renderPage()
    expect(markup).toContain('Loading lifecycle events for current filters')
    expect(markup).not.toContain('stale_account')
    expect(markup).not.toContain('Choose a verdict')
  })

  it('composes qualified counts and immutable account/asset identity', () => {
    const markup = renderPage()

    expect(mocks.lastEventParams).toEqual({ limit: 100, offset: 0, disposition: 'pending' })
    expect(markup).toContain('Coverage is 80%')
    expect(markup.match(/Observed in completed scans/g)).toHaveLength(5)
    expect(markup).toContain('Account creations over time')
    expect(markup).toContain('Showing 1–1 of 1 matching events')
    expect(markup).toContain('db-prod-1')
    expect(markup).toContain('192.0.2.10')
    expect(markup).toContain('local · Native ID 1001')
    expect(markup).toContain('2026-08-08 11:00:00 UTC')
    expect(markup).toContain('>Detected</th>')
    expect(markup).not.toContain('>First seen</th>')
  })

  it('refreshes metrics, events, and readiness from the visible Refresh action', async () => {
    const container = document.createElement('div')
    document.body.append(container)
    const root = createRoot(container)
    try {
      await act(async () => {
        root.render(createElement(MemoryRouter, null, createElement(LifecycleEvents)))
      })
      const refresh = [...container.querySelectorAll('button')]
        .find((candidate) => candidate.textContent === 'Refresh')
      expect(refresh).toBeDefined()

      await act(async () => refresh!.click())

      expect(mocks.metrics.refetch).toHaveBeenCalledOnce()
      expect(mocks.events.refetch).toHaveBeenCalledOnce()
      expect(mocks.scheduleCoverage.refetch).toHaveBeenCalledOnce()
    } finally {
      await act(async () => root.unmount())
      container.remove()
    }
  })

  it('renders the empty table state and bounded pagination controls', () => {
    ready([], 0)
    const markup = renderPage()

    expect(markup).toContain('Showing 0 of 0 matching events')
    expect(markup).toContain('No lifecycle events match these filters.')
    expect(buttonTag(markup, 'Previous')).toContain('disabled=""')
    expect(buttonTag(markup, 'Next')).toContain('disabled=""')
  })

  it.each([
    ['admin', true],
    ['security_analyst', true],
    ['auditor', false],
    ['viewer', false],
  ])('applies the real %s permission set to verdict controls', (role, visible) => {
    mocks.roles = [role]
    const markup = renderPage()
    const label = 'Set verdict for new_admin on db-prod-1 (192.0.2.10)'

    expect(markup.includes(label)).toBe(visible)
    expect(markup.includes('Choose a verdict')).toBe(visible)
  })

  it('offers a verdict only for exactly pending rows', () => {
    ready([
      event({ id: 'pending', account_name: 'pending_account' }),
      event({ id: 'reviewed', account_name: 'reviewed_account', disposition: 'accepted_risk' }),
    ])
    const markup = renderPage()

    expect(markup).toContain('Set verdict for pending_account on db-prod-1 (192.0.2.10)')
    expect(markup).not.toContain('Set verdict for reviewed_account')
    expect(markup.match(/Choose a verdict/g)).toHaveLength(1)
  })

  it('disables every verdict control and identifies the row currently saving', () => {
    ready([
      event({ id: 'event-pending', account_name: 'saving_account' }),
      event({ id: 'event-other', account_name: 'other_account' }),
    ])
    mocks.mutationState = { isLoading: true, originalArgs: { id: 'event-pending' } }
    const markup = renderPage()

    expect(markup.match(/<fieldset disabled=""/g)).toHaveLength(2)
    expect(markup).toContain('Saving verdict for saving_account on db-prod-1')
    expect(markup).not.toContain('Saving verdict for other_account')
  })

  it('disables every verdict control while the current page refreshes', () => {
    ready([
      event({ id: 'event-pending', account_name: 'first_account' }),
      event({ id: 'event-other', account_name: 'second_account' }),
    ])
    mocks.events = { ...mocks.events, isFetching: true }

    expect(renderPage().match(/<fieldset disabled=""/g)).toHaveLength(2)
  })

  it('enables only the valid initial next-page direction', () => {
    ready([event({})], 220)
    const markup = renderPage()

    expect(buttonTag(markup, 'Previous')).toContain('disabled=""')
    expect(buttonTag(markup, 'Next')).not.toContain('disabled=""')
  })

  it('exposes a disposition mutation failure near the events table', () => {
    mocks.mutationState = {
      error: { status: 409, data: { detail: 'Already reviewed' } },
      originalArgs: { id: 'event-pending' },
    }
    const markup = renderPage()

    expect(markup).toContain('Verdict for new_admin on db-prod-1 (192.0.2.10) failed')
    expect(markup).toContain('Already reviewed')
  })
})
