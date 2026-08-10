import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import type { LifecycleEvent, LifecycleMetrics } from '../../api/types'

const mocks = vi.hoisted(() => ({
  canDispose: true,
  events: {} as Record<string, unknown>,
  metrics: {} as Record<string, unknown>,
  mutationState: {} as Record<string, unknown>,
  setDisposition: vi.fn(),
}))

vi.mock('../../api/apiSlice', () => ({
  useGetLifecycleEventsQuery: () => mocks.events,
  useGetLifecycleMetricsQuery: () => mocks.metrics,
  useSetDispositionMutation: () => [mocks.setDisposition, mocks.mutationState],
}))

vi.mock('../../app/rbac', () => ({
  useCan: () => (permission: string) => permission === 'lifecycle:dispose' && mocks.canDispose,
}))

import LifecycleEvents from './LifecycleEvents'
import { lifecycleEventParams, submitDisposition } from './lifecycleEventsModel'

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
  return renderToStaticMarkup(createElement(LifecycleEvents))
}

function ready(events = [event({})], total = events.length) {
  mocks.metrics = { data: metrics, isLoading: false, refetch: vi.fn() }
  mocks.events = {
    data: { items: events, total, limit: 100, offset: 0 },
    isLoading: false,
    refetch: vi.fn(),
  }
}

describe('lifecycleEventParams', () => {
  it('defaults to pending events with a bounded first page', () => {
    expect(lifecycleEventParams({
      eventType: '',
      scope: '',
      disposition: 'pending',
      privilegedOnly: false,
    })).toEqual({ limit: 100, disposition: 'pending' })
  })

  it('includes changed filters and omits filters reset to all', () => {
    expect(lifecycleEventParams({
      eventType: 'renamed',
      scope: 'db',
      disposition: '',
      privilegedOnly: true,
    })).toEqual({ limit: 100, event_type: 'renamed', scope: 'db', is_privileged: true })
  })
})

describe('LifecycleEvents', () => {
  beforeEach(() => {
    mocks.canDispose = true
    mocks.mutationState = {}
    mocks.setDisposition.mockReset()
    ready()
  })

  it('renders a loading state while either lifecycle request is pending', () => {
    mocks.metrics = { isLoading: true, refetch: vi.fn() }

    expect(renderPage()).toContain('Loading lifecycle events')
  })

  it.each([
    ['metrics', { status: 503, data: { detail: 'Metrics unavailable' } }],
    ['events', { status: 502, data: { detail: 'Events unavailable' } }],
  ])('renders the %s request error', (source, error) => {
    if (source === 'metrics') mocks.metrics = { error, isLoading: false, refetch: vi.fn() }
    else mocks.events = { error, isLoading: false, refetch: vi.fn() }

    expect(renderPage()).toContain(source === 'metrics' ? 'Metrics unavailable' : 'Events unavailable')
  })

  it('treats a successful metrics response without data as unavailable', () => {
    mocks.metrics = { isLoading: false, refetch: vi.fn() }

    expect(renderPage()).toContain('Lifecycle metrics unavailable')
  })

  it('composes coverage, four qualified metrics, chart, filters, and an honest page total', () => {
    const markup = renderPage()

    expect(markup).toContain('Coverage is 80%')
    expect(markup).toContain('Pending PID reviews')
    expect(markup).toContain('New privileged (30d)')
    expect(markup).toContain('New normal (30d)')
    expect(markup).toContain('Disappeared / renamed')
    expect(markup.match(/Observed in completed scans/g)).toHaveLength(5)
    expect(markup).toContain('Account creations over time')
    expect(markup).toContain('Showing 1 of 1 matching events')
    expect(markup).toContain('<table')
    expect(markup).toContain('Event type')
    expect(markup).toContain('Target scope')
    expect(markup).toContain('Disposition')
  })

  it('renders the empty table state when no event matches the filters', () => {
    ready([], 0)

    const markup = renderPage()
    expect(markup).toContain('Showing 0 of 0 matching events')
    expect(markup).toContain('No lifecycle events match these filters.')
  })

  it.each(['admin', 'security analyst'])('shows a pending-row verdict control to an authorized %s', () => {
    const markup = renderPage()

    expect(markup).toContain('Set verdict for new_admin')
    expect(markup).toContain('Choose a verdict')
  })

  it.each(['auditor', 'viewer'])('hides disposition controls from a read-only %s', () => {
    mocks.canDispose = false

    const markup = renderPage()
    expect(markup).not.toContain('Set verdict for new_admin')
    expect(markup).not.toContain('Choose a verdict')
  })

  it('offers a verdict only for exactly pending rows', () => {
    ready([
      event({ id: 'pending', account_name: 'pending_account' }),
      event({
        id: 'reviewed',
        account_name: 'reviewed_account',
        disposition: 'accepted_risk',
      }),
    ])

    const markup = renderPage()
    expect(markup).toContain('Set verdict for pending_account')
    expect(markup).not.toContain('Set verdict for reviewed_account')
    expect(markup.match(/Choose a verdict/g)).toHaveLength(1)
  })

  it('exposes a disposition mutation failure near the events table', () => {
    mocks.mutationState = { error: { status: 409, data: { detail: 'Already reviewed' } } }

    expect(renderPage()).toContain('Already reviewed')
  })
})

describe('submitDisposition', () => {
  it('sends the selected verdict and consumes a rejected unwrap promise', async () => {
    const unwrap = vi.fn().mockRejectedValue(new Error('network failure'))
    const trigger = vi.fn().mockReturnValue({ unwrap })

    await expect(submitDisposition(trigger, 'event-7', 'accepted_risk')).resolves.toBeUndefined()
    expect(trigger).toHaveBeenCalledWith({
      id: 'event-7',
      body: { disposition: 'accepted_risk' },
    })
    expect(unwrap).toHaveBeenCalledOnce()
  })
})
