import { configureStore } from '@reduxjs/toolkit'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type {
  DashboardMetrics,
  ExpectedAccountRule,
  ExpectedAccountRuleCreate,
  LifecycleEvent,
  LifecycleMetrics,
} from './types'
import * as apiModule from './apiSlice'

const EVENT: LifecycleEvent = {
  id: 'event-1',
  account_id: 'account-1',
  asset_id: 'asset-1',
  asset_id_at_event: 'asset-1',
  asset_hostname_at_event: 'host-1',
  asset_ip_address_at_event: '192.0.2.10',
  account_name: 'svc_batch',
  previous_account_name: null,
  auth_source: 'local',
  platform: 'rhel',
  native_id: '1001',
  event_type: 'created',
  detected_at: '2026-08-10T12:00:00Z',
  job_id: 'job-1',
  job_target_id: 'target-1',
  connector_agent_job_id: null,
  connector_agent_result_id: null,
  privilege_classification_at_event: 'privileged_service',
  is_privileged_at_event: true,
  principal_type_at_event: 'service',
  enabled_status_at_event: 'enabled',
  asset_criticality_at_event: 'high',
  asset_environment_at_event: 'production',
  risk_at_event: 'critical',
  collection_mode: 'live',
  disposition: 'pending',
  disposition_at: null,
  disposition_by: null,
  disposition_note: null,
  ticket_reference: null,
  suppressed_by_rule_id: null,
}

const RULE: ExpectedAccountRule = {
  id: 'rule-1',
  name: 'Batch accounts',
  description: null,
  scope: 'tag',
  target: { key: 'environment', value: 'production' },
  account_name_glob: 'svc_*',
  match_principal_types: ['service'],
  approved_by: 'security@example.com',
  approved_at: '2026-08-10T12:00:00Z',
  expires_at: null,
  active: true,
}

const METRICS: LifecycleMetrics = {
  window_days: 30,
  totals: {
    created: 1,
    created_privileged: 1,
    created_normal: 0,
    disappeared: 0,
    renamed: 0,
    pending: 1,
    pending_privileged: 1,
  },
  by_risk: { critical: 1, high: 0, medium: 0, low: 0 },
  by_scope: {
    os: { created: 1, privileged: 1 },
    db: { created: 0, privileged: 0 },
  },
  by_platform: [{ platform: 'rhel', created: 1, privileged: 1 }],
  timeseries: [{ date: '2026-08-10', normal: 0, privileged: 1 }],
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

const DASHBOARD: DashboardMetrics = {
  total_assets: 1,
  total_accounts: 1,
  privileged_accounts: 1,
  newly_privileged_last_7d: 1,
  dormant_privileged: 0,
  shared_privileged: 0,
  unknown_review_required: 0,
  last_scan_at: '2026-08-10T12:00:00Z',
  open_alerts: 1,
  by_platform: { rhel: 1 },
  by_classification: { privileged_service: 1 },
  local_admin_sprawl: [],
}

const validRuleCreates = [
  {
    name: 'Global service accounts',
    account_name_glob: 'svc_*',
    approved_by: 'security@example.com',
  },
  {
    name: 'Windows accounts',
    scope: 'platform',
    target: { platform: 'windows' },
    account_name_glob: 'ops_*',
    approved_by: 'security@example.com',
  },
  {
    name: 'Asset account',
    scope: 'asset',
    target: { asset_id: 'asset-1' },
    account_name_glob: 'backup',
    approved_by: 'security@example.com',
  },
  {
    name: 'Asset group accounts',
    scope: 'asset_group',
    target: { asset_ids: ['asset-1'] },
    account_name_glob: 'db_*',
    approved_by: 'security@example.com',
  },
  {
    name: 'Production services',
    scope: 'tag',
    target: { key: 'environment', value: 'production' },
    account_name_glob: 'svc_*',
    approved_by: 'security@example.com',
  },
] satisfies ExpectedAccountRuleCreate[]

// @ts-expect-error global rules cannot carry a scoped target
const invalidGlobalRule: ExpectedAccountRuleCreate = { name: 'Bad', scope: 'global', target: { platform: 'windows' }, account_name_glob: '*', approved_by: 'security@example.com' }
// @ts-expect-error platform rules require a platform target
const invalidPlatformRule: ExpectedAccountRuleCreate = { name: 'Bad', scope: 'platform', target: { asset_id: 'asset-1' }, account_name_glob: '*', approved_by: 'security@example.com' }
// @ts-expect-error asset-group rules require at least one asset id
const invalidAssetGroupRule: ExpectedAccountRuleCreate = { name: 'Bad', scope: 'asset_group', target: { asset_ids: [] }, account_name_glob: '*', approved_by: 'security@example.com' }
// @ts-expect-error tag rules require both key and value
const invalidTagRule: ExpectedAccountRuleCreate = { name: 'Bad', scope: 'tag', target: { key: 'environment' }, account_name_glob: '*', approved_by: 'security@example.com' }
void [invalidGlobalRule, invalidPlatformRule, invalidAssetGroupRule, invalidTagRule]

type TestStore = ReturnType<typeof createTestStore>
let store: TestStore
let requests: Request[]

function createTestStore() {
  return configureStore({
    reducer: {
      [apiModule.api.reducerPath]: apiModule.api.reducer,
      auth: () => ({ accessToken: null, refreshToken: null }),
    },
    middleware: (getDefaultMiddleware) =>
      getDefaultMiddleware().concat(apiModule.api.middleware),
  })
}

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  })
}

function responseFor(request: Request): Response {
  const { pathname } = new URL(request.url)
  if (request.method === 'DELETE') return new Response(null, { status: 204 })
  if (pathname.endsWith('/schedules/coverage')) {
    return jsonResponse({
      assets_total: 1,
      assets_scheduled: 1,
      assets_unscheduled: 0,
      enabled_schedule_count: 1,
      unscheduled_asset_ids: [],
      detection_mode: 'automatic',
    })
  }
  if (pathname.endsWith('/schedules/enable-default')) {
    return jsonResponse({ id: 'schedule-1', name: 'Daily discovery' })
  }
  if (pathname.endsWith('/schedules/schedule-1')) {
    return jsonResponse({ id: 'schedule-1', name: 'Daily discovery' })
  }
  if (pathname.endsWith('/schedules') && request.method === 'POST') {
    return jsonResponse({ id: 'schedule-1', name: 'Daily discovery' })
  }
  if (pathname.endsWith('/schedules')) {
    return jsonResponse({
      items: [{ id: 'schedule-1', name: 'Daily discovery' }],
      total: 1,
      limit: 200,
      offset: 0,
    })
  }
  if (pathname.endsWith('/scan-profiles/seed-defaults')) {
    return jsonResponse({ created: ['Account Inventory'], message: 'Seeded defaults' })
  }
  if (pathname.endsWith('/scan-profiles/profile-1')) {
    return jsonResponse({ id: 'profile-1', name: 'Account Inventory' })
  }
  if (pathname.endsWith('/scan-profiles') && request.method === 'POST') {
    return jsonResponse({ id: 'profile-1', name: 'Account Inventory' })
  }
  if (pathname.endsWith('/dashboard/metrics')) return jsonResponse(DASHBOARD)
  if (pathname.endsWith('/lifecycle/metrics')) return jsonResponse(METRICS)
  if (pathname.endsWith('/lifecycle/events/disposition-bulk')) {
    return jsonResponse({ updated: 2 })
  }
  if (pathname.endsWith('/disposition')) return jsonResponse(EVENT)
  if (pathname.endsWith('/lifecycle/events')) {
    return jsonResponse({ items: [EVENT], total: 1, limit: 50, offset: 0 })
  }
  if (pathname.endsWith('/expected-accounts') && request.method === 'POST') {
    return jsonResponse(RULE)
  }
  if (pathname.endsWith('/expected-accounts')) {
    return jsonResponse({ items: [RULE], total: 1, limit: 50, offset: 0 })
  }
  throw new Error(`Unexpected request: ${request.method} ${request.url}`)
}

function matchingRequests(method: string, path: string): Request[] {
  return requests.filter((request) => {
    const url = new URL(request.url)
    return request.method === method && url.pathname === `/api/v1${path}`
  })
}

async function bodyOf(request: Request): Promise<unknown> {
  return request.clone().json()
}

beforeEach(() => {
  requests = []
  store = createTestStore()
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = input instanceof Request ? input.clone() : new Request(input, init)
    requests.push(request)
    return responseFor(request)
  }))
})

afterEach(() => {
  store.dispatch(apiModule.api.util.resetApiState())
  vi.unstubAllGlobals()
})

describe('lifecycle API boundary', () => {
  it('serializes query defaults, false values, and date filters', async () => {
    await store.dispatch(apiModule.api.endpoints.getLifecycleEvents.initiate()).unwrap()
    await store.dispatch(apiModule.api.endpoints.getLifecycleEvents.initiate({
      is_privileged: false,
      date_from: '2026-08-01T00:00:00+00:00',
      date_to: '2026-08-10T23:59:59+00:00',
      limit: 25,
      offset: 50,
    })).unwrap()
    await store.dispatch(apiModule.api.endpoints.getLifecycleMetrics.initiate()).unwrap()
    await store.dispatch(apiModule.api.endpoints.getExpectedAccounts.initiate()).unwrap()
    await store.dispatch(apiModule.api.endpoints.getExpectedAccounts.initiate({
      active: false,
      limit: 25,
      offset: 25,
    })).unwrap()

    const eventRequests = matchingRequests('GET', '/lifecycle/events')
    expect(eventRequests).toHaveLength(2)
    expect(new URL(eventRequests[0].url).searchParams.get('limit')).toBe('50')
    expect(Object.fromEntries(new URL(eventRequests[1].url).searchParams)).toEqual({
      is_privileged: 'false',
      date_from: '2026-08-01T00:00:00+00:00',
      date_to: '2026-08-10T23:59:59+00:00',
      limit: '25',
      offset: '50',
    })
    const metricRequests = matchingRequests('GET', '/lifecycle/metrics')
    expect(metricRequests).toHaveLength(1)
    expect(new URL(metricRequests[0].url).search).toBe('')
    const ruleRequests = matchingRequests('GET', '/expected-accounts')
    expect(ruleRequests).toHaveLength(2)
    expect(new URL(ruleRequests[0].url).searchParams.get('limit')).toBe('50')
    expect(Object.fromEntries(new URL(ruleRequests[1].url).searchParams)).toEqual({
      active: 'false',
      limit: '25',
      offset: '25',
    })
  })

  it('sends disposition and expected-account mutations to the backend contract', async () => {
    const disposition = {
      disposition: 'unauthorized_revoked' as const,
      note: 'Revoked after review',
      ticket_reference: 'SEC-42',
    }
    const bulk = { ...disposition, event_ids: ['event-1', 'event-2'] }
    const create = validRuleCreates[4]

    await store.dispatch(apiModule.api.endpoints.setDisposition.initiate({
      id: 'event-1',
      body: disposition,
    })).unwrap()
    await store.dispatch(apiModule.api.endpoints.setDispositionBulk.initiate(bulk)).unwrap()
    await store.dispatch(apiModule.api.endpoints.createExpectedAccount.initiate(create)).unwrap()
    await store.dispatch(apiModule.api.endpoints.deactivateExpectedAccount.initiate('rule-1')).unwrap()

    const singleRequest = matchingRequests('POST', '/lifecycle/events/event-1/disposition')
    const bulkRequest = matchingRequests('POST', '/lifecycle/events/disposition-bulk')
    const createRequest = matchingRequests('POST', '/expected-accounts')
    expect(singleRequest).toHaveLength(1)
    expect(bulkRequest).toHaveLength(1)
    expect(createRequest).toHaveLength(1)
    expect(matchingRequests('DELETE', '/expected-accounts/rule-1')).toHaveLength(1)
    expect(await bodyOf(singleRequest[0])).toEqual(disposition)
    expect(await bodyOf(bulkRequest[0])).toEqual(bulk)
    expect(await bodyOf(createRequest[0])).toEqual(create)
  })

  it.each(['single', 'bulk'] as const)(
    'refetches lifecycle and dashboard data after a %s disposition',
    async (mutationKind) => {
    await store.dispatch(apiModule.api.endpoints.getLifecycleEvents.initiate()).unwrap()
    await store.dispatch(apiModule.api.endpoints.getLifecycleMetrics.initiate()).unwrap()
    await store.dispatch(apiModule.api.endpoints.getDashboardMetrics.initiate()).unwrap()
    requests = []

    if (mutationKind === 'single') {
      await store.dispatch(apiModule.api.endpoints.setDisposition.initiate({
        id: 'event-1',
        body: { disposition: 'accepted_risk' },
      })).unwrap()
    } else {
      await store.dispatch(apiModule.api.endpoints.setDispositionBulk.initiate({
        event_ids: ['event-1'],
        disposition: 'accepted_risk',
      })).unwrap()
    }

    await vi.waitFor(() => {
      expect(matchingRequests('GET', '/lifecycle/events')).toHaveLength(1)
      expect(matchingRequests('GET', '/lifecycle/metrics')).toHaveLength(1)
      expect(matchingRequests('GET', '/dashboard/metrics')).toHaveLength(1)
    })
    },
  )

  it('refetches expected-account and lifecycle data after creating a rule', async () => {
    await store.dispatch(apiModule.api.endpoints.getExpectedAccounts.initiate()).unwrap()
    await store.dispatch(apiModule.api.endpoints.getLifecycleEvents.initiate()).unwrap()
    requests = []

    await store.dispatch(apiModule.api.endpoints.createExpectedAccount.initiate(
      validRuleCreates[4],
    )).unwrap()

    await vi.waitFor(() => {
      expect(matchingRequests('GET', '/expected-accounts')).toHaveLength(1)
      expect(matchingRequests('GET', '/lifecycle/events')).toHaveLength(1)
    })
  })

  it('refetches only expected-account data after deactivating a rule', async () => {
    await store.dispatch(apiModule.api.endpoints.getExpectedAccounts.initiate()).unwrap()
    await store.dispatch(apiModule.api.endpoints.getLifecycleEvents.initiate()).unwrap()
    requests = []

    await store.dispatch(
      apiModule.api.endpoints.deactivateExpectedAccount.initiate('rule-1'),
    ).unwrap()

    await vi.waitFor(() => {
      expect(matchingRequests('GET', '/expected-accounts')).toHaveLength(1)
    })
    expect(matchingRequests('GET', '/lifecycle/events')).toHaveLength(0)
  })

  it.each(['create', 'update', 'delete', 'enable-default'] as const)(
    'refetches schedule list and readiness coverage after %s',
    async (operation) => {
      await store.dispatch(apiModule.api.endpoints.getSchedules.initiate()).unwrap()
      await store.dispatch(apiModule.api.endpoints.getScheduleCoverage.initiate()).unwrap()
      requests = []

      const body = {
        name: 'Daily discovery',
        description: null,
        cron: '0 2 * * *',
        profile_id: 'profile-1',
        scope: { all_enabled: true },
        enabled: true,
        requires_approval: false,
      }
      if (operation === 'create') {
        await store.dispatch(apiModule.api.endpoints.createSchedule.initiate(body)).unwrap()
      } else if (operation === 'update') {
        await store.dispatch(apiModule.api.endpoints.updateSchedule.initiate({
          id: 'schedule-1', body,
        })).unwrap()
      } else if (operation === 'delete') {
        await store.dispatch(apiModule.api.endpoints.deleteSchedule.initiate('schedule-1')).unwrap()
      } else {
        await store.dispatch(apiModule.api.endpoints.enableDefaultSchedule.initiate()).unwrap()
      }

      await vi.waitFor(() => {
        expect(matchingRequests('GET', '/schedules')).toHaveLength(1)
        expect(matchingRequests('GET', '/schedules/coverage')).toHaveLength(1)
      })
    },
  )

  it.each(['seed', 'create', 'update', 'delete'] as const)(
    'refetches schedule list and readiness coverage after profile %s',
    async (operation) => {
      await store.dispatch(apiModule.api.endpoints.getSchedules.initiate()).unwrap()
      await store.dispatch(apiModule.api.endpoints.getScheduleCoverage.initiate()).unwrap()
      requests = []

      const body = {
        name: 'Account Inventory',
        description: 'Account-only discovery',
        platforms: ['rhel' as const],
        mode: 'safe' as const,
        probe_selection: { probes: ['getent_passwd'] },
        target_scope: { all_enabled: true },
        timeout_seconds: 60,
        retry_count: 1,
        concurrency_limit: 5,
        throttle_ms: 0,
        credential_strategy: 'default',
        collect_password_policy: false,
      }
      if (operation === 'seed') {
        await store.dispatch(apiModule.api.endpoints.seedScanProfiles.initiate()).unwrap()
      } else if (operation === 'create') {
        await store.dispatch(apiModule.api.endpoints.createScanProfile.initiate(body)).unwrap()
      } else if (operation === 'update') {
        await store.dispatch(apiModule.api.endpoints.updateScanProfile.initiate({
          id: 'profile-1', body,
        })).unwrap()
      } else {
        await store.dispatch(apiModule.api.endpoints.deleteScanProfile.initiate('profile-1')).unwrap()
      }

      await vi.waitFor(() => {
        expect(matchingRequests('GET', '/schedules')).toHaveLength(1)
        expect(matchingRequests('GET', '/schedules/coverage')).toHaveLength(1)
      })
    },
  )
})

describe('lifecycle API exports', () => {
  it('exports generated hooks for every lifecycle endpoint', () => {
    const exports = apiModule as unknown as Record<string, unknown>
    const hookNames = [
      'useGetLifecycleEventsQuery',
      'useGetLifecycleMetricsQuery',
      'useSetDispositionMutation',
      'useSetDispositionBulkMutation',
      'useGetExpectedAccountsQuery',
      'useCreateExpectedAccountMutation',
      'useDeactivateExpectedAccountMutation',
    ]

    for (const hookName of hookNames) {
      expect(exports[hookName], `${hookName} must be exported`).toBeTypeOf('function')
    }
  })
})
