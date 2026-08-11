import { configureStore } from '@reduxjs/toolkit'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type {
  Page,
  ReportNotification,
  ReportRun,
  ReportSchedule,
  ReportScheduleCreate,
  ReportScheduleUpdate,
} from './reportTypes'
import * as apiModule from './reportApi'
import { tokensRefreshed } from '../store/authSlice'

const SCHEDULE: ReportSchedule = {
  id: 'schedule-1',
  name: 'Daily privileged creations',
  description: null,
  report_type: 'account_lifecycle',
  cron: '0 7 * * *',
  parameters: { event_types: ['created'], only_privileged: true, window_days: 1 },
  format: 'csv',
  enabled: true,
  email_recipients: null,
  last_run_at: '2026-08-11T01:00:00Z',
  last_success_at: '2026-08-11T01:01:00Z',
  next_run_at: '2026-08-11T23:00:00Z',
  created_by: 'analyst@example.com',
}

const RUN: ReportRun = {
  id: 'run-1',
  schedule_id: 'schedule-1',
  report_type: 'account_lifecycle',
  window_start: '2026-08-10T01:01:00Z',
  window_end: '2026-08-11T01:01:00Z',
  status: 'success',
  started_at: '2026-08-11T01:01:00Z',
  finished_at: '2026-08-11T01:02:00Z',
  row_count: 12,
  coverage_snapshot: { coverage_pct: 98.4, assets_stale: 2 },
  artifact_filename: 'daily.csv',
  error_detail: null,
  delivery_status: 'sent',
  delivery_started_at: '2026-08-11T01:02:00Z',
  delivery_error: null,
}

const NOTIFICATION: ReportNotification = {
  id: 'notification-1',
  title: 'Report ready: Daily privileged creations',
  body: '12 rows. Coverage 98.4% (2 assets stale).',
  created_at: '2026-08-11T01:02:00Z',
  report_run_id: 'run-1',
  filename: 'daily.csv',
}

const CREATE: ReportScheduleCreate = {
  name: 'Daily privileged creations',
  cron: '0 7 * * *',
  parameters: { event_types: ['created'], only_privileged: true, window_days: 1 },
  format: 'csv',
}

const UPDATE: ReportScheduleUpdate = { enabled: false }

type TestStore = ReturnType<typeof createTestStore>
let store: TestStore
let requests: Request[]
let downloadClick: ReturnType<typeof vi.fn>
let downloadRemove: ReturnType<typeof vi.fn>
let appendDownload: ReturnType<typeof vi.fn>

function createTestStore(accessToken = 'report-token', refreshToken: string | null = null) {
  return configureStore({
    reducer: {
      [apiModule.reportApi.reducerPath]: apiModule.reportApi.reducer,
      auth: (
        state = { accessToken, refreshToken },
        action: ReturnType<typeof tokensRefreshed>,
      ) => tokensRefreshed.match(action)
        ? {
            accessToken: action.payload.accessToken,
            refreshToken: action.payload.refreshToken,
          }
        : state,
    },
    middleware: (getDefaultMiddleware) =>
      getDefaultMiddleware().concat(apiModule.reportApi.middleware),
  })
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
}

function page<T>(items: T[], limit: number, offset: number): Page<T> {
  return { items, total: items.length, limit, offset }
}

function responseFor(request: Request): Response {
  const { pathname } = new URL(request.url)
  if (pathname.endsWith('/report-runs/run-1/download')) {
    return new Response(new Blob(['account_name\nsvc_batch\n'], { type: 'text/csv' }), {
      headers: {
        'Content-Type': 'text/csv',
        'Content-Disposition': 'attachment; filename="daily.csv"',
      },
    })
  }
  if (request.method === 'DELETE') return new Response(null, { status: 204 })
  if (pathname.endsWith('/report-notifications')) {
    return jsonResponse(page([NOTIFICATION], 10, 0))
  }
  if (pathname.endsWith('/report-schedules/schedule-1/runs')) {
    return jsonResponse(page([RUN], 25, 0))
  }
  if (pathname.endsWith('/report-schedules/schedule-1/run')) return jsonResponse(RUN, 202)
  if (pathname.endsWith('/report-schedules/schedule-1')) return jsonResponse(SCHEDULE)
  if (pathname.endsWith('/report-schedules') && request.method === 'POST') {
    return jsonResponse(SCHEDULE, 201)
  }
  if (pathname.endsWith('/report-schedules')) return jsonResponse(page([SCHEDULE], 100, 0))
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
  downloadClick = vi.fn()
  downloadRemove = vi.fn()
  appendDownload = vi.fn()
  vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:report-download')
  vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined)
  vi.stubGlobal('document', {
    createElement: () => ({
      href: '',
      download: '',
      hidden: false,
      click: downloadClick,
      remove: downloadRemove,
    }),
    body: { append: appendDownload },
  })
  vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = input instanceof Request ? input.clone() : new Request(input, init)
    requests.push(request)
    return responseFor(request)
  }))
})

afterEach(() => {
  store.dispatch(apiModule.reportApi.util.resetApiState())
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('scheduled-report API contract', () => {
  it('requests report notifications with bearer auth and bounded pagination', async () => {
    await store.dispatch(apiModule.reportApi.endpoints.getReportNotifications.initiate({
      limit: 10,
      offset: 0,
    })).unwrap()

    const request = matchingRequests('GET', '/report-notifications')[0]
    expect(request.headers.get('Authorization')).toBe('Bearer report-token')
    expect(Object.fromEntries(new URL(request.url).searchParams)).toEqual({
      limit: '10',
      offset: '0',
    })
    expect(apiModule.reportApi.util.selectInvalidatedBy(store.getState(), [{
      type: 'ReportNotifications',
      id: 'LIST',
    }]).map(({ endpointName }) => endpointName)).toEqual(['getReportNotifications'])
  })

  it('serializes list, create, update, delete, run, and history requests exactly', async () => {
    await store.dispatch(apiModule.reportApi.endpoints.getReportSchedules.initiate({
      limit: 100,
      offset: 0,
    })).unwrap()
    await store.dispatch(apiModule.reportApi.endpoints.createReportSchedule.initiate(CREATE)).unwrap()
    await store.dispatch(apiModule.reportApi.endpoints.updateReportSchedule.initiate({
      id: 'schedule-1',
      body: UPDATE,
    })).unwrap()
    await store.dispatch(apiModule.reportApi.endpoints.deleteReportSchedule.initiate('schedule-1')).unwrap()
    await store.dispatch(apiModule.reportApi.endpoints.runReportSchedule.initiate('schedule-1')).unwrap()
    await store.dispatch(apiModule.reportApi.endpoints.getReportRuns.initiate({
      scheduleId: 'schedule-1',
      limit: 25,
      offset: 0,
    })).unwrap()

    const list = matchingRequests('GET', '/report-schedules')[0]
    expect(Object.fromEntries(new URL(list.url).searchParams)).toEqual({
      limit: '100',
      offset: '0',
    })
    expect(await bodyOf(matchingRequests('POST', '/report-schedules')[0])).toEqual(CREATE)
    expect(await bodyOf(matchingRequests('PATCH', '/report-schedules/schedule-1')[0]))
      .toEqual(UPDATE)
    expect(matchingRequests('DELETE', '/report-schedules/schedule-1')).toHaveLength(1)
    expect(matchingRequests('POST', '/report-schedules/schedule-1/run')).toHaveLength(1)
    const history = matchingRequests('GET', '/report-schedules/schedule-1/runs')[0]
    expect(Object.fromEntries(new URL(history.url).searchParams)).toEqual({
      limit: '25',
      offset: '0',
    })
  })

  it('refetches only the schedule list after create and update', async () => {
    await store.dispatch(apiModule.reportApi.endpoints.getReportSchedules.initiate({
      limit: 100,
      offset: 0,
    })).unwrap()
    requests = []

    await store.dispatch(apiModule.reportApi.endpoints.createReportSchedule.initiate(CREATE)).unwrap()
    await vi.waitFor(() => expect(matchingRequests('GET', '/report-schedules')).toHaveLength(1))

    requests = []
    await store.dispatch(apiModule.reportApi.endpoints.updateReportSchedule.initiate({
      id: 'schedule-1',
      body: UPDATE,
    })).unwrap()
    await vi.waitFor(() => expect(matchingRequests('GET', '/report-schedules')).toHaveLength(1))
    expect(matchingRequests('GET', '/report-schedules/schedule-1/runs')).toHaveLength(0)
  })

  it.each(['delete', 'run'] as const)(
    'refetches schedules and selected history after %s',
    async (operation) => {
      await store.dispatch(apiModule.reportApi.endpoints.getReportSchedules.initiate({
        limit: 100,
        offset: 0,
      })).unwrap()
      await store.dispatch(apiModule.reportApi.endpoints.getReportRuns.initiate({
        scheduleId: 'schedule-1',
        limit: 25,
        offset: 0,
      })).unwrap()
      requests = []

      if (operation === 'delete') {
        await store.dispatch(apiModule.reportApi.endpoints.deleteReportSchedule.initiate('schedule-1'))
          .unwrap()
      } else {
        await store.dispatch(apiModule.reportApi.endpoints.runReportSchedule.initiate('schedule-1'))
          .unwrap()
      }

      await vi.waitFor(() => {
        expect(matchingRequests('GET', '/report-schedules')).toHaveLength(1)
        expect(matchingRequests('GET', '/report-schedules/schedule-1/runs')).toHaveLength(1)
      })
    },
  )

  it('downloads the artifact as a bearer-authenticated Blob with a safe filename', async () => {
    vi.useFakeTimers()
    const download = await store.dispatch(
      apiModule.reportApi.endpoints.downloadReportRun.initiate('run-1'),
    ).unwrap()

    const request = matchingRequests('GET', '/report-runs/run-1/download')[0]
    expect(request.headers.get('Authorization')).toBe('Bearer report-token')
    expect(download.filename).toBe('daily.csv')
    expect(URL.createObjectURL).toHaveBeenCalledWith(expect.any(Blob))
    expect(appendDownload).toHaveBeenCalledOnce()
    expect(downloadClick).toHaveBeenCalledOnce()
    expect(downloadRemove).toHaveBeenCalledOnce()
    await Promise.resolve()
    expect(URL.revokeObjectURL).not.toHaveBeenCalled()
    vi.runAllTimers()
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:report-download')
  })

  it('removes the temporary link and later revokes the Blob URL when clicking throws', async () => {
    vi.useFakeTimers()
    downloadClick.mockImplementationOnce(() => { throw new Error('click failed') })

    await expect(store.dispatch(
      apiModule.reportApi.endpoints.downloadReportRun.initiate('run-1'),
    ).unwrap()).rejects.toBeDefined()

    expect(downloadRemove).toHaveBeenCalledOnce()
    expect(URL.revokeObjectURL).not.toHaveBeenCalled()
    vi.runAllTimers()
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:report-download')
  })

  it('refreshes once before downloading and never clicks for the rejected response', async () => {
    store = createTestStore('expired-token', 'refresh-token')
    vi.mocked(fetch).mockImplementation(async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = input instanceof Request ? input.clone() : new Request(input, init)
      requests.push(request)
      const { pathname } = new URL(request.url)
      if (pathname.endsWith('/auth/refresh')) {
        return jsonResponse({ access_token: 'fresh-token', refresh_token: 'fresh-refresh' })
      }
      if (request.headers.get('Authorization') === 'Bearer expired-token') {
        return jsonResponse({ detail: 'Expired' }, 401)
      }
      return responseFor(request)
    })

    await store.dispatch(apiModule.reportApi.endpoints.downloadReportRun.initiate('run-1'))
      .unwrap()

    const attempts = matchingRequests('GET', '/report-runs/run-1/download')
    expect(attempts.map((request) => request.headers.get('Authorization'))).toEqual([
      'Bearer expired-token',
      'Bearer fresh-token',
    ])
    expect(downloadClick).toHaveBeenCalledOnce()
  })

  it('exports generated hooks for every scheduled-report endpoint', () => {
    const exports = apiModule as unknown as Record<string, unknown>
    for (const hookName of [
      'useGetReportSchedulesQuery',
      'useCreateReportScheduleMutation',
      'useUpdateReportScheduleMutation',
      'useDeleteReportScheduleMutation',
      'useRunReportScheduleMutation',
      'useGetReportRunsQuery',
      'useGetReportNotificationsQuery',
      'useDownloadReportRunMutation',
    ]) {
      expect(exports[hookName], hookName).toBeTypeOf('function')
    }
  })
})
