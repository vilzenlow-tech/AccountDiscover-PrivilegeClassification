import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import type { ReportRun, ReportSchedule } from '../../api/reportTypes'

const mocks = vi.hoisted(() => ({
  roles: ['admin'] as string[],
  schedules: {} as Record<string, unknown>,
  runs: {} as Record<string, unknown>,
  notifications: {} as Record<string, unknown>,
  scheduleQueryOptions: undefined as unknown,
  runQueryOptions: undefined as unknown,
  notificationQueryOptions: undefined as unknown,
  create: vi.fn(),
  update: vi.fn(),
  remove: vi.fn(),
  run: vi.fn(),
  download: vi.fn(),
}))

vi.mock('../../api/reportApi', () => ({
  useGetReportSchedulesQuery: (_args: unknown, options: unknown) => {
    mocks.scheduleQueryOptions = options
    return mocks.schedules
  },
  useGetReportRunsQuery: (_args: unknown, options: unknown) => {
    mocks.runQueryOptions = options
    return mocks.runs
  },
  useGetReportNotificationsQuery: (_args: unknown, options: unknown) => {
    mocks.notificationQueryOptions = options
    return mocks.notifications
  },
  useCreateReportScheduleMutation: () => [mocks.create, {}],
  useUpdateReportScheduleMutation: () => [mocks.update, {}],
  useDeleteReportScheduleMutation: () => [mocks.remove, {}],
  useRunReportScheduleMutation: () => [mocks.run, {}],
  useDownloadReportRunMutation: () => [mocks.download, {}],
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

import ReportSchedules from './ReportSchedules'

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
  last_run_at: '2026-08-10T23:00:00Z',
  last_success_at: '2026-08-10T23:00:00Z',
  next_run_at: '2026-08-11T23:00:00Z',
  created_by: 'analyst@example.com',
}

const RUN: ReportRun = {
  id: 'run-1',
  schedule_id: 'schedule-1',
  report_type: 'account_lifecycle',
  window_start: '2026-08-09T23:00:00Z',
  window_end: '2026-08-10T23:00:00Z',
  status: 'success',
  started_at: '2026-08-10T23:00:00Z',
  finished_at: '2026-08-10T23:01:00Z',
  row_count: 7,
  coverage_snapshot: { coverage_pct: 100, assets_stale: 0 },
  artifact_filename: 'daily.csv',
  error_detail: null,
  delivery_status: 'failed',
  delivery_started_at: '2026-08-10T23:01:00Z',
  delivery_error: 'Email delivery failed; report remains available.',
}

function ready(items: ReportSchedule[] = [SCHEDULE]) {
  const page = { items, total: items.length, limit: 100, offset: 0 }
  mocks.schedules = {
    data: page,
    currentData: page,
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }
  const runPage = { items: [RUN], total: 1, limit: 25, offset: 0 }
  mocks.runs = {
    data: runPage,
    currentData: runPage,
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }
  const notificationPage = {
    items: [{
      id: 'notification-1',
      title: 'Report ready: Daily privileged creations',
      body: '7 rows. Coverage 100% (0 assets stale).',
      created_at: '2026-08-10T23:01:00Z',
      report_run_id: 'run-1',
      filename: 'daily.csv',
    }],
    total: 1,
    limit: 10,
    offset: 0,
  }
  mocks.notifications = {
    data: notificationPage,
    currentData: notificationPage,
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }
}

function renderPage(): string {
  return renderToStaticMarkup(createElement(ReportSchedules))
}

beforeEach(() => {
  mocks.roles = ['admin']
  mocks.scheduleQueryOptions = undefined
  mocks.runQueryOptions = undefined
  mocks.notificationQueryOptions = undefined
  ready()
})

describe('ReportSchedules render states', () => {
  it('fails closed for viewers and skips all report queries', () => {
    mocks.roles = ['viewer']

    const markup = renderPage()

    expect(markup).toContain('Access restricted')
    expect(markup).not.toContain(SCHEDULE.name)
    expect(mocks.scheduleQueryOptions).toEqual({
      skip: true,
      refetchOnMountOrArgChange: true,
    })
    expect(mocks.runQueryOptions).toMatchObject({ skip: true })
    expect(mocks.notificationQueryOptions).toMatchObject({ skip: true })
  })

  it('polls and renders recent report notifications with GMT+8 timestamps', () => {
    const markup = renderPage()

    expect(mocks.notificationQueryOptions).toEqual({
      skip: false,
      pollingInterval: 30_000,
      skipPollingIfUnfocused: true,
      refetchOnMountOrArgChange: true,
    })
    expect(markup).toContain('Recent report notifications')
    expect(markup).toContain('Report ready: Daily privileged creations')
    expect(markup).toContain('2026-08-11 07:01 GMT+8')
    expect(markup).toContain('Download daily.csv')
  })

  it('renders loading, error, and empty states without stale actions', () => {
    mocks.schedules = { isLoading: true, isFetching: true, refetch: vi.fn() }
    expect(renderPage()).toContain('Loading report schedules')

    mocks.schedules = {
      error: { status: 503, data: { detail: 'Schedule service unavailable' } },
      isLoading: false,
      isFetching: false,
      refetch: vi.fn(),
    }
    expect(renderPage()).toContain('Schedule service unavailable')

    ready([])
    expect(renderPage()).toContain('No report schedules yet.')
  })

  it('does not render stale data while a requested page has no currentData', () => {
    const stale = { items: [SCHEDULE], total: 1, limit: 100, offset: 0 }
    mocks.schedules = {
      data: stale,
      currentData: undefined,
      isLoading: false,
      isFetching: true,
      refetch: vi.fn(),
    }

    const markup = renderPage()

    expect(markup).toContain('Loading report schedules')
    expect(markup).not.toContain(SCHEDULE.name)
    expect(markup).not.toContain(`Run ${SCHEDULE.name} now`)
  })

  it('withholds cached schedule data and actions when a refresh fails', () => {
    const cached = { items: [SCHEDULE], total: 1, limit: 100, offset: 0 }
    mocks.schedules = {
      data: cached,
      currentData: cached,
      error: { status: 503, data: { detail: 'Schedule refresh failed' } },
      isLoading: false,
      isFetching: false,
      refetch: vi.fn(),
    }

    const markup = renderPage()

    expect(markup).toContain('Schedule refresh failed')
    expect(markup).not.toContain(SCHEDULE.name)
    expect(markup).not.toContain('New schedule')
    expect(markup).not.toContain(`Run ${SCHEDULE.name} now`)
  })

  it.each([
    ['admin', true, true, true],
    ['security_analyst', true, true, false],
    ['auditor', false, false, false],
  ] as const)(
    'renders the exact action matrix for %s',
    (role, canCreate, canRun, canAdmin) => {
      mocks.roles = [role]

      const markup = renderPage()

      expect(markup.includes('New schedule')).toBe(canCreate)
      expect(markup.includes(`Run ${SCHEDULE.name} now`)).toBe(canRun)
      expect(markup.includes(`Disable ${SCHEDULE.name}`)).toBe(canAdmin)
      expect(markup.includes(`Delete ${SCHEDULE.name}`)).toBe(canAdmin)
      expect(markup).toContain(`View history for ${SCHEDULE.name}`)
    },
  )

  it('labels the schedule timestamps and timezone explicitly', () => {
    const markup = renderPage()

    expect(markup).toContain('Cron (GMT+8)')
    expect(markup).toContain('2026-08-12 07:00 GMT+8')
    expect(markup).toContain('2026-08-11 07:00 GMT+8')
  })
})
