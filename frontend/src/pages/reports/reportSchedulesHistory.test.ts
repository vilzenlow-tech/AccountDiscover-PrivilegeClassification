// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { ReportRun, ReportSchedule } from '../../api/reportTypes'

const mocks = vi.hoisted(() => ({
  roles: ['auditor'] as string[],
  schedules: {} as Record<string, unknown>,
  runQuery: vi.fn(),
  runArgs: [] as unknown[],
  create: vi.fn(),
  update: vi.fn(),
  remove: vi.fn(),
  run: vi.fn(),
  download: vi.fn(),
}))

vi.mock('../../api/reportApi', () => ({
  useGetReportSchedulesQuery: () => mocks.schedules,
  useGetReportNotificationsQuery: () => ({
    data: { items: [], total: 0, limit: 10, offset: 0 },
    currentData: { items: [], total: 0, limit: 10, offset: 0 },
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }),
  useGetReportRunsQuery: (args: unknown) => {
    mocks.runArgs.push(args)
    return mocks.runQuery(args)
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

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const SCHEDULES: ReportSchedule[] = [
  {
    id: 'schedule-1', name: 'Daily evidence', description: null,
    report_type: 'account_lifecycle', cron: '0 7 * * *',
    parameters: { event_types: ['created'], only_privileged: true, window_days: 1 },
    format: 'csv', enabled: true, email_recipients: null, last_run_at: null,
    last_success_at: null, next_run_at: '2026-08-11T23:00:00Z', created_by: null,
  },
  {
    id: 'schedule-2', name: 'Monthly evidence', description: null,
    report_type: 'account_lifecycle', cron: '0 7 1 * *',
    parameters: { event_types: ['created'], only_privileged: false, window_days: 30 },
    format: 'xlsx', enabled: true, email_recipients: null, last_run_at: null,
    last_success_at: null, next_run_at: '2026-08-31T23:00:00Z', created_by: null,
  },
]

const RUN: ReportRun = {
  id: 'run-1', schedule_id: 'schedule-1', report_type: 'account_lifecycle',
  window_start: '2026-08-09T23:00:00Z', window_end: '2026-08-10T23:00:00Z',
  status: 'success', started_at: '2026-08-10T23:00:00Z',
  finished_at: '2026-08-10T23:01:00Z', row_count: 7,
  coverage_snapshot: { coverage_pct: 100, assets_stale: 0 },
  artifact_filename: 'daily.csv', error_detail: null, delivery_status: 'failed',
  delivery_started_at: '2026-08-10T23:01:00Z',
  delivery_error: 'Email delivery failed; report remains available.',
}

let root: Root | undefined
let container: HTMLDivElement

function page(items: ReportRun[], total = items.length, offset = 0) {
  return { items, total, limit: 25, offset }
}

async function mount() {
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  await act(async () => { root!.render(createElement(ReportSchedules)) })
}

function button(label: string): HTMLButtonElement {
  const found = [...container.querySelectorAll('button')]
    .find((candidate) => candidate.textContent?.trim() === label)
  if (!found) throw new Error(`Button not found: ${label}`)
  return found
}

async function click(element: HTMLElement) {
  await act(async () => { element.click(); await Promise.resolve() })
}

beforeEach(() => {
  mocks.roles = ['auditor']
  mocks.runArgs = []
  const schedulePage = { items: SCHEDULES, total: 2, limit: 100, offset: 0 }
  mocks.schedules = {
    data: schedulePage,
    currentData: schedulePage,
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }
  mocks.runQuery.mockReset()
  mocks.runQuery.mockReturnValue({
    data: page([RUN]), currentData: page([RUN]), isLoading: false, isFetching: false,
    refetch: vi.fn(),
  })
  for (const mutation of [mocks.create, mocks.update, mocks.remove, mocks.run, mocks.download]) {
    mutation.mockReset()
    mutation.mockReturnValue({ unwrap: () => Promise.resolve() })
  }
})

afterEach(async () => {
  if (root) await act(async () => root!.unmount())
  container?.remove()
  root = undefined
})

describe('ReportSchedules run history', () => {
  it('renders generation and delivery independently with coverage and authenticated download action', async () => {
    await mount()
    await click(button('View history for Daily evidence'))

    expect(container.textContent).toContain('Run history — Daily evidence')
    expect(container.textContent).toContain('Completed')
    expect(container.textContent).toContain('Delivery failed')
    expect(container.textContent).toContain('Delivery: Email delivery failed')
    expect(container.textContent).toContain('100% covered · 0 stale assets')
    const download = button('Download daily.csv')
    expect(download.closest('a')).toBeNull()
    await click(download)
    expect(mocks.download).toHaveBeenCalledWith('run-1')
  })

  it('clears stale run rows while a newly selected schedule fetches', async () => {
    mocks.runQuery.mockImplementation((args: { scheduleId: string }) => {
      if (args.scheduleId === 'schedule-2') {
        return {
          data: page([RUN]), currentData: undefined, isLoading: false, isFetching: true,
          refetch: vi.fn(),
        }
      }
      return {
        data: page([RUN]), currentData: page([RUN]), isLoading: false, isFetching: false,
        refetch: vi.fn(),
      }
    })
    await mount()
    await click(button('View history for Daily evidence'))
    expect(container.textContent).toContain('daily.csv')

    await click(button('View history for Monthly evidence'))

    expect(container.textContent).toContain('Loading runs for Monthly evidence')
    expect(container.textContent).not.toContain('daily.csv')
    expect(mocks.runArgs[mocks.runArgs.length - 1]).toMatchObject({
      scheduleId: 'schedule-2', offset: 0,
    })
  })

  it('suppresses cached evidence and actions while selected history refreshes', async () => {
    mocks.runQuery.mockReturnValue({
      data: page([RUN]), currentData: page([RUN]), isLoading: false, isFetching: true,
      refetch: vi.fn(),
    })
    await mount()
    await click(button('View history for Daily evidence'))

    expect(container.textContent).toContain('Refreshing run history for Daily evidence…')
    expect(container.textContent).not.toContain('100% covered')
    expect(container.textContent).not.toContain('Download daily.csv')
    expect(button('Previous runs').disabled).toBe(true)
    expect(button('Next runs').disabled).toBe(true)
    expect(mocks.download).not.toHaveBeenCalled()
  })

  it('withholds cached evidence and actions when selected history refresh fails', async () => {
    mocks.runQuery.mockReturnValue({
      data: page([RUN]), currentData: page([RUN]),
      error: { status: 503, data: { detail: 'Run history refresh failed' } },
      isLoading: false, isFetching: false, refetch: vi.fn(),
    })
    await mount()
    await click(button('View history for Daily evidence'))

    expect(container.textContent).toContain('Run history refresh failed')
    expect(container.textContent).not.toContain('100% covered')
    expect(container.textContent).not.toContain('Download daily.csv')
    expect(button('Previous runs').disabled).toBe(true)
    expect(button('Next runs').disabled).toBe(true)
  })

  it('preserves pagination focus while the requested page is loading', async () => {
    mocks.runQuery.mockImplementation((args: { offset: number }) => {
      if (args.offset === 25) {
        return {
          data: page([RUN], 30, 0), currentData: undefined,
          isLoading: false, isFetching: true, refetch: vi.fn(),
        }
      }
      return {
        data: page([RUN], 30, 0), currentData: page([RUN], 30, 0),
        isLoading: false, isFetching: false, refetch: vi.fn(),
      }
    })
    await mount()
    await click(button('View history for Daily evidence'))
    const next = button('Next runs')
    next.focus()

    await click(next)

    expect(container.textContent).toContain('Loading runs for Daily evidence…')
    expect(button('Next runs').disabled).toBe(true)
    expect(document.activeElement).toBe(button('Next runs'))
  })

  it('paginates and refreshes selected history with bounded offsets', async () => {
    const refetch = vi.fn()
    mocks.runQuery.mockImplementation((args: { offset: number }) => ({
      data: page([RUN], 30, args.offset),
      currentData: page([RUN], 30, args.offset),
      isLoading: false,
      isFetching: false,
      refetch,
    }))
    await mount()
    await click(button('View history for Daily evidence'))
    await click(button('Next runs'))
    expect(mocks.runArgs[mocks.runArgs.length - 1]).toMatchObject({
      scheduleId: 'schedule-1', offset: 25,
    })

    await click(button('Previous runs'))
    expect(mocks.runArgs[mocks.runArgs.length - 1]).toMatchObject({
      scheduleId: 'schedule-1', offset: 0,
    })
    await click(button('Refresh run history'))
    expect(refetch).toHaveBeenCalled()
  })

  it('never offers a download for failed generation even if a filename is present', async () => {
    const failed = { ...RUN, status: 'failed' as const, error_detail: 'Generation failed' }
    mocks.runQuery.mockReturnValue({
      data: page([failed]), currentData: page([failed]), isLoading: false,
      isFetching: false, refetch: vi.fn(),
    })
    await mount()
    await click(button('View history for Daily evidence'))

    expect(container.textContent).toContain('Generation failed')
    expect([...container.querySelectorAll('button')].some(
      (candidate) => candidate.textContent?.includes('Download daily.csv'),
    )).toBe(false)
  })
})
