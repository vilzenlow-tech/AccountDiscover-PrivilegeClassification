// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { ReportSchedule } from '../../api/reportTypes'

const mocks = vi.hoisted(() => ({
  roles: ['admin'] as string[],
  schedules: {} as Record<string, unknown>,
  runs: {} as Record<string, unknown>,
  notifications: {} as Record<string, unknown>,
  create: vi.fn(),
  update: vi.fn(),
  remove: vi.fn(),
  run: vi.fn(),
  download: vi.fn(),
  createState: {} as Record<string, unknown>,
  updateState: {} as Record<string, unknown>,
  deleteState: {} as Record<string, unknown>,
  runState: {} as Record<string, unknown>,
  downloadState: {} as Record<string, unknown>,
}))

vi.mock('../../api/reportApi', () => ({
  useGetReportSchedulesQuery: () => mocks.schedules,
  useGetReportNotificationsQuery: () => mocks.notifications,
  useGetReportRunsQuery: () => mocks.runs,
  useCreateReportScheduleMutation: () => [mocks.create, mocks.createState],
  useUpdateReportScheduleMutation: () => [mocks.update, mocks.updateState],
  useDeleteReportScheduleMutation: () => [mocks.remove, mocks.deleteState],
  useRunReportScheduleMutation: () => [mocks.run, mocks.runState],
  useDownloadReportRunMutation: () => [mocks.download, mocks.downloadState],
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
  last_run_at: null,
  last_success_at: null,
  next_run_at: '2026-08-11T23:00:00Z',
  created_by: 'analyst@example.com',
}

let root: Root | undefined
let container: HTMLDivElement

function resetState(target: Record<string, unknown>) {
  Object.assign(target, { isLoading: false, reset: vi.fn() })
  delete target.error
  delete target.originalArgs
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
  mocks.runs = {
    data: { items: [], total: 0, limit: 25, offset: 0 },
    currentData: { items: [], total: 0, limit: 25, offset: 0 },
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }
  const notificationPage = {
    items: [{
      id: 'notification-1', title: 'Report ready: Daily privileged creations',
      body: '7 rows.', created_at: '2026-08-10T23:01:00Z',
      report_run_id: 'run-from-notification', filename: 'notification.csv',
    }],
    total: 1, limit: 10, offset: 0,
  }
  mocks.notifications = {
    data: notificationPage,
    currentData: notificationPage,
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }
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

function input(id: string): HTMLInputElement {
  const found = container.querySelector<HTMLInputElement>(`#${id}`)
  if (!found) throw new Error(`Input not found: ${id}`)
  return found
}

async function click(element: HTMLElement) {
  await act(async () => { element.click(); await Promise.resolve() })
}

async function setInput(id: string, value: string) {
  const element = input(id)
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
  await act(async () => {
    setter?.call(element, value)
    element.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

async function typeInput(id: string, value: string) {
  const element = input(id)
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
  element.focus()
  for (const character of value) {
    await act(async () => {
      setter?.call(element, `${element.value}${character}`)
      element.dispatchEvent(new InputEvent('input', {
        bubbles: true,
        data: character,
        inputType: 'insertText',
      }))
    })
  }
}

async function setSelect(id: string, value: string) {
  const element = container.querySelector<HTMLSelectElement>(`#${id}`)
  if (!element) throw new Error(`Select not found: ${id}`)
  await act(async () => {
    element.value = value
    element.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

async function submitForm() {
  const form = container.querySelector('form')
  if (!form) throw new Error('Expected a native create form')
  await act(async () => { form.requestSubmit(); await Promise.resolve() })
}

beforeEach(() => {
  mocks.roles = ['admin']
  for (const state of [
    mocks.createState,
    mocks.updateState,
    mocks.deleteState,
    mocks.runState,
    mocks.downloadState,
  ]) resetState(state)
  for (const mutation of [mocks.create, mocks.update, mocks.remove, mocks.run, mocks.download]) {
    mutation.mockReset()
    mutation.mockReturnValue({ unwrap: () => Promise.resolve() })
  }
  ready()
})

afterEach(async () => {
  if (root) await act(async () => root!.unmount())
  container?.remove()
  root = undefined
})

describe('ReportSchedules mutations', () => {
  it('downloads a notification artifact through the authenticated mutation', async () => {
    await mount()

    await click(button('Download notification.csv'))

    expect(mocks.download).toHaveBeenCalledWith('run-from-notification')
    expect(container.querySelector('[role="status"]')?.textContent)
      .toContain('Downloaded notification.csv.')
  })

  it('keeps key-by-key correction focus while deleting only resolved validation errors', async () => {
    await mount()
    await typeInput('report-schedule-name', 'D')

    expect(container.querySelector('[role="alert"]')).toBeNull()
    expect(document.activeElement).toBe(input('report-schedule-name'))

    await setInput('report-schedule-name', '')
    await setSelect('report-schedule-cadence', 'custom')
    await submitForm()
    const summary = container.querySelector<HTMLElement>('[role="alert"]')
    expect(summary).not.toBeNull()
    expect(document.activeElement).toBe(summary)
    expect(container.querySelector('#report-schedule-name-error')).not.toBeNull()
    expect(container.querySelector('#report-schedule-cron-error')).not.toBeNull()

    await typeInput('report-schedule-name', 'D')
    expect(container.querySelector('#report-schedule-name-error')).toBeNull()
    expect(container.querySelector('#report-schedule-cron-error')).not.toBeNull()
    expect(container.querySelector('[role="alert"]')).not.toBeNull()
    expect(document.activeElement).toBe(input('report-schedule-name'))

    await typeInput('report-schedule-cron', '0')
    expect(container.querySelector('#report-schedule-cron-error')).toBeNull()
    expect(container.querySelector('[role="alert"]')).toBeNull()
    expect(document.activeElement).toBe(input('report-schedule-cron'))
  })

  it('clears the hidden custom-cron error when cadence changes to a preset', async () => {
    await mount()
    await setInput('report-schedule-name', 'Preset after correction')
    await setSelect('report-schedule-cadence', 'custom')
    await submitForm()

    expect(container.querySelector('#report-schedule-cron-error')).not.toBeNull()
    expect(container.querySelector('[role="alert"]')).not.toBeNull()
    const cadence = container.querySelector<HTMLSelectElement>('#report-schedule-cadence')
    expect(cadence).not.toBeNull()
    cadence!.focus()

    await setSelect('report-schedule-cadence', '0 7 * * *')

    expect(container.querySelector('#report-schedule-cron')).toBeNull()
    expect(container.querySelector('#report-schedule-cron-error')).toBeNull()
    expect(container.querySelector('[role="alert"]')).toBeNull()
    expect(document.activeElement).toBe(cadence)
  })

  it('focuses local validation then submits the exact custom create payload', async () => {
    await mount()
    await submitForm()

    const summary = container.querySelector<HTMLElement>('[role="alert"]')
    expect(summary?.textContent).toContain('Correct the highlighted fields')
    expect(document.activeElement).toBe(summary)
    expect(mocks.create).not.toHaveBeenCalled()

    await setInput('report-schedule-name', '  Weekday creations  ')
    await setSelect('report-schedule-cadence', 'custom')
    await setInput('report-schedule-cron', ' 15 9 * * 1-5 ')
    await setSelect('report-schedule-format', 'xlsx')
    await click(input('report-schedule-privileged-only'))
    await submitForm()

    expect(mocks.create).toHaveBeenCalledWith({
      name: 'Weekday creations',
      cron: '15 9 * * 1-5',
      format: 'xlsx',
      parameters: {
        event_types: ['created'],
        only_privileged: false,
        window_days: 1,
      },
    })
    expect(container.querySelector('[role="status"]')?.textContent)
      .toContain('Created report schedule Weekday creations.')
  })

  it('focuses a contextual backend failure and clears it on new intent', async () => {
    mocks.create.mockReturnValue({
      unwrap: () => Promise.reject({ status: 409, data: { detail: 'Schedule name already exists' } }),
    })
    await mount()
    await setInput('report-schedule-name', 'Daily privileged creations')
    await submitForm()

    const failure = [...container.querySelectorAll<HTMLElement>('[role="alert"]')]
      .find((node) => node.textContent?.includes('Schedule name already exists'))
    expect(failure).toBeDefined()
    expect(document.activeElement).toBe(failure)

    await setInput('report-schedule-name', 'New intent')
    expect(container.textContent).not.toContain('Schedule name already exists')
  })

  it('serializes row mutations and sends exact run/toggle payloads', async () => {
    let resolve!: () => void
    const pending = new Promise<void>((done) => { resolve = done })
    mocks.run.mockReturnValue({ unwrap: () => pending })
    await mount()

    const runButton = button(`Run ${SCHEDULE.name} now`)
    await act(async () => {
      runButton.click()
      runButton.click()
      await Promise.resolve()
    })

    expect(mocks.run).toHaveBeenCalledTimes(1)
    expect(mocks.run).toHaveBeenCalledWith(SCHEDULE.id)
    expect(button(`Disable ${SCHEDULE.name}`).disabled).toBe(true)
    resolve()
    await act(async () => { await pending; await Promise.resolve() })

    await click(button(`Disable ${SCHEDULE.name}`))
    expect(mocks.update).toHaveBeenCalledWith({
      id: SCHEDULE.id,
      body: { enabled: false },
    })
  })

  it('locks cached schedule actions while their refresh is unresolved', async () => {
    mocks.schedules.isFetching = true
    await mount()

    expect(container.textContent).toContain('Refreshing schedules…')
    for (const label of [
      'Create schedule',
      `View history for ${SCHEDULE.name}`,
      `Run ${SCHEDULE.name} now`,
      `Disable ${SCHEDULE.name}`,
      `Delete ${SCHEDULE.name}`,
    ]) {
      expect(button(label).disabled).toBe(true)
    }

    await click(button(`Run ${SCHEDULE.name} now`))
    await click(button(`Delete ${SCHEDULE.name}`))
    expect(mocks.run).not.toHaveBeenCalled()
    expect(container.querySelector('[role="alertdialog"]')).toBeNull()
  })

  it('uses an alertdialog, cancels, and restores the named delete trigger', async () => {
    await mount()
    const trigger = button(`Delete ${SCHEDULE.name}`)
    await click(trigger)

    const dialog = container.querySelector('[role="alertdialog"]')
    expect(dialog?.getAttribute('aria-labelledby')).not.toBeNull()
    expect(dialog?.getAttribute('aria-describedby')).not.toBeNull()
    expect(document.activeElement).toBe(button(`Confirm delete ${SCHEDULE.name}`))
    expect(dialog?.textContent).toContain(
      'Deleting this schedule stops future runs. The database retains prior run and artifact records, but this page cannot browse them after deletion. Download needed artifacts first.',
    )

    await click(button('Cancel'))
    expect(container.querySelector('[role="alertdialog"]')).toBeNull()
    expect(document.activeElement).toBe(button(`Delete ${SCHEDULE.name}`))
  })

  it('clears an armed deletion and stale feedback when refresh starts a new intent', async () => {
    await mount()
    await click(button(`Delete ${SCHEDULE.name}`))
    expect(container.querySelector('[role="alertdialog"]')).not.toBeNull()

    await click(button('Refresh schedules'))

    expect(container.querySelector('[role="alertdialog"]')).toBeNull()
    expect(mocks.schedules.refetch).toHaveBeenCalled()
    expect(mocks.deleteState.reset).toHaveBeenCalled()
  })

  it('restores delete focus after failure and focuses the live announcement after success', async () => {
    mocks.remove
      .mockReturnValueOnce({
        unwrap: () => Promise.reject({ status: 502, data: { detail: 'Delete unavailable' } }),
      })
      .mockReturnValueOnce({
        unwrap: async () => {
          ready([])
        },
      })
    await mount()
    await click(button(`Delete ${SCHEDULE.name}`))
    await click(button(`Confirm delete ${SCHEDULE.name}`))

    expect(container.textContent).toContain('Could not delete Daily privileged creations')
    expect(container.textContent).toContain('Delete unavailable')
    expect(document.activeElement).toBe(button(`Delete ${SCHEDULE.name}`))

    await click(button(`Delete ${SCHEDULE.name}`))
    await click(button(`Confirm delete ${SCHEDULE.name}`))
    const announcement = container.querySelector<HTMLElement>('[role="status"][aria-live="polite"]')
    expect(announcement?.textContent).toContain('Deleted report schedule Daily privileged creations.')
    expect(document.activeElement).toBe(announcement)
    expect(container.textContent).not.toContain(`Delete ${SCHEDULE.name}`)
  })
})
