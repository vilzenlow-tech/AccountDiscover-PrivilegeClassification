// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { ReportNotification } from '../../api/reportTypes'
import ReportNotificationsPanel from './ReportNotificationsPanel'

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const READY: ReportNotification = {
  id: 'notification-1',
  title: 'Report ready: Daily evidence',
  body: '7 rows. Coverage 100% (0 assets stale).',
  created_at: '2026-08-10T23:01:00Z',
  report_run_id: 'run-1',
  filename: 'daily.csv',
}

let root: Root | undefined
let container: HTMLDivElement

async function mount(overrides: Record<string, unknown> = {}) {
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  await act(async () => {
    root!.render(createElement(ReportNotificationsPanel, {
      notifications: [READY],
      loading: false,
      refreshing: false,
      errorDetail: null,
      busy: false,
      onRetry: vi.fn(),
      onDownload: vi.fn(),
      ...overrides,
    }))
  })
}

function button(label: string): HTMLButtonElement {
  const found = [...container.querySelectorAll('button')]
    .find((candidate) => candidate.textContent?.trim() === label)
  if (!found) throw new Error(`Button not found: ${label}`)
  return found
}

afterEach(async () => {
  if (root) await act(async () => root!.unmount())
  container?.remove()
  root = undefined
})

describe('ReportNotificationsPanel', () => {
  it('renders safe notification fields in GMT+8 and downloads through its callback', async () => {
    const onDownload = vi.fn()
    await mount({ onDownload })

    expect(container.textContent).toContain('Recent report notifications')
    expect(container.textContent).toContain(READY.title)
    expect(container.textContent).toContain(READY.body)
    expect(container.textContent).toContain('2026-08-11 07:01 GMT+8')
    const download = button('Download daily.csv')
    expect(download.closest('a')).toBeNull()
    await act(async () => download.click())
    expect(onDownload).toHaveBeenCalledWith('run-1', 'daily.csv')
  })

  it('keeps malformed notifications informational and renders an empty state', async () => {
    await mount({ notifications: [{ ...READY, report_run_id: null, filename: null }] })
    expect(container.textContent).toContain(READY.title)
    expect(container.textContent).not.toContain('Download')

    await act(async () => {
      root!.render(createElement(ReportNotificationsPanel, {
        notifications: [], loading: false, refreshing: false, errorDetail: null,
        busy: false, onRetry: vi.fn(), onDownload: vi.fn(),
      }))
    })
    expect(container.textContent).toContain('No report notifications yet.')
  })

  it('suppresses cached rows and actions during loading or polling refresh', async () => {
    await mount({ loading: true })
    expect(container.textContent).toContain('Loading report notifications…')
    expect(container.textContent).not.toContain(READY.title)
    expect(container.textContent).not.toContain('Download daily.csv')

    await act(async () => {
      root!.render(createElement(ReportNotificationsPanel, {
        notifications: [READY], loading: false, refreshing: true, errorDetail: null,
        busy: false, onRetry: vi.fn(), onDownload: vi.fn(),
      }))
    })
    expect(container.textContent).toContain('Refreshing report notifications…')
    expect(container.textContent).not.toContain(READY.title)
    expect(container.textContent).not.toContain('Download daily.csv')
  })

  it('shows only retryable error UI when polling fails with cached data', async () => {
    const onRetry = vi.fn()
    await mount({ errorDetail: 'Notification polling failed', onRetry })

    expect(container.textContent).toContain('Notification polling failed')
    expect(container.textContent).not.toContain(READY.title)
    expect(container.textContent).not.toContain('Download daily.csv')
    await act(async () => button('Retry').click())
    expect(onRetry).toHaveBeenCalledOnce()
  })
})
