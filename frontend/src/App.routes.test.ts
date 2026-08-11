// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('./pages/lifecycle/LifecycleEvents', () => ({
  default: () => createElement('h1', null, 'Lifecycle route leaf'),
}))
vi.mock('./pages/lifecycle/ExpectedAccounts', () => ({
  default: () => createElement('h1', null, 'Expected accounts route leaf'),
}))
vi.mock('./pages/reports/ReportSchedules', () => ({
  default: () => createElement('h1', null, 'Scheduled reports route leaf'),
}))

import { ConsoleRoutes } from './App'

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

let root: Root | undefined
let container: HTMLDivElement | undefined

function mountRoute(path: string) {
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  act(() => {
    root!.render(createElement(
      MemoryRouter,
      { initialEntries: [path] },
      createElement(ConsoleRoutes),
    ))
  })
}

async function waitForText(expected: string) {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    if (container?.textContent?.includes(expected)) return
    await act(async () => { await Promise.resolve() })
  }
  throw new Error(`Timed out waiting for route text: ${expected}`)
}

afterEach(async () => {
  if (root) await act(async () => root!.unmount())
  container?.remove()
  root = undefined
  container = undefined
})

describe('lazy console routes', () => {
  it.each([
    ['/lifecycle', 'Loading account lifecycle…', 'Lifecycle route leaf'],
    ['/expected-accounts', 'Loading expected accounts…', 'Expected accounts route leaf'],
    ['/report-schedules', 'Loading scheduled reports…', 'Scheduled reports route leaf'],
  ])('loads the page chunk at %s behind a route fallback', async (path, fallback, expected) => {
    mountRoute(path)

    expect(container?.textContent).toContain(fallback)
    expect(container?.textContent).not.toContain(expected)

    await waitForText(expected)

    expect(container?.textContent).toContain(expected)
    expect(container?.textContent).not.toContain('This route does not exist')
  })
})
