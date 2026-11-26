// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  roles: ['admin'] as string[],
  enableDefault: vi.fn(),
  enableState: {} as Record<string, unknown>,
}))

vi.mock('../../api/apiSlice', () => ({
  useEnableDefaultScheduleMutation: () => [mocks.enableDefault, mocks.enableState],
  useGetScheduleCoverageQuery: () => ({ isLoading: true, refetch: vi.fn() }),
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

import {
  DetectionReadiness,
  detectionReadinessMessage,
  type DetectionReadinessQuery,
} from './DetectionReadiness'

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean })
  .IS_REACT_ACT_ENVIRONMENT = true

const base = {
  assets_total: 10,
  assets_scheduled: 10,
  assets_unscheduled: 0,
  enabled_schedule_count: 1,
  unscheduled_asset_ids: [] as string[],
  detection_mode: 'automatic' as const,
}

let root: Root | undefined
let container: HTMLDivElement

async function renderReadiness(query: DetectionReadinessQuery) {
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  await act(async () => {
    root!.render(createElement(DetectionReadiness, { coverageQuery: query }))
  })
}

function readyQuery(overrides: Partial<DetectionReadinessQuery> = {}): DetectionReadinessQuery {
  return {
    data: {
      ...base,
      assets_scheduled: 0,
      assets_unscheduled: 10,
      enabled_schedule_count: 0,
      detection_mode: 'manual_only',
    },
    isLoading: false,
    refetch: vi.fn(),
    ...overrides,
  }
}

beforeEach(() => {
  mocks.roles = ['admin']
  mocks.enableDefault.mockReset()
  mocks.enableDefault.mockReturnValue({ unwrap: () => Promise.resolve() })
  mocks.enableState = {}
})

afterEach(async () => {
  if (root) await act(async () => root!.unmount())
  container?.remove()
  root = undefined
})

describe('detectionReadinessMessage', () => {
  it('is reassuring and offers no action when everything is scheduled', () => {
    const message = detectionReadinessMessage(base)

    expect(message.tone).toBe('green')
    expect(message.showEnable).toBe(false)
  })

  it('warns in red and offers the fix when nothing is scheduled', () => {
    const message = detectionReadinessMessage({
      ...base,
      assets_scheduled: 0,
      assets_unscheduled: 10,
      enabled_schedule_count: 0,
      detection_mode: 'manual_only',
    })

    expect(message.tone).toBe('red')
    expect(message.showEnable).toBe(true)
    expect(message.headline.toLowerCase()).toContain('manual')
  })

  it('names how many assets are uncovered when partially scheduled', () => {
    const message = detectionReadinessMessage({
      ...base,
      assets_scheduled: 7,
      assets_unscheduled: 3,
      detection_mode: 'partial',
    })

    expect(message.tone).toBe('amber')
    expect(message.detail).toContain('3')
    expect(message.showEnable).toBe(true)
  })

  it('does not nag about scheduling when there are no assets at all', () => {
    const message = detectionReadinessMessage({
      ...base,
      assets_total: 0,
      assets_scheduled: 0,
      enabled_schedule_count: 0,
      detection_mode: 'no_assets',
    })

    expect(message.showEnable).toBe(false)
    expect(message.tone).toBe('green')
  })

  it('states the consequence, not just the state', () => {
    const message = detectionReadinessMessage({
      ...base,
      assets_scheduled: 0,
      assets_unscheduled: 10,
      enabled_schedule_count: 0,
      detection_mode: 'manual_only',
    })

    expect(message.detail.toLowerCase()).toContain('until someone')
  })
})

describe('DetectionReadiness', () => {
  it('renders readiness and invokes the one-click action for an authorized user', async () => {
    await renderReadiness(readyQuery())

    expect(container.textContent).toContain('Detection is manual only')
    const button = [...container.querySelectorAll('button')]
      .find((candidate) => candidate.textContent === 'Enable daily discovery')
    expect(button).toBeDefined()
    await act(async () => { button!.click(); await Promise.resolve() })
    expect(mocks.enableDefault).toHaveBeenCalledOnce()
  })

  it('keeps the backend-authorized action hidden from viewers', async () => {
    mocks.roles = ['viewer']
    await renderReadiness(readyQuery())

    expect(container.textContent).toContain('Detection is manual only')
    expect(container.textContent).not.toContain('Enable daily discovery')
  })

  it('disables duplicate submissions and names the pending state', async () => {
    mocks.enableState = { isLoading: true }
    await renderReadiness(readyQuery())

    const button = [...container.querySelectorAll('button')]
      .find((candidate) => candidate.textContent === 'Enabling…')
    expect(button).toBeDefined()
    expect(button?.disabled).toBe(true)
  })

  it('renders a neutral unavailable state with a working retry', async () => {
    const refetch = vi.fn()
    await renderReadiness(readyQuery({
      data: undefined,
      error: { status: 503, data: { detail: 'Coverage unavailable' } },
      refetch,
    }))

    expect(container.textContent).toContain('Detection readiness unavailable')
    const retry = [...container.querySelectorAll('button')]
      .find((candidate) => candidate.textContent === 'Retry')
    expect(retry).toBeDefined()
    await act(async () => retry!.click())
    expect(refetch).toHaveBeenCalledOnce()
  })

  it('surfaces an enable failure without hiding the readiness warning', async () => {
    mocks.enableState = {
      error: { status: 409, data: { detail: 'Default schedule already exists' } },
    }
    await renderReadiness(readyQuery())

    expect(container.textContent).toContain('Detection is manual only')
    expect(container.textContent).toContain('Default schedule already exists')
  })
})
