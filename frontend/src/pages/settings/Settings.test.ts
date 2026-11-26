// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { ScanProfile } from '../../api/types'

const mocks = vi.hoisted(() => ({
  updateProfile: vi.fn(),
  profiles: {} as Record<string, unknown>,
}))

vi.mock('../../api/apiSlice', () => ({
  useGetScanProfilesQuery: () => mocks.profiles,
  useGetSchedulesQuery: () => ({ data: { items: [], total: 0 }, isLoading: false }),
  useSeedScanProfilesMutation: () => [vi.fn(), {}],
  useCreateScanProfileMutation: () => [vi.fn(), {}],
  useUpdateScanProfileMutation: () => [mocks.updateProfile, {}],
  useDeleteScanProfileMutation: () => [vi.fn(), {}],
  useCreateScheduleMutation: () => [vi.fn(), {}],
  useUpdateScheduleMutation: () => [vi.fn(), {}],
  useDeleteScheduleMutation: () => [vi.fn(), {}],
}))

vi.mock('../../app/rbac', () => ({
  useCan: () => () => true,
}))

vi.mock('../../store/hooks', () => ({
  useAppDispatch: () => vi.fn(),
  useAppSelector: () => ({
    user: {
      email: 'admin@example.com',
      fullName: 'Admin',
      roles: ['admin'],
      isActive: true,
      mustChangePassword: false,
    },
  }),
}))

import Settings from './Settings'

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean })
  .IS_REACT_ACT_ENVIRONMENT = true

const accountInventory: ScanProfile = {
  id: 'account-inventory',
  name: 'Account Inventory',
  description: 'Account enumeration only',
  platforms: [],
  mode: 'safe',
  probe_selection: {
    probes: ['getent_passwd', 'get_localusers', 'server_principals'],
  },
  target_scope: { all_enabled: true },
  throttle_ms: 0,
  credential_strategy: 'asset',
  collect_password_policy: false,
  timeout_seconds: 300,
  retry_count: 1,
  concurrency_limit: 10,
  created_at: '2026-08-12T00:00:00Z',
  updated_at: '2026-08-12T00:00:00Z',
}

let root: Root | undefined
let container: HTMLDivElement

function button(label: string): HTMLButtonElement {
  const found = [...container.querySelectorAll('button')]
    .find((candidate) => candidate.textContent?.trim() === label)
  if (!found) throw new Error(`Button not found: ${label}`)
  return found
}

async function click(label: string) {
  await act(async () => { button(label).click(); await Promise.resolve() })
}

beforeEach(async () => {
  mocks.updateProfile.mockReset()
  mocks.updateProfile.mockReturnValue({ unwrap: () => Promise.resolve(accountInventory) })
  mocks.profiles = {
    data: { items: [accountInventory], total: 1, limit: 50, offset: 0 },
    isLoading: false,
    isError: false,
    refetch: vi.fn(),
  }
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  await act(async () => { root!.render(createElement(Settings)) })
})

afterEach(async () => {
  if (root) await act(async () => root!.unmount())
  container.remove()
  root = undefined
})

describe('Settings scan profile editing', () => {
  it('preserves Account Inventory probe selection through the real edit/save flow', async () => {
    await click('scan profiles')
    await click('Edit')
    await click('Save profile')

    expect(mocks.updateProfile).toHaveBeenCalledWith({
      id: accountInventory.id,
      body: expect.objectContaining({
        name: accountInventory.name,
        probe_selection: accountInventory.probe_selection,
      }),
    })
    expect(container.textContent).toContain('Scan profile saved.')
  })
})
