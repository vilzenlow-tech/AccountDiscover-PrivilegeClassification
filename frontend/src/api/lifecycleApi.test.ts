import { describe, expect, it } from 'vitest'

import * as apiModule from './apiSlice'

const lifecycleEndpoints = [
  'getLifecycleEvents',
  'getLifecycleMetrics',
  'setDisposition',
  'setDispositionBulk',
  'getExpectedAccounts',
  'createExpectedAccount',
  'deactivateExpectedAccount',
] as const

const lifecycleHooks = [
  'useGetLifecycleEventsQuery',
  'useGetLifecycleMetricsQuery',
  'useSetDispositionMutation',
  'useSetDispositionBulkMutation',
  'useGetExpectedAccountsQuery',
  'useCreateExpectedAccountMutation',
  'useDeactivateExpectedAccountMutation',
] as const

describe('lifecycle API registration', () => {
  it('registers every lifecycle and expected-account endpoint', () => {
    expect(Object.keys(apiModule.api.endpoints)).toEqual(
      expect.arrayContaining(lifecycleEndpoints),
    )
  })

  it('exports generated hooks for every registered endpoint', () => {
    const exports = apiModule as unknown as Record<string, unknown>

    for (const hookName of lifecycleHooks) {
      expect(exports[hookName], `${hookName} must be exported`).toBeTypeOf('function')
    }
  })
})
