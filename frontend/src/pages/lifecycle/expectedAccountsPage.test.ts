import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

import type { ExpectedAccountRule } from '../../api/types'

const mocks = vi.hoisted(() => ({
  roles: ['admin'] as string[],
  rules: {} as Record<string, unknown>,
  createState: {} as Record<string, unknown>,
  deactivateState: {} as Record<string, unknown>,
  createRule: vi.fn(),
  deactivateRule: vi.fn(),
  lastQuery: undefined as unknown,
  lastQueryOptions: undefined as unknown,
}))

vi.mock('../../api/apiSlice', () => ({
  useGetExpectedAccountsQuery: (query: unknown, options: unknown) => {
    mocks.lastQuery = query
    mocks.lastQueryOptions = options
    return mocks.rules
  },
  useCreateExpectedAccountMutation: () => [mocks.createRule, mocks.createState],
  useDeactivateExpectedAccountMutation: () => [mocks.deactivateRule, mocks.deactivateState],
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

import ExpectedAccounts from './ExpectedAccounts'
import {
  EXPECTED_ACCOUNTS_PAGE_LIMIT,
  INITIAL_EXPECTED_ACCOUNTS_STATE,
  buildExpectedAccountRuleCreate,
  createExpectedAccountMutationController,
  expectedAccountEffectiveStatus,
  expectedAccountsPageLabel,
  expectedAccountsQuery,
  expectedAccountsReducer,
  type ExpectedAccountsState,
} from './expectedAccountsModel'

const testProcess = (globalThis as typeof globalThis & {
  process: { env: Record<string, string | undefined> }
}).process
const originalTestTimezone = testProcess.env.TZ

beforeAll(() => { testProcess.env.TZ = 'Asia/Kuala_Lumpur' })
afterAll(() => {
  if (originalTestTimezone === undefined) delete testProcess.env.TZ
  else testProcess.env.TZ = originalTestTimezone
})

const rule: ExpectedAccountRule = {
  id: 'rule-tag',
  name: 'Production services',
  description: null,
  scope: 'tag',
  target: { key: ' environment ', value: ' production ' },
  account_name_glob: 'svc_*',
  match_principal_types: null,
  approved_by: 'security@example.com',
  approved_at: '2026-08-08T10:00:00Z',
  expires_at: '2026-12-31T23:59:00Z',
  active: true,
}

function ready(items = [rule], total = items.length, offset = 0) {
  const page = { items, total, limit: 100, offset }
  mocks.rules = {
    data: page,
    currentData: page,
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }
}

function renderPage(): string {
  return renderToStaticMarkup(createElement(ExpectedAccounts))
}

function buttonTag(markup: string, label: string): string {
  return markup.match(new RegExp(`<button[^>]*>${label}</button>`))?.[0] ?? ''
}

describe('expected-account page model', () => {
  it.each([
    ['global', {}, { scope: 'global' }],
    ['platform', { platform: 'postgresql' }, { scope: 'platform', target: { platform: 'postgresql' } }],
    ['asset', { assetId: '123E4567-E89B-12D3-A456-426614174000' }, {
      scope: 'asset', target: { asset_id: '123e4567-e89b-12d3-a456-426614174000' },
    }],
    ['tag', { tagKey: ' environment ', tagValue: ' production ' }, {
      scope: 'tag', target: { key: 'environment', value: 'production' },
    }],
  ] as const)('builds a normalized %s payload with its exact backend target', (scope, fields, target) => {
    const result = buildExpectedAccountRuleCreate({
      ...INITIAL_EXPECTED_ACCOUNTS_STATE.form,
      name: '  Approved services  ',
      glob: '  svc_*  ',
      approvedBy: '  ciso@example.com  ',
      scope,
      ...fields,
    })

    expect(result.errors).toEqual({})
    expect(result.payload).toEqual({
      name: 'Approved services',
      account_name_glob: 'svc_*',
      approved_by: 'ciso@example.com',
      expires_at: null,
      ...target,
    })
  })

  it('converts an offset expiry to a timezone-aware UTC instant', () => {
    const result = buildExpectedAccountRuleCreate({
      ...INITIAL_EXPECTED_ACCOUNTS_STATE.form,
      name: 'Temporary services',
      glob: 'temp_*',
      approvedBy: 'approver@example.com',
      expiresAt: '2026-08-20T09:30:00+08:00',
    })

    expect(result.payload?.expires_at).toBe('2026-08-20T01:30:00.000Z')
  })

  it('converts a real datetime-local value in the browser timezone to UTC', () => {
    const result = buildExpectedAccountRuleCreate({
      ...INITIAL_EXPECTED_ACCOUNTS_STATE.form,
      name: 'Temporary services',
      glob: 'temp_*',
      approvedBy: 'approver@example.com',
      expiresAt: '2026-08-20T09:30',
    })

    expect(result.payload?.expires_at).toBe('2026-08-20T01:30:00.000Z')
  })

  it('rejects a normalized nonexistent datetime-local wall time', () => {
    const originalTimezone = testProcess.env.TZ
    testProcess.env.TZ = 'America/New_York'
    const result = buildExpectedAccountRuleCreate({
      ...INITIAL_EXPECTED_ACCOUNTS_STATE.form,
      name: 'Temporary services', glob: 'temp_*', approvedBy: 'approver@example.com',
      expiresAt: '2026-03-08T02:30',
    })
    testProcess.env.TZ = originalTimezone

    expect(result.payload).toBeUndefined()
    expect(result.errors.expiresAt).toContain('does not exist')
  })

  it.each([
    [{ name: ' ', glob: ' ', approvedBy: ' ' }, ['name', 'glob', 'approvedBy']],
    [{ scope: 'platform', platform: 'all' }, ['platform']],
    [{ scope: 'asset', assetId: 'asset-1' }, ['assetId']],
    [{ scope: 'tag', tagKey: ' ', tagValue: 'production' }, ['tagKey']],
    [{ scope: 'tag', tagKey: 'environment', tagValue: ' ' }, ['tagValue']],
    [{ expiresAt: 'not-a-date' }, ['expiresAt']],
  ] as const)('blocks invalid form fields with actionable errors', (fields, errorKeys) => {
    const result = buildExpectedAccountRuleCreate({
      ...INITIAL_EXPECTED_ACCOUNTS_STATE.form,
      name: 'Rule', glob: 'svc_*', approvedBy: 'approver@example.com',
      ...fields,
    })

    expect(result.payload).toBeUndefined()
    expect(Object.keys(result.errors)).toEqual(errorKeys)
    for (const error of Object.values(result.errors)) expect(error).not.toBe('')
  })

  it('clears stale target values and errors when scope changes', () => {
    const state: ExpectedAccountsState = {
      ...INITIAL_EXPECTED_ACCOUNTS_STATE,
      form: {
        ...INITIAL_EXPECTED_ACCOUNTS_STATE.form,
        scope: 'tag', tagKey: 'environment', tagValue: 'production', assetId: 'old-id',
      },
      errors: { tagKey: 'Required' },
    }

    const next = expectedAccountsReducer(state, { type: 'set_scope', value: 'asset' })

    expect(next.form).toMatchObject({ scope: 'asset', tagKey: '', tagValue: '', assetId: '' })
    expect(next.errors).toEqual({})
  })

  it('keeps page callbacks bounded and produces an honest range query', () => {
    let state = INITIAL_EXPECTED_ACCOUNTS_STATE
    state = expectedAccountsReducer(state, { type: 'previous_page' })
    expect(state.offset).toBe(0)
    state = expectedAccountsReducer(state, { type: 'next_page', total: 201 })
    state = expectedAccountsReducer(state, { type: 'next_page', total: 201 })
    state = expectedAccountsReducer(state, { type: 'next_page', total: 201 })
    expect(state.offset).toBe(200)
    expect(expectedAccountsQuery(state.offset)).toEqual({ limit: 100, offset: 200 })
    expect(expectedAccountsPageLabel(200, 1, 201)).toBe('Showing 201–201 of 201 rules')
  })

  it('requires a named confirmation before deactivation', () => {
    let state = expectedAccountsReducer(INITIAL_EXPECTED_ACCOUNTS_STATE, {
      type: 'request_deactivation', ruleId: 'rule-tag',
    })
    expect(state.confirmingRuleId).toBe('rule-tag')
    state = expectedAccountsReducer(state, { type: 'cancel_deactivation' })
    expect(state.confirmingRuleId).toBeNull()
  })

  it('clears an armed deactivation when form submission starts new intent', () => {
    const armed = expectedAccountsReducer(INITIAL_EXPECTED_ACCOUNTS_STATE, {
      type: 'request_deactivation', ruleId: 'rule-tag',
    })

    const submitted = expectedAccountsReducer(armed, {
      type: 'set_errors', errors: { name: 'Enter a rule name.' },
    })

    expect(submitted.confirmingRuleId).toBeNull()
  })

  it('returns to the first page and announces the rule after create success', () => {
    const state: ExpectedAccountsState = {
      ...INITIAL_EXPECTED_ACCOUNTS_STATE,
      offset: 200,
      confirmingRuleId: 'rule-tag',
      form: { ...INITIAL_EXPECTED_ACCOUNTS_STATE.form, name: 'Temporary services' },
    }

    const next = expectedAccountsReducer(state, {
      type: 'create_succeeded', ruleName: 'Temporary services',
    })

    expect(next.offset).toBe(0)
    expect(next.form).toEqual(INITIAL_EXPECTED_ACCOUNTS_STATE.form)
    expect(next.confirmingRuleId).toBeNull()
    expect(next.successMessage).toBe('Created expected-account rule Temporary services.')
    expect(expectedAccountsReducer(next, {
      type: 'set_field', field: 'name', value: 'New intent',
    }).successMessage).toBeNull()
  })

  it('announces deactivation while clearing the armed row', () => {
    const armed = expectedAccountsReducer(INITIAL_EXPECTED_ACCOUNTS_STATE, {
      type: 'request_deactivation', ruleId: 'rule-tag',
    })

    const next = expectedAccountsReducer(armed, {
      type: 'deactivation_succeeded', ruleName: 'Production services',
    })

    expect(next.confirmingRuleId).toBeNull()
    expect(next.successMessage).toBe('Deactivated expected-account rule Production services.')
  })

  it.each([
    [false, null, 'inactive'],
    [true, '2026-08-08T11:59:59Z', 'expired'],
    [true, '2026-08-08T12:00:00Z', 'expired'],
    [true, '2026-08-08T12:00:01Z', 'active'],
    [true, null, 'active'],
  ] as const)('derives %s/%s as %s at the expiry boundary', (active, expiresAt, expected) => {
    expect(expectedAccountEffectiveStatus(
      { ...rule, active, expires_at: expiresAt },
      new Date('2026-08-08T12:00:00Z'),
    )).toBe(expected)
  })

  it('serializes create and deactivate mutations and resets the form only after create success', async () => {
    const operations: Array<string | null> = []
    const failures: Array<{ kind: string; identity: string } | null> = []
    let resetCount = 0
    const controller = createExpectedAccountMutationController({
      onOperationChange: (operation) => operations.push(operation?.kind ?? null),
      onFailureChange: (failure) => failures.push(failure),
      onCreateSuccess: () => { resetCount += 1 },
      onDeactivateSuccess: vi.fn(),
    })
    let resolve!: () => void
    const pending = new Promise<void>((done) => { resolve = done })
    const create = vi.fn().mockReturnValue({ unwrap: () => pending })
    const deactivate = vi.fn().mockReturnValue({ unwrap: () => Promise.resolve() })
    const payload = buildExpectedAccountRuleCreate({
      ...INITIAL_EXPECTED_ACCOUNTS_STATE.form,
      name: 'Rule', glob: 'svc_*', approvedBy: 'approver@example.com',
    }).payload!

    const first = controller.create(create, payload)
    await controller.deactivate(deactivate, { id: 'rule-2', name: 'Other rule' })
    expect(create).toHaveBeenCalledOnce()
    expect(deactivate).not.toHaveBeenCalled()
    expect(resetCount).toBe(0)
    resolve()
    await first
    expect(resetCount).toBe(1)
    expect(operations).toEqual(['create', null])
    expect(failures).toEqual([null])
  })

  it('retains contextual create/deactivate failures without resetting successful intent', async () => {
    const failures: Array<{ kind: string; identity: string } | null> = []
    const reset = vi.fn()
    const deactivated = vi.fn()
    const controller = createExpectedAccountMutationController({
      onOperationChange: vi.fn(),
      onFailureChange: (failure) => failures.push(failure),
      onCreateSuccess: reset,
      onDeactivateSuccess: deactivated,
    })
    const rejected = vi.fn().mockReturnValue({ unwrap: () => Promise.reject(new Error('offline')) })
    const payload = buildExpectedAccountRuleCreate({
      ...INITIAL_EXPECTED_ACCOUNTS_STATE.form,
      name: 'Rule', glob: 'svc_*', approvedBy: 'approver@example.com',
    }).payload!

    await controller.create(rejected, payload)
    await controller.deactivate(rejected, { id: 'rule-tag', name: 'Production services' })

    expect(reset).not.toHaveBeenCalled()
    expect(deactivated).not.toHaveBeenCalled()
    expect(failures).toEqual([
      null, { kind: 'create', identity: 'Rule' },
      null, { kind: 'deactivate', identity: 'Production services', id: 'rule-tag' },
    ])
  })

  it('reports the exact rule after a successful confirmed deactivation', async () => {
    const deactivated = vi.fn()
    const controller = createExpectedAccountMutationController({
      onOperationChange: vi.fn(),
      onFailureChange: vi.fn(),
      onCreateSuccess: vi.fn(),
      onDeactivateSuccess: deactivated,
    })
    const trigger = vi.fn().mockReturnValue({ unwrap: () => Promise.resolve() })

    await controller.deactivate(trigger, { id: 'rule-tag', name: 'Production services' })

    expect(trigger).toHaveBeenCalledWith('rule-tag')
    expect(deactivated).toHaveBeenCalledWith('rule-tag', 'Production services')
    expect(controller.getActiveOperation()).toBeNull()
  })
})

describe('ExpectedAccounts', () => {
  beforeEach(() => {
    mocks.roles = ['admin']
    mocks.createState = {}
    mocks.deactivateState = {}
    mocks.createRule.mockReset()
    mocks.deactivateRule.mockReset()
    mocks.lastQuery = undefined
    mocks.lastQueryOptions = undefined
    ready()
  })

  it.each([
    ['admin', true, true, true],
    ['security_analyst', true, true, false],
    ['auditor', true, false, false],
    ['viewer', false, false, false],
  ])('applies the real %s view/create/manage permission split', (role, view, create, manage) => {
    mocks.roles = [role]
    const markup = renderPage()

    expect(markup.includes('Production services')).toBe(view)
    expect(markup.includes('Add an expected-account rule')).toBe(create)
    expect(markup.includes('Deactivate Production services')).toBe(manage)
    if (role === 'viewer') {
      expect(markup).toContain('Access restricted')
      expect(mocks.lastQueryOptions).toEqual({ skip: true })
    } else {
      expect(mocks.lastQuery).toEqual({ limit: 100, offset: 0 })
      expect(mocks.lastQueryOptions).toEqual({ skip: false })
    }
  })

  it('renders loading, request error, current-page loading, and empty states', () => {
    mocks.rules = { isLoading: true, refetch: vi.fn() }
    expect(renderPage()).toContain('Loading expected-account rules')

    mocks.rules = { error: { status: 503, data: { detail: 'Rules unavailable' } }, refetch: vi.fn() }
    expect(renderPage()).toContain('Rules unavailable')

    mocks.rules = {
      data: { items: [rule], total: 1, limit: 100, offset: 0 },
      currentData: undefined, isLoading: false, isFetching: true, refetch: vi.fn(),
    }
    expect(renderPage()).toContain('Loading expected-account rules for this page')
    expect(renderPage()).not.toContain('Production services')

    ready([], 0)
    expect(renderPage()).toContain('No expected-account rules defined.')
  })

  it('renders target meaning and honest bounded pagination from currentData', () => {
    ready([rule], 201)
    const markup = renderPage()

    expect(markup).toContain('Tag &quot; environment &quot; = &quot; production &quot;')
    expect(markup).toContain('Showing 1–1 of 201 rules')
    expect(buttonTag(markup, 'Previous')).toContain('disabled=""')
    expect(buttonTag(markup, 'Next')).not.toContain('disabled=""')
    expect(EXPECTED_ACCOUNTS_PAGE_LIMIT).toBe(100)
  })

  it('distinguishes expired rules without hiding the admin deactivation action', () => {
    ready([{ ...rule, expires_at: '2020-01-01T00:00:00Z' }])
    const markup = renderPage()

    expect(markup).toContain('Expired')
    expect(markup).not.toContain('>Active</span>')
    expect(markup).toContain('Deactivate Production services')
  })

  it('identifies and disables a deactivation mutation while rules refresh', () => {
    mocks.rules = { ...mocks.rules, isFetching: true }
    mocks.deactivateState = { isLoading: true, originalArgs: 'rule-tag' }
    const markup = renderPage()

    expect(markup).toContain('Deactivating Production services…')
    expect(buttonTag(markup, 'Deactivate Production services')).toContain('disabled=""')
    expect(buttonTag(markup, 'Create rule')).toContain('disabled=""')
  })

  it('shows contextual create and deactivate failures', () => {
    mocks.createState = {
      error: { status: 409, data: { detail: 'Rule overlaps' } },
      originalArgs: { name: 'Production services' },
    }
    mocks.deactivateState = {
      error: { status: 502, data: { detail: 'Deactivation failed' } }, originalArgs: 'rule-tag',
    }
    const markup = renderPage()

    expect(markup).toContain('Could not create Production services')
    expect(markup).toContain('Rule overlaps')
    expect(markup).toContain('Could not deactivate Production services')
    expect(markup).toContain('Deactivation failed')
  })
})
