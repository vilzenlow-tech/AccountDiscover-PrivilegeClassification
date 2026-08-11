// @vitest-environment jsdom
import { act, createElement } from 'react'
import { createRoot, type Root } from 'react-dom/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const mocks = vi.hoisted(() => ({
  roles: ['admin'] as string[],
  rules: {} as Record<string, unknown>,
  createState: {} as Record<string, unknown>,
  deactivateState: {} as Record<string, unknown>,
  createRule: vi.fn(),
  deactivateRule: vi.fn(),
  queryCalls: [] as unknown[],
}))

vi.mock('../../api/apiSlice', () => ({
  useGetExpectedAccountsQuery: (query: unknown) => {
    mocks.queryCalls.push(query)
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

;(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const rule = {
  id: 'rule-tag',
  name: 'Production services',
  description: null,
  scope: 'tag' as const,
  target: { key: ' environment ', value: ' production ' },
  account_name_glob: 'svc_*',
  match_principal_types: null,
  approved_by: 'security@example.com',
  approved_at: '2026-08-08T10:00:00Z',
  expires_at: null,
  active: true,
}

let root: Root | undefined
let container: HTMLDivElement

function resetMutationState(target: Record<string, unknown>) {
  delete target.error
  delete target.originalArgs
  delete target.isLoading
}

function ready(total = 201) {
  const page = { items: [rule], total, limit: 100, offset: 0 }
  mocks.rules = {
    data: page,
    currentData: page,
    isLoading: false,
    isFetching: false,
    refetch: vi.fn(),
  }
}

async function mount() {
  container = document.createElement('div')
  document.body.append(container)
  root = createRoot(container)
  await act(async () => { root!.render(createElement(ExpectedAccounts)) })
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

async function setInput(id: string, value: string) {
  const element = input(id)
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set
  await act(async () => {
    setter?.call(element, value)
    element.dispatchEvent(new Event('input', { bubbles: true }))
  })
}

async function setSelect(id: string, value: string) {
  const element = container.querySelector<HTMLSelectElement>(`#${id}`)
  if (!element) throw new Error(`Select not found: ${id}`)
  await act(async () => {
    element.value = value
    element.dispatchEvent(new Event('change', { bubbles: true }))
  })
}

async function click(element: HTMLElement) {
  await act(async () => { element.click(); await Promise.resolve() })
}

async function submitForm() {
  const form = container.querySelector('form')
  if (!form) throw new Error('Expected a native form')
  await act(async () => {
    form.requestSubmit()
    await Promise.resolve()
  })
}

beforeEach(() => {
  mocks.roles = ['admin']
  mocks.queryCalls = []
  mocks.createRule.mockReset()
  mocks.deactivateRule.mockReset()
  mocks.createState = { reset: vi.fn(() => resetMutationState(mocks.createState)) }
  mocks.deactivateState = { reset: vi.fn(() => resetMutationState(mocks.deactivateState)) }
  mocks.createRule.mockReturnValue({ unwrap: () => Promise.resolve() })
  mocks.deactivateRule.mockReturnValue({ unwrap: () => Promise.resolve() })
  ready()
})

afterEach(async () => {
  if (root) await act(async () => root!.unmount())
  container?.remove()
  root = undefined
})

describe('ExpectedAccounts interactions', () => {
  it('submits normalized exact payload through the native form and returns to page one', async () => {
    await mount()
    await click(button('Next'))
    expect(mocks.queryCalls[mocks.queryCalls.length - 1]).toEqual({ limit: 100, offset: 100 })

    await setInput('expected-rule-name', '  Temporary services  ')
    await setInput('expected-account-glob', '  temp_*  ')
    await setInput('expected-approved-by', '  ciso@example.com  ')
    await setSelect('expected-scope', 'tag')
    await setInput('expected-tag-key', ' environment ')
    await setInput('expected-tag-value', ' production ')
    await setInput('expected-expires-at', '2026-08-20T09:30')

    expect(container.textContent).toContain('Asia/Kuala_Lumpur')
    expect(container.textContent).toContain('2026-08-20T01:30:00.000Z')
    await submitForm()

    expect(mocks.createRule).toHaveBeenCalledWith({
      name: 'Temporary services',
      account_name_glob: 'temp_*',
      approved_by: 'ciso@example.com',
      expires_at: '2026-08-20T01:30:00.000Z',
      scope: 'tag',
      target: { key: 'environment', value: 'production' },
    })
    expect(mocks.queryCalls[mocks.queryCalls.length - 1]).toEqual({ limit: 100, offset: 0 })
    expect(input('expected-rule-name').value).toBe('')
    expect(container.querySelector('[role="status"]')?.textContent)
      .toContain('Created expected-account rule Temporary services.')
  })

  it('announces validation and connects every invalid field to its error', async () => {
    await mount()
    await submitForm()

    expect(mocks.createRule).not.toHaveBeenCalled()
    const summary = container.querySelector('[role="alert"]')
    expect(summary?.textContent).toContain('Correct the highlighted fields')
    for (const id of ['expected-rule-name', 'expected-account-glob', 'expected-approved-by']) {
      const control = input(id)
      expect(control.getAttribute('aria-invalid')).toBe('true')
      const errorId = control.getAttribute('aria-describedby')
      expect(errorId).not.toBeNull()
      expect(container.querySelector(`#${errorId}`)?.textContent).not.toBe('')
    }

    await setSelect('expected-scope', 'asset')
    await submitForm()
    const asset = input('expected-asset-id')
    expect(asset.getAttribute('aria-invalid')).toBe('true')
    expect(container.querySelector(`#${asset.getAttribute('aria-describedby')}`)?.textContent)
      .toContain('asset UUID')
  })

  it('arms and cancels an accessible confirmation while restoring trigger focus', async () => {
    await mount()
    const trigger = button('Deactivate Production services')
    await click(trigger)

    const dialog = container.querySelector('[role="alertdialog"]')
    expect(dialog?.getAttribute('aria-labelledby')).not.toBeNull()
    expect(dialog?.getAttribute('aria-describedby')).not.toBeNull()
    expect(document.activeElement).toBe(button('Confirm deactivation'))

    await click(button('Cancel'))
    expect(container.querySelector('[role="alertdialog"]')).toBeNull()
    expect(document.activeElement).toBe(button('Deactivate Production services'))
  })

  it('confirms DELETE, retains focus after failure, and supports a clean retry', async () => {
    mocks.deactivateRule
      .mockReturnValueOnce({
        unwrap: async () => {
          mocks.deactivateState.error = { status: 502, data: { detail: 'Gateway unavailable' } }
          mocks.deactivateState.originalArgs = 'rule-tag'
          throw new Error('Gateway unavailable')
        },
      })
      .mockReturnValueOnce({ unwrap: () => Promise.resolve() })
    await mount()
    await click(button('Deactivate Production services'))
    await click(button('Confirm deactivation'))

    expect(mocks.deactivateRule).toHaveBeenNthCalledWith(1, 'rule-tag')
    expect(container.textContent).toContain('Could not deactivate Production services')
    expect(document.activeElement).toBe(button('Confirm deactivation'))

    await click(button('Confirm deactivation'))
    expect(mocks.deactivateRule).toHaveBeenNthCalledWith(2, 'rule-tag')
    expect(container.querySelector('[role="alertdialog"]')).toBeNull()
    expect(container.textContent).not.toContain('Gateway unavailable')
  })

  it('clears mutation errors and armed confirmation on new intent, pagination, and refresh', async () => {
    mocks.createState.error = { status: 409, data: { detail: 'Rule overlaps' } }
    mocks.createState.originalArgs = { name: 'Production services' }
    await mount()
    expect(container.textContent).toContain('Rule overlaps')

    await setInput('expected-rule-name', 'N')
    expect(mocks.createState.reset).toHaveBeenCalled()
    expect(container.textContent).not.toContain('Rule overlaps')

    await click(button('Deactivate Production services'))
    expect(container.querySelector('[role="alertdialog"]')).not.toBeNull()
    await click(button('Next'))
    expect(container.querySelector('[role="alertdialog"]')).toBeNull()

    await click(button('Deactivate Production services'))
    await click(button('Refresh'))
    expect(container.querySelector('[role="alertdialog"]')).toBeNull()
    expect(mocks.rules.refetch).toHaveBeenCalled()
  })
})
