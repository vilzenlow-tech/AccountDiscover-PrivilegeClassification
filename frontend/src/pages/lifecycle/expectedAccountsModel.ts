import type {
  ExpectedAccountFilters,
  ExpectedAccountRule,
  ExpectedAccountRuleCreate,
  Platform,
} from '../../api/types'

export const EXPECTED_ACCOUNTS_PAGE_LIMIT = 100

export type SupportedExpectedAccountScope = 'global' | 'platform' | 'asset' | 'tag'

export type ExpectedAccountForm = {
  name: string
  glob: string
  scope: SupportedExpectedAccountScope
  platform: string
  assetId: string
  tagKey: string
  tagValue: string
  approvedBy: string
  expiresAt: string
}

export type ExpectedAccountFormErrors = Partial<Record<keyof ExpectedAccountForm, string>>

export type ExpectedAccountsState = {
  form: ExpectedAccountForm
  errors: ExpectedAccountFormErrors
  offset: number
  confirmingRuleId: string | null
}

const EMPTY_FORM: ExpectedAccountForm = {
  name: '',
  glob: '',
  scope: 'global',
  platform: '',
  assetId: '',
  tagKey: '',
  tagValue: '',
  approvedBy: '',
  expiresAt: '',
}

export const INITIAL_EXPECTED_ACCOUNTS_STATE: ExpectedAccountsState = {
  form: EMPTY_FORM,
  errors: {},
  offset: 0,
  confirmingRuleId: null,
}

export type ExpectedAccountsAction =
  | { type: 'set_field'; field: keyof ExpectedAccountForm; value: string }
  | { type: 'set_scope'; value: SupportedExpectedAccountScope }
  | { type: 'set_errors'; errors: ExpectedAccountFormErrors }
  | { type: 'reset_form' }
  | { type: 'previous_page' }
  | { type: 'next_page'; total: number }
  | { type: 'request_deactivation'; ruleId: string }
  | { type: 'cancel_deactivation' }

export function expectedAccountsReducer(
  state: ExpectedAccountsState,
  action: ExpectedAccountsAction,
): ExpectedAccountsState {
  switch (action.type) {
    case 'set_field':
      return {
        ...state,
        form: { ...state.form, [action.field]: action.value },
        errors: { ...state.errors, [action.field]: undefined },
      }
    case 'set_scope':
      return {
        ...state,
        form: {
          ...state.form,
          scope: action.value,
          platform: '',
          assetId: '',
          tagKey: '',
          tagValue: '',
        },
        errors: {},
      }
    case 'set_errors':
      return { ...state, errors: action.errors }
    case 'reset_form':
      return { ...state, form: EMPTY_FORM, errors: {} }
    case 'previous_page':
      return { ...state, offset: Math.max(0, state.offset - EXPECTED_ACCOUNTS_PAGE_LIMIT) }
    case 'next_page':
      return state.offset + EXPECTED_ACCOUNTS_PAGE_LIMIT < action.total
        ? { ...state, offset: state.offset + EXPECTED_ACCOUNTS_PAGE_LIMIT }
        : state
    case 'request_deactivation':
      return { ...state, confirmingRuleId: action.ruleId }
    case 'cancel_deactivation':
      return { ...state, confirmingRuleId: null }
  }
}

const PLATFORMS: ReadonlySet<string> = new Set<Platform>([
  'rhel', 'centos', 'ubuntu', 'sles', 'solaris', 'aix', 'hpux', 'windows',
  'mysql', 'mssql', 'mongodb', 'oracle_db', 'postgresql', 'redis',
])
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export function buildExpectedAccountRuleCreate(form: ExpectedAccountForm): {
  payload?: ExpectedAccountRuleCreate
  errors: ExpectedAccountFormErrors
} {
  const name = form.name.trim()
  const glob = form.glob.trim()
  const approvedBy = form.approvedBy.trim()
  const errors: ExpectedAccountFormErrors = {}

  requiredText(name, 'name', 'Enter a rule name.', errors)
  requiredText(glob, 'glob', 'Enter an account-name glob.', errors)
  requiredText(approvedBy, 'approvedBy', 'Name the person who approved this rule.', errors)

  let expiresAt: string | null = null
  if (form.expiresAt.trim()) {
    const expiry = new Date(form.expiresAt.trim())
    if (Number.isNaN(expiry.valueOf())) {
      errors.expiresAt = 'Enter a valid expiry date and time.'
    } else {
      expiresAt = expiry.toISOString()
    }
  }

  const base = {
    name,
    account_name_glob: glob,
    approved_by: approvedBy,
    expires_at: expiresAt,
  }

  let payload: ExpectedAccountRuleCreate | undefined
  if (form.scope === 'global') {
    payload = { ...base, scope: 'global' }
  } else if (form.scope === 'platform') {
    const platform = form.platform.trim()
    if (!PLATFORMS.has(platform)) {
      errors.platform = 'Choose a supported target platform.'
    } else {
      payload = { ...base, scope: 'platform', target: { platform: platform as Platform } }
    }
  } else if (form.scope === 'asset') {
    const assetId = form.assetId.trim().toLowerCase()
    if (!UUID_PATTERN.test(assetId)) {
      errors.assetId = 'Enter the asset UUID shown in the asset record.'
    } else {
      payload = { ...base, scope: 'asset', target: { asset_id: assetId } }
    }
  } else {
    const key = form.tagKey.trim()
    const value = form.tagValue.trim()
    requiredText(key, 'tagKey', 'Enter the tag key.', errors)
    requiredText(value, 'tagValue', 'Enter the tag value.', errors)
    if (key && value) payload = { ...base, scope: 'tag', target: { key, value } }
  }

  return Object.keys(errors).length > 0 ? { errors } : { payload, errors }
}

function requiredText(
  value: string,
  field: keyof ExpectedAccountForm,
  message: string,
  errors: ExpectedAccountFormErrors,
) {
  if (!value) errors[field] = message
  else if (value.length > 255) errors[field] = 'Use 255 characters or fewer.'
}

export function expectedAccountsQuery(offset: number): ExpectedAccountFilters {
  return { limit: EXPECTED_ACCOUNTS_PAGE_LIMIT, offset }
}

export function expectedAccountsPageLabel(offset: number, visible: number, total: number): string {
  if (visible === 0 || total === 0) return `Showing 0 of ${total} rules`
  return `Showing ${offset + 1}–${Math.min(offset + visible, total)} of ${total} rules`
}

export function expectedAccountTargetSummary(rule: ExpectedAccountRule): string {
  if (rule.scope === 'global') return 'All assets'
  if (rule.scope === 'platform') return `Platform ${String(rule.target.platform ?? 'unknown').trim()}`
  if (rule.scope === 'asset') return `Asset ${String(rule.target.asset_id ?? 'unknown').trim()}`
  if (rule.scope === 'asset_group') {
    const assetIds = Array.isArray(rule.target.asset_ids) ? rule.target.asset_ids : []
    return `Asset group (${assetIds.length} assets)`
  }
  return `Tag ${String(rule.target.key ?? 'unknown').trim()} = ${String(rule.target.value ?? 'unknown').trim()}`
}

export type ExpectedAccountOperation = { kind: 'create' } | { kind: 'deactivate'; id: string }
export type ExpectedAccountFailure = { kind: 'create' | 'deactivate'; identity: string }

type CreateTrigger = (
  payload: ExpectedAccountRuleCreate,
) => { unwrap: () => Promise<unknown> }
type DeactivateTrigger = (id: string) => { unwrap: () => Promise<unknown> }

export function createExpectedAccountMutationController(callbacks: {
  onOperationChange: (operation: ExpectedAccountOperation | null) => void
  onFailureChange: (failure: ExpectedAccountFailure | null) => void
  onCreateSuccess: () => void
  onDeactivateSuccess: (id: string) => void
}) {
  let activeOperation: ExpectedAccountOperation | null = null

  async function run(
    operation: ExpectedAccountOperation,
    identity: string,
    request: () => Promise<unknown>,
    onSuccess: () => void,
  ) {
    if (activeOperation) return
    activeOperation = operation
    callbacks.onOperationChange(operation)
    callbacks.onFailureChange(null)
    try {
      await request()
      onSuccess()
    } catch {
      callbacks.onFailureChange({ kind: operation.kind, identity })
    } finally {
      activeOperation = null
      callbacks.onOperationChange(null)
    }
  }

  return {
    getActiveOperation: () => activeOperation,
    create: (trigger: CreateTrigger, payload: ExpectedAccountRuleCreate) => run(
      { kind: 'create' }, payload.name, () => trigger(payload).unwrap(), callbacks.onCreateSuccess,
    ),
    deactivate: (trigger: DeactivateTrigger, rule: { id: string; name: string }) => run(
      { kind: 'deactivate', id: rule.id }, rule.name, () => trigger(rule.id).unwrap(),
      () => callbacks.onDeactivateSuccess(rule.id),
    ),
  }
}
