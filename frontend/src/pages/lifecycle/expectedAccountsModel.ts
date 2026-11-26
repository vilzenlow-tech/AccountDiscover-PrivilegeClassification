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
  successMessage: string | null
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
  successMessage: null,
}

export type ExpectedAccountsAction =
  | { type: 'set_field'; field: keyof ExpectedAccountForm; value: string }
  | { type: 'set_scope'; value: SupportedExpectedAccountScope }
  | { type: 'set_errors'; errors: ExpectedAccountFormErrors }
  | { type: 'reset_form' }
  | { type: 'create_succeeded'; ruleName: string }
  | { type: 'deactivation_succeeded'; ruleName: string }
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
        confirmingRuleId: null,
        successMessage: null,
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
        confirmingRuleId: null,
        successMessage: null,
      }
    case 'set_errors':
      return { ...state, errors: action.errors, confirmingRuleId: null, successMessage: null }
    case 'reset_form':
      return { ...state, form: EMPTY_FORM, errors: {} }
    case 'create_succeeded':
      return {
        ...state,
        form: EMPTY_FORM,
        errors: {},
        offset: 0,
        confirmingRuleId: null,
        successMessage: `Created expected-account rule ${action.ruleName}.`,
      }
    case 'deactivation_succeeded':
      return {
        ...state,
        confirmingRuleId: null,
        successMessage: `Deactivated expected-account rule ${action.ruleName}.`,
      }
    case 'previous_page':
      return {
        ...state,
        offset: Math.max(0, state.offset - EXPECTED_ACCOUNTS_PAGE_LIMIT),
        confirmingRuleId: null,
        successMessage: null,
      }
    case 'next_page':
      return state.offset + EXPECTED_ACCOUNTS_PAGE_LIMIT < action.total
        ? {
            ...state,
            offset: state.offset + EXPECTED_ACCOUNTS_PAGE_LIMIT,
            confirmingRuleId: null,
            successMessage: null,
          }
        : { ...state, confirmingRuleId: null, successMessage: null }
    case 'request_deactivation':
      return { ...state, confirmingRuleId: action.ruleId, successMessage: null }
    case 'cancel_deactivation':
      return { ...state, confirmingRuleId: null, successMessage: null }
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

  const interpretedExpiry = interpretExpectedAccountExpiry(form.expiresAt)
  const expiresAt = interpretedExpiry.iso
  if (interpretedExpiry.error) errors.expiresAt = interpretedExpiry.error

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

export function interpretExpectedAccountExpiry(value: string): {
  iso: string | null
  error?: string
} {
  const input = value.trim()
  if (!input) return { iso: null }
  const local = input.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/)
  if (local) {
    const [, yearText, monthText, dayText, hourText, minuteText, secondText = '0'] = local
    const parts = [yearText, monthText, dayText, hourText, minuteText, secondText].map(Number)
    const [year, month, day, hour, minute, second] = parts
    const instant = new Date(year, month - 1, day, hour, minute, second)
    const roundTrip = [
      instant.getFullYear(), instant.getMonth() + 1, instant.getDate(),
      instant.getHours(), instant.getMinutes(), instant.getSeconds(),
    ]
    if (parts.some((part, index) => part !== roundTrip[index])) {
      return { iso: null, error: 'This local date and time does not exist in your browser timezone.' }
    }
    return { iso: instant.toISOString() }
  }
  const instant = new Date(input)
  return Number.isNaN(instant.valueOf())
    ? { iso: null, error: 'Enter a valid expiry date and time.' }
    : { iso: instant.toISOString() }
}

export function expectedAccountTargetSummary(rule: ExpectedAccountRule): string {
  if (rule.scope === 'global') return 'All assets'
  if (rule.scope === 'platform') return `Platform ${quoteStored(rule.target.platform)}`
  if (rule.scope === 'asset') return `Asset ${quoteStored(rule.target.asset_id)}`
  if (rule.scope === 'asset_group') {
    const assetIds = Array.isArray(rule.target.asset_ids) ? rule.target.asset_ids : []
    return `Asset group ${JSON.stringify(assetIds)}`
  }
  return `Tag ${quoteStored(rule.target.key)} = ${quoteStored(rule.target.value)}`
}

function quoteStored(value: unknown): string {
  return JSON.stringify(value === undefined ? 'unknown' : String(value))
}

export type ExpectedAccountEffectiveStatus = 'inactive' | 'expired' | 'active'

export function expectedAccountEffectiveStatus(
  rule: Pick<ExpectedAccountRule, 'active' | 'expires_at'>,
  now = new Date(),
): ExpectedAccountEffectiveStatus {
  if (!rule.active) return 'inactive'
  if (!rule.expires_at) return 'active'
  const expiry = new Date(rule.expires_at).valueOf()
  return Number.isNaN(expiry) || expiry <= now.valueOf() ? 'expired' : 'active'
}

export type ExpectedAccountOperation = { kind: 'create' } | { kind: 'deactivate'; id: string }
export type ExpectedAccountFailure =
  | { kind: 'create'; identity: string }
  | { kind: 'deactivate'; identity: string; id: string }

type CreateTrigger = (
  payload: ExpectedAccountRuleCreate,
) => { unwrap: () => Promise<unknown> }
type DeactivateTrigger = (id: string) => { unwrap: () => Promise<unknown> }

export function createExpectedAccountMutationController(callbacks: {
  onOperationChange: (operation: ExpectedAccountOperation | null) => void
  onFailureChange: (failure: ExpectedAccountFailure | null) => void
  onCreateSuccess: (ruleName: string) => void
  onDeactivateSuccess: (id: string, ruleName: string) => void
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
      callbacks.onFailureChange(operation.kind === 'deactivate'
        ? { kind: 'deactivate', identity, id: operation.id }
        : { kind: 'create', identity })
    } finally {
      activeOperation = null
      callbacks.onOperationChange(null)
    }
  }

  return {
    getActiveOperation: () => activeOperation,
    create: (trigger: CreateTrigger, payload: ExpectedAccountRuleCreate) => run(
      { kind: 'create' }, payload.name, () => trigger(payload).unwrap(),
      () => callbacks.onCreateSuccess(payload.name),
    ),
    deactivate: (trigger: DeactivateTrigger, rule: { id: string; name: string }) => run(
      { kind: 'deactivate', id: rule.id }, rule.name, () => trigger(rule.id).unwrap(),
      () => callbacks.onDeactivateSuccess(rule.id, rule.name),
    ),
  }
}
