import { useMemo, useReducer, useState } from 'react'

import {
  useCreateExpectedAccountMutation,
  useDeactivateExpectedAccountMutation,
  useGetExpectedAccountsQuery,
} from '../../api/apiSlice'
import type { ExpectedAccountRule, Platform } from '../../api/types'
import { useCan } from '../../app/rbac'
import {
  ActionButton,
  Badge,
  DataPanel,
  DataTable,
  ErrorState,
  Field,
  InlineAlert,
  LoadingPanel,
  NativeSelect,
  PageFrame,
  TextInput,
  apiErrorMessage,
  type Column,
} from '../../components/ui'
import {
  EXPECTED_ACCOUNTS_PAGE_LIMIT,
  INITIAL_EXPECTED_ACCOUNTS_STATE,
  buildExpectedAccountRuleCreate,
  createExpectedAccountMutationController,
  expectedAccountTargetSummary,
  expectedAccountsPageLabel,
  expectedAccountsQuery,
  expectedAccountsReducer,
  type ExpectedAccountFailure,
  type ExpectedAccountOperation,
  type SupportedExpectedAccountScope,
} from './expectedAccountsModel'

const SCOPE_OPTIONS = [
  { value: 'global', label: 'All assets' },
  { value: 'platform', label: 'One platform' },
  { value: 'asset', label: 'One asset' },
  { value: 'tag', label: 'Assets with a tag' },
]

const PLATFORMS: Platform[] = [
  'rhel', 'centos', 'ubuntu', 'sles', 'solaris', 'aix', 'hpux', 'windows',
  'mysql', 'mssql', 'mongodb', 'oracle_db', 'postgresql', 'redis',
]
const PLATFORM_OPTIONS = PLATFORMS.map((platform) => ({ value: platform, label: platform }))

export default function ExpectedAccounts() {
  const can = useCan()
  const canView = can('expected_accounts:view')
  const canCreate = can('expected_accounts:create')
  const canManage = can('expected_accounts:manage')
  const [state, dispatch] = useReducer(expectedAccountsReducer, INITIAL_EXPECTED_ACCOUNTS_STATE)
  const query = useGetExpectedAccountsQuery(expectedAccountsQuery(state.offset), { skip: !canView })
  const [createRule, createState] = useCreateExpectedAccountMutation()
  const [deactivateRule, deactivateState] = useDeactivateExpectedAccountMutation()
  const mutationRule = query.currentData?.items.find(
    (candidate) => candidate.id === deactivateState.originalArgs,
  )
  const initialOperation: ExpectedAccountOperation | null = createState.isLoading
    ? { kind: 'create' }
    : deactivateState.isLoading && deactivateState.originalArgs
      ? { kind: 'deactivate', id: deactivateState.originalArgs }
      : null
  const initialFailure: ExpectedAccountFailure | null = createState.error && createState.originalArgs
    ? { kind: 'create', identity: createState.originalArgs.name }
    : deactivateState.error && mutationRule
      ? { kind: 'deactivate', identity: mutationRule.name }
      : null
  const [operation, setOperation] = useState<ExpectedAccountOperation | null>(initialOperation)
  const [failure, setFailure] = useState<ExpectedAccountFailure | null>(initialFailure)
  const controller = useMemo(() => createExpectedAccountMutationController({
    onOperationChange: setOperation,
    onFailureChange: setFailure,
    onCreateSuccess: () => dispatch({ type: 'reset_form' }),
    onDeactivateSuccess: () => dispatch({ type: 'cancel_deactivation' }),
  }), [])

  if (!canView) {
    return (
      <PageFrame
        eyebrow="Governance"
        title="Expected accounts"
        subtitle="Approved patterns for legitimately provisioned accounts."
      >
        <InlineAlert tone="amber">
          <strong>Access restricted.</strong> Your role cannot view expected-account approvals.
        </InlineAlert>
      </PageFrame>
    )
  }
  if (query.error) return <ErrorState detail={apiErrorMessage(query.error)} onRetry={query.refetch} />
  if (query.isLoading) return <LoadingPanel label="Loading expected-account rules" />
  if (query.isFetching && !query.currentData) {
    return <LoadingPanel label="Loading expected-account rules for this page" />
  }

  const rows = query.currentData?.items ?? []
  const total = query.currentData?.total ?? 0
  const busy = operation !== null || createState.isLoading || deactivateState.isLoading || query.isFetching
  const createFailure = failure?.kind === 'create'
    ? failure
    : createState.error && createState.originalArgs
      ? { kind: 'create' as const, identity: createState.originalArgs.name }
      : null
  const deactivateFailure = failure?.kind === 'deactivate'
    ? failure
    : deactivateState.error && mutationRule
      ? { kind: 'deactivate' as const, identity: mutationRule.name }
      : null

  const submit = () => {
    const result = buildExpectedAccountRuleCreate(state.form)
    dispatch({ type: 'set_errors', errors: result.errors })
    if (!result.payload || busy) return
    void controller.create(createRule, result.payload)
  }

  const columns: Column<ExpectedAccountRule>[] = [
    {
      key: 'name', header: 'Rule', render: (row) => (
        <span>
          <span className="block font-medium text-slate-900">{row.name}</span>
          <code className="block text-xs text-slate-500">{row.account_name_glob}</code>
        </span>
      ),
    },
    { key: 'target', header: 'Applies to', render: expectedAccountTargetSummary },
    { key: 'approved_by', header: 'Approved by', render: (row) => row.approved_by },
    {
      key: 'expires_at', header: 'Expires', render: (row) => row.expires_at
        ? formatExpiry(row.expires_at)
        : <Badge tone="amber">Never</Badge>,
    },
    {
      key: 'active', header: 'Status', render: (row) => (
        <Badge tone={row.active ? 'green' : 'slate'}>{row.active ? 'Active' : 'Inactive'}</Badge>
      ),
    },
    {
      key: 'actions', header: 'Actions', render: (row) => {
        if (!canManage || !row.active) return <span className="text-xs text-slate-400">—</span>
        if (state.confirmingRuleId === row.id) {
          return (
            <div className="min-w-64 space-y-2">
              <p className="text-xs font-medium text-red-700">Deactivate {row.name}?</p>
              <div className="flex gap-2">
                <ActionButton
                  variant="destructive"
                  disabled={busy}
                  onClick={() => { void controller.deactivate(deactivateRule, row) }}
                >
                  Confirm deactivation
                </ActionButton>
                <ActionButton
                  disabled={busy}
                  onClick={() => dispatch({ type: 'cancel_deactivation' })}
                >
                  Cancel
                </ActionButton>
              </div>
            </div>
          )
        }
        return (
          <div>
            <ActionButton
              disabled={busy}
              onClick={() => dispatch({ type: 'request_deactivation', ruleId: row.id })}
            >
              Deactivate {row.name}
            </ActionButton>
            {(operation?.kind === 'deactivate' && operation.id === row.id)
              || (deactivateState.isLoading && deactivateState.originalArgs === row.id) ? (
                <span className="mt-1 block text-xs font-medium text-blue-700" role="status">
                  Deactivating {row.name}…
                </span>
              ) : null}
          </div>
        )
      },
    },
  ]

  return (
    <PageFrame
      eyebrow="Governance"
      title="Expected accounts"
      subtitle="Approved patterns for legitimately provisioned accounts. Matches remain in the audit trail but leave the review queue."
    >
      <InlineAlert tone="blue">
        A rule is an approval, not a filter. Every approval is attributed, and an expiry is strongly
        preferred because an unexpiring rule suppresses matching reviews indefinitely.
      </InlineAlert>

      {canCreate ? (
        <DataPanel
          title="Add an expected-account rule"
          detail="Account patterns use globs such as svc_*; choose the narrowest applicable target."
        >
          <fieldset disabled={busy} className="border-0 p-0">
            <div className="grid gap-4 px-4 py-4 md:grid-cols-2 lg:grid-cols-3">
              <Field label="Rule name" required error={state.errors.name}>
                <TextInput
                  value={state.form.name}
                  onChange={(event) => dispatch({ type: 'set_field', field: 'name', value: event.target.value })}
                  placeholder="Backup service accounts"
                />
              </Field>
              <Field label="Account name glob" required hint="For example, svc_*" error={state.errors.glob}>
                <TextInput
                  value={state.form.glob}
                  onChange={(event) => dispatch({ type: 'set_field', field: 'glob', value: event.target.value })}
                  placeholder="svc_*"
                />
              </Field>
              <Field label="Scope" required>
                <NativeSelect
                  value={state.form.scope}
                  options={SCOPE_OPTIONS}
                  onChange={(value) => dispatch({ type: 'set_scope', value: value as SupportedExpectedAccountScope })}
                />
              </Field>
              <ScopeTargetFields state={state} dispatch={dispatch} />
              <Field
                label="Approved by"
                required
                hint="Named approver, recorded permanently"
                error={state.errors.approvedBy}
              >
                <TextInput
                  value={state.form.approvedBy}
                  onChange={(event) => dispatch({ type: 'set_field', field: 'approvedBy', value: event.target.value })}
                  placeholder="ciso@example.com"
                />
              </Field>
              <Field
                label="Expires"
                hint="Local date/time; converted to a timezone-aware instant"
                error={state.errors.expiresAt}
              >
                <TextInput
                  type="datetime-local"
                  value={state.form.expiresAt}
                  onChange={(event) => dispatch({ type: 'set_field', field: 'expiresAt', value: event.target.value })}
                />
              </Field>
              <div className="flex items-end">
                <ActionButton variant="primary" onClick={submit} disabled={busy}>
                  {operation?.kind === 'create' || createState.isLoading ? 'Creating rule…' : 'Create rule'}
                </ActionButton>
              </div>
            </div>
          </fieldset>
          {createFailure && createState.error ? (
            <div className="px-4 pb-4">
              <ErrorState
                title={`Could not create ${createFailure.identity}`}
                detail={apiErrorMessage(createState.error)}
              />
            </div>
          ) : null}
        </DataPanel>
      ) : null}

      <DataPanel title="Rules" detail={expectedAccountsPageLabel(state.offset, rows.length, total)}>
        {deactivateFailure && deactivateState.error ? (
          <div className="px-4 pt-4">
            <ErrorState
              title={`Could not deactivate ${deactivateFailure.identity}`}
              detail={apiErrorMessage(deactivateState.error)}
            />
          </div>
        ) : null}
        <DataTable
          columns={columns}
          rows={rows}
          getRowKey={(row) => row.id}
          empty="No expected-account rules defined."
          minWidth={1050}
        />
        <div className="flex items-center justify-between gap-3 border-t border-slate-200 px-4 py-3">
          <ActionButton
            disabled={busy || state.offset === 0}
            onClick={() => dispatch({ type: 'previous_page' })}
          >
            Previous
          </ActionButton>
          <span className="text-xs text-slate-600">
            {expectedAccountsPageLabel(state.offset, rows.length, total)}
          </span>
          <ActionButton
            disabled={busy || state.offset + EXPECTED_ACCOUNTS_PAGE_LIMIT >= total}
            onClick={() => dispatch({ type: 'next_page', total })}
          >
            Next
          </ActionButton>
        </div>
      </DataPanel>
    </PageFrame>
  )
}

function ScopeTargetFields({
  state,
  dispatch,
}: {
  state: typeof INITIAL_EXPECTED_ACCOUNTS_STATE
  dispatch: React.Dispatch<Parameters<typeof expectedAccountsReducer>[1]>
}) {
  if (state.form.scope === 'platform') {
    return (
      <Field label="Platform" required error={state.errors.platform}>
        <NativeSelect
          value={state.form.platform}
          placeholder="Choose a platform"
          options={PLATFORM_OPTIONS}
          onChange={(value) => dispatch({ type: 'set_field', field: 'platform', value })}
        />
      </Field>
    )
  }
  if (state.form.scope === 'asset') {
    return (
      <Field label="Asset UUID" required error={state.errors.assetId}>
        <TextInput
          value={state.form.assetId}
          onChange={(event) => dispatch({ type: 'set_field', field: 'assetId', value: event.target.value })}
          placeholder="123e4567-e89b-12d3-a456-426614174000"
        />
      </Field>
    )
  }
  if (state.form.scope === 'tag') {
    return (
      <>
        <Field label="Tag key" required error={state.errors.tagKey}>
          <TextInput
            value={state.form.tagKey}
            onChange={(event) => dispatch({ type: 'set_field', field: 'tagKey', value: event.target.value })}
            placeholder="environment"
          />
        </Field>
        <Field label="Tag value" required error={state.errors.tagValue}>
          <TextInput
            value={state.form.tagValue}
            onChange={(event) => dispatch({ type: 'set_field', field: 'tagValue', value: event.target.value })}
            placeholder="production"
          />
        </Field>
      </>
    )
  }
  return null
}

function formatExpiry(value: string): string {
  const expiry = new Date(value)
  return Number.isNaN(expiry.valueOf()) ? `${value} (invalid timestamp)` : expiry.toISOString()
}
