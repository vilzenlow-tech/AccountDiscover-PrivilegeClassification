import { useEffect, useMemo, useReducer, useRef, useState } from 'react'

import {
  useCreateExpectedAccountMutation,
  useDeactivateExpectedAccountMutation,
  useGetExpectedAccountsQuery,
} from '../../api/apiSlice'
import type { ExpectedAccountRule } from '../../api/types'
import { useCan } from '../../app/rbac'
import {
  ActionButton,
  Badge,
  DataPanel,
  DataTable,
  ErrorState,
  InlineAlert,
  LoadingPanel,
  PageFrame,
  apiErrorMessage,
  type Column,
} from '../../components/ui'
import {
  EXPECTED_ACCOUNTS_PAGE_LIMIT,
  INITIAL_EXPECTED_ACCOUNTS_STATE,
  buildExpectedAccountRuleCreate,
  createExpectedAccountMutationController,
  expectedAccountEffectiveStatus,
  expectedAccountTargetSummary,
  expectedAccountsPageLabel,
  expectedAccountsQuery,
  expectedAccountsReducer,
  type ExpectedAccountFailure,
  type ExpectedAccountForm,
  type ExpectedAccountOperation,
  type ExpectedAccountsAction,
  type SupportedExpectedAccountScope,
} from './expectedAccountsModel'
import ExpectedAccountRuleForm from './ExpectedAccountRuleForm'
import { useExpectedAccountsNow } from './expectedAccountsExpiryClock'

const EMPTY_RULES: ExpectedAccountRule[] = []

export default function ExpectedAccounts() {
  const can = useCan()
  const canView = can('expected_accounts:view')
  const canCreate = can('expected_accounts:create')
  const canManage = can('expected_accounts:manage')
  const [state, dispatch] = useReducer(expectedAccountsReducer, INITIAL_EXPECTED_ACCOUNTS_STATE)
  const query = useGetExpectedAccountsQuery(expectedAccountsQuery(state.offset), { skip: !canView })
  const [createRule, createState] = useCreateExpectedAccountMutation()
  const [deactivateRule, deactivateState] = useDeactivateExpectedAccountMutation()
  const currentRows = query.currentData?.items ?? EMPTY_RULES
  const effectiveNow = useExpectedAccountsNow(currentRows)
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
      ? { kind: 'deactivate', identity: mutationRule.name, id: mutationRule.id }
      : null
  const [operation, setOperation] = useState<ExpectedAccountOperation | null>(initialOperation)
  const [failure, setFailure] = useState<ExpectedAccountFailure | null>(initialFailure)
  const dialogRef = useRef<HTMLDivElement | null>(null)
  const successStatusRef = useRef<HTMLDivElement | null>(null)
  const deactivateTriggerRegions = useRef(new Map<string, HTMLSpanElement>())
  const [restoreFocusRuleId, setRestoreFocusRuleId] = useState<string | null>(null)
  const controller = useMemo(() => createExpectedAccountMutationController({
    onOperationChange: setOperation,
    onFailureChange: (nextFailure) => {
      setFailure(nextFailure)
      if (nextFailure?.kind === 'deactivate') {
        setRestoreFocusRuleId(nextFailure.id)
        dispatch({ type: 'cancel_deactivation' })
      }
    },
    onCreateSuccess: (ruleName) => dispatch({ type: 'create_succeeded', ruleName }),
    onDeactivateSuccess: (_id, ruleName) => dispatch({ type: 'deactivation_succeeded', ruleName }),
  }), [])

  useEffect(() => {
    if (state.successMessage) {
      successStatusRef.current?.focus()
      return
    }
    if (state.confirmingRuleId) {
      dialogRef.current?.querySelector<HTMLButtonElement>('button')?.focus()
      return
    }
    const ruleId = restoreFocusRuleId
    if (!ruleId) return
    deactivateTriggerRegions.current.get(ruleId)?.querySelector<HTMLButtonElement>('button')?.focus()
  }, [state.confirmingRuleId, state.successMessage, failure, restoreFocusRuleId])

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

  const rows = currentRows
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

  const clearMutationFeedback = () => {
    createState.reset?.()
    deactivateState.reset?.()
    setFailure(null)
    setRestoreFocusRuleId(null)
  }

  const dispatchNewIntent = (action: ExpectedAccountsAction) => {
    clearMutationFeedback()
    dispatch(action)
  }

  const changeField = (field: keyof ExpectedAccountForm, value: string) => {
    dispatchNewIntent({ type: 'set_field', field, value })
  }

  const changeScope = (value: SupportedExpectedAccountScope) => {
    dispatchNewIntent({ type: 'set_scope', value })
  }

  const submit = () => {
    clearMutationFeedback()
    const result = buildExpectedAccountRuleCreate(state.form)
    dispatch({ type: 'set_errors', errors: result.errors })
    if (!result.payload || busy) return
    void controller.create(createRule, result.payload)
  }

  const armDeactivation = (ruleId: string) => {
    dispatchNewIntent({ type: 'request_deactivation', ruleId })
  }

  const cancelDeactivation = (ruleId: string) => {
    clearMutationFeedback()
    setRestoreFocusRuleId(ruleId)
    dispatch({ type: 'cancel_deactivation' })
  }

  const confirmDeactivation = (row: ExpectedAccountRule) => {
    clearMutationFeedback()
    void controller.deactivate(deactivateRule, row)
  }

  const refresh = () => {
    clearMutationFeedback()
    dispatch({ type: 'cancel_deactivation' })
    query.refetch()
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
    {
      key: 'target', header: 'Applies to', render: (row) => (
        <code className="whitespace-pre-wrap break-all text-xs">{expectedAccountTargetSummary(row)}</code>
      ),
    },
    { key: 'approved_by', header: 'Approved by', render: (row) => row.approved_by },
    {
      key: 'expires_at', header: 'Expires', render: (row) => row.expires_at
        ? formatExpiry(row.expires_at)
        : <Badge tone="amber">Never</Badge>,
    },
    {
      key: 'active', header: 'Status', render: (row) => {
        const effectiveStatus = expectedAccountEffectiveStatus(row, effectiveNow)
        const presentation = {
          active: { label: 'Active', tone: 'green' },
          expired: { label: 'Expired', tone: 'amber' },
          inactive: { label: 'Inactive', tone: 'slate' },
        }[effectiveStatus]
        return <Badge tone={presentation.tone}>{presentation.label}</Badge>
      },
    },
    {
      key: 'actions', header: 'Actions', render: (row) => {
        if (!canManage || !row.active) return <span className="text-xs text-slate-400">—</span>
        if (state.confirmingRuleId === row.id) {
          return (
            <div
              ref={dialogRef}
              role="alertdialog"
              aria-modal="false"
              aria-labelledby={`deactivate-${row.id}-title`}
              aria-describedby={`deactivate-${row.id}-description`}
              className="min-w-64 space-y-2 rounded-md border border-red-200 bg-red-50 p-2"
            >
              <p id={`deactivate-${row.id}-title`} className="text-xs font-semibold text-red-800">
                Deactivate {row.name}?
              </p>
              <p id={`deactivate-${row.id}-description`} className="text-xs text-red-700">
                Future matches will return to review. Existing evidence is retained.
              </p>
              <div className="flex gap-2">
                <ActionButton
                  variant="destructive"
                  disabled={busy}
                  onClick={() => confirmDeactivation(row)}
                >
                  Confirm deactivation
                </ActionButton>
                <ActionButton
                  disabled={busy}
                  onClick={() => cancelDeactivation(row.id)}
                >
                  Cancel
                </ActionButton>
              </div>
            </div>
          )
        }
        return (
          <div>
            <span
              ref={(node) => {
                if (node) deactivateTriggerRegions.current.set(row.id, node)
                else deactivateTriggerRegions.current.delete(row.id)
              }}
            >
              <ActionButton disabled={busy} onClick={() => armDeactivation(row.id)}>
                Deactivate {row.name}
              </ActionButton>
            </span>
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

      <div
        ref={successStatusRef}
        role="status"
        aria-live="polite"
        tabIndex={-1}
        className={state.successMessage
          ? 'rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm font-medium text-emerald-800 outline-none focus:ring-2 focus:ring-emerald-300'
          : 'sr-only'}
      >
        {state.successMessage ?? ''}
      </div>

      {canCreate ? (
        <DataPanel
          title="Add an expected-account rule"
          detail="Account patterns use globs such as svc_*; choose the narrowest applicable target."
        >
          <ExpectedAccountRuleForm
            state={state}
            busy={busy}
            creating={operation?.kind === 'create' || Boolean(createState.isLoading)}
            onFieldChange={changeField}
            onScopeChange={changeScope}
            onSubmit={submit}
          />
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
        <div className="flex justify-end border-b border-slate-200 bg-slate-50/60 px-4 py-3">
          <ActionButton disabled={busy} onClick={refresh}>Refresh</ActionButton>
        </div>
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
            onClick={() => dispatchNewIntent({ type: 'previous_page' })}
          >
            Previous
          </ActionButton>
          <span className="text-xs text-slate-600">
            {expectedAccountsPageLabel(state.offset, rows.length, total)}
          </span>
          <ActionButton
            disabled={busy || state.offset + EXPECTED_ACCOUNTS_PAGE_LIMIT >= total}
            onClick={() => dispatchNewIntent({ type: 'next_page', total })}
          >
            Next
          </ActionButton>
        </div>
      </DataPanel>
    </PageFrame>
  )
}

function formatExpiry(value: string): string {
  const expiry = new Date(value)
  return Number.isNaN(expiry.valueOf()) ? `${value} (invalid timestamp)` : expiry.toISOString()
}
