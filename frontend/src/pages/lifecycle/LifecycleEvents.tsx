import { useMemo, useReducer, useState } from 'react'
import { useLocation } from 'react-router-dom'

import { lifecycleDeepLink, lifecyclePageStateFromSearch } from './lifecycleDeepLink'
import {
  useGetLifecycleEventsQuery,
  useGetLifecycleMetricsQuery,
  useGetScheduleCoverageQuery,
  useSetDispositionMutation,
} from '../../api/apiSlice'
import type {
  EventRisk,
  HumanEventDisposition,
  LifecycleEvent,
} from '../../api/types'
import { useCan } from '../../app/rbac'
import {
  ActionButton,
  Badge,
  DataPanel,
  DataTable,
  ErrorState,
  LoadingPanel,
  MetricTile,
  NativeSelect,
  PageFrame,
  apiErrorMessage,
  type Column,
} from '../../components/ui'
import CoverageNotice from './CoverageNotice'
import { DetectionReadiness } from './DetectionReadiness'
import LifecycleChart from './LifecycleChart'
import {
  INITIAL_LIFECYCLE_PAGE_STATE,
  LIFECYCLE_PAGE_LIMIT,
  createDispositionController,
  createLifecyclePageHandlers,
  lifecycleEventParams,
  lifecyclePageLabel,
  lifecyclePageReducer,
} from './lifecycleEventsModel'

const RISK_TONE: Record<EventRisk, string> = {
  critical: 'red',
  high: 'amber',
  medium: 'blue',
  low: 'slate',
}

const EVENT_TYPE_OPTIONS = [
  { value: '', label: 'All event types' },
  { value: 'created', label: 'Created' },
  { value: 'disappeared', label: 'Disappeared' },
  { value: 'renamed', label: 'Renamed' },
  { value: 'reappeared', label: 'Reappeared' },
  { value: 'baseline', label: 'Baseline' },
]

const SCOPE_OPTIONS = [
  { value: '', label: 'OS and databases' },
  { value: 'os', label: 'Operating systems' },
  { value: 'db', label: 'Databases' },
]

const DISPOSITION_OPTIONS = [
  { value: '', label: 'Any disposition' },
  { value: 'pending', label: 'Pending review' },
  { value: 'auto_suppressed', label: 'Auto-suppressed' },
  { value: 'not_reviewed_backfill', label: 'Backfilled (never reviewed)' },
  { value: 'expected_provisioned', label: 'Expected / provisioned' },
  { value: 'unauthorized_revoked', label: 'Unauthorized / revoked' },
  { value: 'false_positive_rename', label: 'False positive (rename)' },
  { value: 'accepted_risk', label: 'Accepted risk' },
]

const VERDICTS: Array<{ value: HumanEventDisposition; label: string }> = [
  { value: 'expected_provisioned', label: 'Expected / provisioned' },
  { value: 'unauthorized_revoked', label: 'Unauthorized / revoked' },
  { value: 'false_positive_rename', label: 'False positive (rename)' },
  { value: 'accepted_risk', label: 'Accepted risk' },
]

export default function LifecycleEvents() {
  const can = useCan()
  // Filters arrive from dashboard drill-downs as query params, so a shared or
  // bookmarked link reproduces exactly the list the sender was looking at.
  const location = useLocation()
  const [pageState, dispatch] = useReducer(
    lifecyclePageReducer,
    location.search,
    lifecyclePageStateFromSearch,
  )
  const params = useMemo(() => lifecycleEventParams(pageState), [pageState])
  const metrics = useGetLifecycleMetricsQuery({ window_days: 30 })
  const events = useGetLifecycleEventsQuery(params)
  const readiness = useGetScheduleCoverageQuery()
  const [setEventDisposition, dispositionState] = useSetDispositionMutation()
  const mutationEventId = dispositionState.isLoading
    ? dispositionState.originalArgs?.id ?? null
    : null
  const initialFailedMutationRow = dispositionState.error
    ? events.currentData?.items.find((row) => row.id === dispositionState.originalArgs?.id)
    : undefined
  const [activeDispositionId, setActiveDispositionId] = useState<string | null>(mutationEventId)
  const [failedDispositionIdentity, setFailedDispositionIdentity] = useState<string | null>(
    initialFailedMutationRow ? verdictIdentity(initialFailedMutationRow) : null,
  )
  const dispositionController = useMemo(
    () => createDispositionController(setActiveDispositionId, setFailedDispositionIdentity),
    [setActiveDispositionId, setFailedDispositionIdentity],
  )
  const savingEventId = activeDispositionId ?? mutationEventId
  const dispositionBusy = savingEventId !== null || dispositionState.isLoading || events.isFetching
  const pageHandlers = createLifecyclePageHandlers(dispatch, {
    metrics: metrics.refetch,
    events: events.refetch,
    readiness: readiness.refetch,
  })

  if (metrics.error) {
    return <ErrorState detail={apiErrorMessage(metrics.error)} onRetry={metrics.refetch} />
  }
  if (events.error) {
    return <ErrorState detail={apiErrorMessage(events.error)} onRetry={events.refetch} />
  }
  if (metrics.isLoading || events.isLoading) {
    return <LoadingPanel label="Loading lifecycle events" />
  }
  if (!metrics.data) {
    return (
      <ErrorState
        title="Lifecycle metrics unavailable"
        detail="The metrics request completed without lifecycle data."
        onRetry={metrics.refetch}
      />
    )
  }
  if (events.isFetching && !events.currentData) {
    return <LoadingPanel label="Loading lifecycle events for current filters" />
  }

  const m = metrics.data
  const rows = events.currentData?.items ?? []
  const total = events.currentData?.total ?? 0
  const columns: Column<LifecycleEvent>[] = [
    {
      key: 'detected_at',
      header: 'Detected',
      render: (row) => formatDetectedAtUtc(row.detected_at),
    },
    {
      key: 'account_name',
      header: 'Account',
      render: (row) => (
        <span className="font-medium text-slate-900">
          <span className="block">{row.account_name}</span>
          {row.previous_account_name ? (
            <span className="block text-xs text-slate-500">
              (was {row.previous_account_name})
            </span>
          ) : null}
          <span className="block text-xs font-normal text-slate-500">
            {row.auth_source}
            {row.native_id ? ` · Native ID ${row.native_id}` : ''}
          </span>
        </span>
      ),
    },
    {
      key: 'asset',
      header: 'Asset at event',
      render: (row) => (
        <span>
          <span className="block font-medium text-slate-900">{row.asset_hostname_at_event}</span>
          {row.asset_ip_address_at_event ? (
            <span className="block text-xs text-slate-500">{row.asset_ip_address_at_event}</span>
          ) : null}
        </span>
      ),
    },
    { key: 'platform', header: 'Platform', render: (row) => row.platform },
    { key: 'event_type', header: 'Event', render: (row) => <Badge>{row.event_type}</Badge> },
    {
      key: 'classification',
      header: 'Classification',
      render: (row) => (
        <Badge tone={row.is_privileged_at_event ? 'red' : 'slate'}>
          {row.is_privileged_at_event ? 'PID' : 'Normal'}
        </Badge>
      ),
    },
    {
      key: 'risk',
      header: 'Risk',
      render: (row) => <Badge tone={RISK_TONE[row.risk_at_event]}>{row.risk_at_event}</Badge>,
    },
    {
      key: 'disposition',
      header: 'Disposition',
      render: (row) => row.disposition === 'pending'
        ? <Badge tone="amber">pending</Badge>
        : <span className="text-xs text-slate-600">{row.disposition}</span>,
    },
    {
      key: 'actions',
      header: 'Set verdict',
      render: (row) => can('lifecycle:dispose') && row.disposition === 'pending' ? (
        <div className="min-w-56">
          <fieldset disabled={dispositionBusy} className="min-w-0 border-0 p-0">
            <label className="block">
              <span className="sr-only">Set verdict for {verdictIdentity(row)}</span>
              <NativeSelect
                value=""
                placeholder="Choose a verdict"
                options={VERDICTS}
                onChange={(value) => {
                  void dispositionController.submit(
                    setEventDisposition,
                    { id: row.id, identity: verdictIdentity(row) },
                    value as HumanEventDisposition,
                  )
                }}
              />
            </label>
          </fieldset>
          {savingEventId === row.id ? (
            <span className="mt-1 block text-xs font-medium text-blue-700" role="status">
              Saving verdict for {row.account_name} on {row.asset_hostname_at_event}…
            </span>
          ) : null}
        </div>
      ) : <span className="text-xs text-slate-400">—</span>,
    },
  ]

  const coverageDetail = `Observed in completed scans; current coverage ${m.coverage.coverage_pct}% of ${m.coverage.assets_total} assets.`

  return (
    <PageFrame
      eyebrow="Governance"
      title="Account lifecycle"
      subtitle="Accounts first seen, disappeared, or renamed on OS and database targets. Detection is scan-delta, so timestamps are when ADPCT first observed the account, not when it was created."
    >
      <DetectionReadiness coverageQuery={readiness} />
      <CoverageNotice coverage={m.coverage} />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Pending PID reviews"
          value={m.totals.pending_privileged}
          detail={coverageDetail}
          tone={m.totals.pending_privileged > 0 ? 'red' : 'green'}
          to={lifecycleDeepLink({ disposition: 'pending', privilegedOnly: true })}
          drillLabel="Review unreviewed privileged accounts"
        />
        <MetricTile
          label="New privileged (30d)"
          value={m.totals.created_privileged}
          detail={coverageDetail}
          tone="amber"
          to={lifecycleDeepLink({ eventType: 'created', disposition: '', privilegedOnly: true })}
          drillLabel="View new privileged accounts"
        />
        <MetricTile
          label="New normal (30d)"
          value={m.totals.created_normal}
          detail={coverageDetail}
          tone="blue"
          to={lifecycleDeepLink({ eventType: 'created', disposition: '' })}
          drillLabel="View new accounts"
        />
        <MetricTile
          label="Disappeared / renamed"
          value={m.totals.disappeared + m.totals.renamed}
          detail={`${m.totals.disappeared} gone, ${m.totals.renamed} renamed. ${coverageDetail}`}
          tone="slate"
          to={lifecycleDeepLink({ eventType: 'disappeared', disposition: '' })}
          drillLabel="View disappeared accounts"
        />
      </div>

      <DataPanel
        title="Creations over time"
        detail={`Observed in completed scans over the last ${m.window_days} days — OS ${m.by_scope.os.created}, DB ${m.by_scope.db.created}. Current coverage is shown above.`}
      >
        <LifecycleChart points={m.timeseries} />
      </DataPanel>

      <DataPanel
        title="Events"
        detail={`${lifecyclePageLabel(pageState.offset, rows.length, total)}; observations are limited to completed scans and the current coverage shown above.`}
      >
        <div className="flex flex-wrap items-end gap-3 border-b border-slate-200 bg-slate-50/60 px-4 py-3">
          <label className="min-w-44 text-xs font-semibold text-slate-700">
            <span className="mb-1 block">Event type</span>
            <NativeSelect
              value={pageState.eventType}
              options={EVENT_TYPE_OPTIONS}
              onChange={pageHandlers.setEventType}
            />
          </label>
          <label className="min-w-44 text-xs font-semibold text-slate-700">
            <span className="mb-1 block">Target scope</span>
            <NativeSelect
              value={pageState.scope}
              options={SCOPE_OPTIONS}
              onChange={pageHandlers.setScope}
            />
          </label>
          <label className="min-w-52 text-xs font-semibold text-slate-700">
            <span className="mb-1 block">Disposition</span>
            <NativeSelect
              value={pageState.disposition}
              options={DISPOSITION_OPTIONS}
              onChange={pageHandlers.setDisposition}
            />
          </label>
          <label className="flex h-9 items-center gap-2 text-sm text-slate-700">
            <input
              type="checkbox"
              checked={pageState.privilegedOnly}
              onChange={(event) => pageHandlers.setPrivilegedOnly(event.target.checked)}
            />
            Privileged only
          </label>
          <ActionButton onClick={pageHandlers.refresh}>Refresh</ActionButton>
        </div>
        {dispositionState.error ? (
          <div className="px-4 pt-3">
            <ErrorState
              title="Could not set verdict"
              detail={`${failedDispositionIdentity ? `Verdict for ${failedDispositionIdentity} failed. ` : ''}${apiErrorMessage(dispositionState.error)}`}
            />
          </div>
        ) : null}
        <DataTable
          columns={columns}
          rows={rows}
          getRowKey={(row) => row.id}
          empty="No lifecycle events match these filters."
          minWidth={1260}
        />
        <div className="flex items-center justify-between gap-3 border-t border-slate-200 px-4 py-3">
          <ActionButton
            disabled={pageState.offset === 0}
            onClick={pageHandlers.previousPage}
          >
            Previous
          </ActionButton>
          <span className="text-xs text-slate-600">
            {lifecyclePageLabel(pageState.offset, rows.length, total)}
          </span>
          <ActionButton
            disabled={pageState.offset + LIFECYCLE_PAGE_LIMIT >= total}
            onClick={() => pageHandlers.nextPage(total)}
          >
            Next
          </ActionButton>
        </div>
      </DataPanel>
    </PageFrame>
  )
}

function verdictIdentity(row: LifecycleEvent): string {
  const ip = row.asset_ip_address_at_event ? ` (${row.asset_ip_address_at_event})` : ''
  return `${row.account_name} on ${row.asset_hostname_at_event}${ip}`
}

function formatDetectedAtUtc(value: string): string {
  const instant = new Date(value)
  if (Number.isNaN(instant.valueOf())) return `${value} (invalid timestamp)`
  return instant.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC')
}
