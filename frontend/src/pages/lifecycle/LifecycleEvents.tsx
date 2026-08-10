import { useMemo, useState } from 'react'

import {
  useGetLifecycleEventsQuery,
  useGetLifecycleMetricsQuery,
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
import LifecycleChart from './LifecycleChart'
import { lifecycleEventParams, submitDisposition } from './lifecycleEventsModel'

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
  const [eventType, setEventType] = useState('')
  const [scope, setScope] = useState('')
  const [disposition, setDisposition] = useState('pending')
  const [privilegedOnly, setPrivilegedOnly] = useState(false)

  const params = useMemo(
    () => lifecycleEventParams({ eventType, scope, disposition, privilegedOnly }),
    [eventType, scope, disposition, privilegedOnly],
  )
  const metrics = useGetLifecycleMetricsQuery({ window_days: 30 })
  const events = useGetLifecycleEventsQuery(params)
  const [setEventDisposition, dispositionState] = useSetDispositionMutation()

  if (metrics.isLoading || events.isLoading) {
    return <LoadingPanel label="Loading lifecycle events" />
  }
  if (metrics.error) {
    return <ErrorState detail={apiErrorMessage(metrics.error)} onRetry={metrics.refetch} />
  }
  if (events.error) {
    return <ErrorState detail={apiErrorMessage(events.error)} onRetry={events.refetch} />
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

  const m = metrics.data
  const rows = events.data?.items ?? []
  const total = events.data?.total ?? 0
  const columns: Column<LifecycleEvent>[] = [
    {
      key: 'detected_at',
      header: 'First seen',
      render: (row) => new Date(row.detected_at).toLocaleString(),
    },
    {
      key: 'account_name',
      header: 'Account',
      render: (row) => (
        <span className="font-medium text-slate-900">
          {row.account_name}
          {row.previous_account_name ? (
            <span className="ml-1 text-xs text-slate-500">
              (was {row.previous_account_name})
            </span>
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
        <label className="block min-w-48">
          <span className="sr-only">Set verdict for {row.account_name}</span>
          <NativeSelect
            value=""
            placeholder="Choose a verdict"
            options={VERDICTS}
            onChange={(value) => {
              void submitDisposition(
                setEventDisposition,
                row.id,
                value as HumanEventDisposition,
              )
            }}
          />
        </label>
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
      <CoverageNotice coverage={m.coverage} />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile
          label="Pending PID reviews"
          value={m.totals.pending_privileged}
          detail={coverageDetail}
          tone={m.totals.pending_privileged > 0 ? 'red' : 'green'}
        />
        <MetricTile
          label="New privileged (30d)"
          value={m.totals.created_privileged}
          detail={coverageDetail}
          tone="amber"
        />
        <MetricTile
          label="New normal (30d)"
          value={m.totals.created_normal}
          detail={coverageDetail}
          tone="blue"
        />
        <MetricTile
          label="Disappeared / renamed"
          value={m.totals.disappeared + m.totals.renamed}
          detail={`${m.totals.disappeared} gone, ${m.totals.renamed} renamed. ${coverageDetail}`}
          tone="slate"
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
        detail={`Showing ${rows.length} of ${total} matching events; observations are limited to completed scans and the current coverage shown above.`}
      >
        <div className="flex flex-wrap items-end gap-3 border-b border-slate-200 bg-slate-50/60 px-4 py-3">
          <label className="min-w-44 text-xs font-semibold text-slate-700">
            <span className="mb-1 block">Event type</span>
            <NativeSelect value={eventType} options={EVENT_TYPE_OPTIONS} onChange={setEventType} />
          </label>
          <label className="min-w-44 text-xs font-semibold text-slate-700">
            <span className="mb-1 block">Target scope</span>
            <NativeSelect value={scope} options={SCOPE_OPTIONS} onChange={setScope} />
          </label>
          <label className="min-w-52 text-xs font-semibold text-slate-700">
            <span className="mb-1 block">Disposition</span>
            <NativeSelect
              value={disposition}
              options={DISPOSITION_OPTIONS}
              onChange={setDisposition}
            />
          </label>
          <label className="flex h-9 items-center gap-2 text-sm text-slate-700">
            <input
              type="checkbox"
              checked={privilegedOnly}
              onChange={(event) => setPrivilegedOnly(event.target.checked)}
            />
            Privileged only
          </label>
          <ActionButton onClick={() => events.refetch()}>Refresh</ActionButton>
        </div>
        {dispositionState.error ? (
          <div className="px-4 pt-3">
            <ErrorState
              title="Could not set verdict"
              detail={apiErrorMessage(dispositionState.error)}
            />
          </div>
        ) : null}
        <DataTable
          columns={columns}
          rows={rows}
          getRowKey={(row) => row.id}
          empty="No lifecycle events match these filters."
          minWidth={1080}
        />
      </DataPanel>
    </PageFrame>
  )
}
