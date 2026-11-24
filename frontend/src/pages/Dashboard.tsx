import { useNavigate } from 'react-router-dom'
import {
  useGetConnectorAgentsQuery,
  useGetConnectorsQuery,
  useGetDashboardMetricsQuery,
  useGetLifecycleMetricsQuery,
  useGetScansQuery,
} from '../api/apiSlice'
import type { Connector, ConnectorAgent, ScanJob } from '../api/types'
import {
  Badge, DataPanel, DataTable, ErrorState, LoadingPanel, MetricTile, PageFrame, StatusBadge,
  UnavailableState, apiErrorMessage, cx, type Column,
} from '../components/ui'
import { lifecycleDeepLink } from './lifecycle/lifecycleDeepLink'
import { scanProgress } from './scans/ScansList'

const num = (n: number) => n.toLocaleString('en-US')
function fmt(ts: string | null) {
  return ts ? new Date(ts).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }) : '—'
}
function sentence(value: string) {
  const text = value.replace(/_/g, ' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}
function connectorHealthTone(status: string) {
  if (status === 'online' || status === 'active') return 'green'
  if (status === 'approved' || status === 'stale' || status === 'pending') return 'amber'
  if (status === 'offline' || status === 'disabled' || status === 'revoked' || status === 'error' || status === 'inactive') return 'red'
  return 'slate'
}

const PLATFORM_LABELS: Record<string, string> = {
  rhel: 'RHEL', solaris: 'Solaris', aix: 'AIX', hpux: 'HP-UX', windows: 'Windows', mysql: 'MySQL', mssql: 'MS SQL Server',
  mongodb: 'MongoDB', oracle_db: 'Oracle', postgresql: 'PostgreSQL', redis_db: 'Redis',
}

// Severity groups for the exposure ledger, most severe first. `rule` is the margin mark.
type Group = { key: string; label: string; segment: string; rule: string }
const GROUPS: Group[] = [
  { key: 'critical', label: 'Critical control', segment: 'bg-red-600', rule: 'rule-critical' },
  { key: 'elevated', label: 'Elevated review', segment: 'bg-amber-500', rule: 'rule-elevated' },
  { key: 'evidence', label: 'Needs evidence', segment: 'bg-amber-300', rule: 'rule-elevated' },
  { key: 'sensitive', label: 'Sensitive', segment: 'bg-slate-500', rule: '' },
  { key: 'standard', label: 'Standard', segment: 'bg-slate-200', rule: '' },
  { key: 'unmapped', label: 'Unmapped', segment: 'bg-slate-300', rule: '' },
]

const CLASSES: Record<string, { group: string; label: string; note: string }> = {
  full_admin: { group: 'critical', label: 'Full admin', note: 'Root, sysadmin, or unrestricted admin authority' },
  admin_equivalent: { group: 'critical', label: 'Admin equivalent', note: 'Can become or act as administrator' },
  dormant_privileged: { group: 'critical', label: 'Dormant privileged', note: 'Privileged identity with stale activity' },
  operator_high_impact: { group: 'elevated', label: 'High-impact operator', note: 'Operational authority with material blast radius' },
  delegated_admin: { group: 'elevated', label: 'Delegated admin', note: 'Scoped administration or delegated control' },
  privileged_service: { group: 'elevated', label: 'Privileged service', note: 'Service identity with privileged access' },
  unknown_review_required: { group: 'evidence', label: 'Review required', note: 'Insufficient evidence to classify confidently' },
  sensitive_non_admin: { group: 'sensitive', label: 'Sensitive non-admin', note: 'Non-admin but business or data sensitive' },
  non_privileged: { group: 'standard', label: 'Non-privileged', note: 'No elevated privilege detected' },
}

function classInfo(classification: string) {
  return CLASSES[classification] ?? { group: 'unmapped', label: sentence(classification), note: 'Classification requires review' }
}

export default function Dashboard() {
  const navigate = useNavigate()
  const { data, isLoading, isError, error, refetch } = useGetDashboardMetricsQuery()
  const lifecycle = useGetLifecycleMetricsQuery(
    { window_days: 30 },
    { refetchOnMountOrArgChange: true },
  )
  const scansQ = useGetScansQuery({ limit: 8 })
  const connectorsQ = useGetConnectorsQuery()
  const agentsQ = useGetConnectorAgentsQuery()

  const frame = { eyebrow: 'Operations', title: 'Privilege overview' }
  if (isLoading) return <PageFrame {...frame} subtitle="Accounts and privilege classes from the latest discovery scans"><LoadingPanel label="Loading metrics…" /></PageFrame>
  if (isError || !data) return <PageFrame {...frame} subtitle="Accounts and privilege classes from the latest discovery scans"><ErrorState detail={apiErrorMessage(error)} onRetry={refetch} /></PageFrame>

  const platformRows = Object.entries(data.by_platform)
    .map(([platform, count]) => ({ platform, label: PLATFORM_LABELS[platform] ?? sentence(platform), count }))
    .sort((a, b) => b.count - a.count)
  const platformMax = Math.max(1, ...platformRows.map((r) => r.count))

  const classRows = Object.entries(data.by_classification).map(([classification, count]) => ({ classification, count, ...classInfo(classification) }))
  const classTotal = classRows.reduce((sum, r) => sum + r.count, 0)
  const ledger = GROUPS
    .map((group) => {
      const rows = classRows.filter((r) => r.group === group.key).sort((a, b) => b.count - a.count)
      return { ...group, rows, total: rows.reduce((sum, r) => sum + r.count, 0) }
    })
    .filter((group) => group.rows.length)
  const share = (n: number) => (classTotal ? `${((n / classTotal) * 100).toFixed(1)}%` : '—')
  const privilegedShare = data.total_accounts ? ((data.privileged_accounts / data.total_accounts) * 100).toFixed(1) : '0.0'

  const failedScans = (scansQ.data?.items ?? []).filter((s) => s.status === 'failed' || s.status === 'partial_success').length
  const connectors = connectorsQ.data?.items ?? []
  const agents = agentsQ.data?.items ?? []
  const activeConnectors = connectors.filter((connector) => connector.is_active).length
  const onlineAgents = agents.filter((agent) => agent.status === 'online').length
  const unhealthyAgents = agents.filter((agent) => ['offline', 'stale', 'error', 'disabled', 'revoked'].includes(agent.status)).length

  const scanCols: Column<ScanJob>[] = [
    { key: 'name', header: 'Scan', render: (s) => <span className="font-medium text-slate-900">{s.name || s.scope_description || s.id.slice(0, 8)}</span> },
    { key: 'status', header: 'Status', render: (s) => <StatusBadge value={s.status} /> },
    { key: 'progress', header: 'Progress', className: 'text-right', render: (s) => <span className="font-mono text-xs text-slate-600">{scanProgress(s)}%</span> },
    { key: 'created', header: 'Created', className: 'whitespace-nowrap text-right', render: (s) => <span className="font-mono text-xs text-slate-500">{fmt(s.created_at)}</span> },
  ]
  const connectorCols: Column<Connector | ConnectorAgent>[] = [
    { key: 'name', header: 'Connector', render: (row) => <span className="font-medium text-slate-900">{row.name}</span> },
    { key: 'type', header: 'Type', render: (row) => <span className="font-mono text-xs text-slate-600">{'kind' in row ? row.kind : row.os_platform ?? 'agent'}</span> },
    { key: 'status', header: 'Status', render: (row) => {
      const status = 'is_active' in row ? row.is_active ? 'active' : 'inactive' : row.status
      return <Badge tone={connectorHealthTone(status)}>{sentence(status)}</Badge>
    } },
    { key: 'heartbeat', header: 'Last heartbeat', className: 'whitespace-nowrap text-right', render: (row) => 'last_heartbeat_at' in row ? <span className="font-mono text-xs text-slate-500">{fmt(row.last_heartbeat_at)}</span> : <span className="text-xs text-slate-400">Direct connector</span> },
  ]
  const connectorRows: Array<Connector | ConnectorAgent> = [...agents, ...connectors].slice(0, 8)
  const lifecycleCoverage = lifecycle.data?.coverage
  const lifecycleFailed = Boolean(lifecycle.isError || lifecycle.error)
  const lifecycleLoading = !lifecycleFailed && Boolean(lifecycle.isLoading)
  const lifecycleRefreshing = !lifecycleFailed && !lifecycleLoading && Boolean(lifecycle.isFetching)
  const lifecycleMissingCoverage = !lifecycleFailed && !lifecycleLoading && !lifecycleRefreshing
    && Boolean(!lifecycle.data || !lifecycleCoverage)
  const lifecycleEmptyEstate = !lifecycleFailed && !lifecycleLoading && !lifecycleRefreshing
    && !lifecycleMissingCoverage && lifecycleCoverage!.assets_total === 0
  const lifecycleReady = !lifecycleFailed && !lifecycleLoading && !lifecycleRefreshing
    && !lifecycleMissingCoverage && !lifecycleEmptyEstate
  const lifecycleUnavailableDetail = lifecycleFailed
    ? `Lifecycle metrics unavailable · ${lifecycle.error ? apiErrorMessage(lifecycle.error) : 'Current refresh failed.'}`
    : lifecycleLoading
      ? 'Lifecycle metrics and current freshness are loading.'
      : lifecycleRefreshing
        ? 'Lifecycle metrics are refreshing; values are withheld until current freshness is confirmed.'
        : lifecycleEmptyEstate
          ? 'No eligible assets are available for current freshness assessment.'
          : 'Lifecycle metrics unavailable · current freshness was not returned.'
  const freshnessDetail = lifecycleReady
    ? `Current freshness ${lifecycleCoverage!.coverage_pct}% · ${lifecycleCoverage!.assets_stale} assets stale`
    : lifecycleUnavailableDetail
  const lifecycleUnavailableTone = lifecycleFailed ? 'red' : 'amber'
  const coverageIsFullyFresh = lifecycleReady
    && lifecycleCoverage!.coverage_pct === 100
    && lifecycleCoverage!.assets_stale === 0
    && lifecycleCoverage!.assets_never_scanned === 0
    && lifecycleCoverage!.assets_in_sla === lifecycleCoverage!.assets_total
  const pendingTone = !lifecycleReady
    ? lifecycleUnavailableTone
    : lifecycle.data!.totals.pending_privileged > 0
      ? 'red'
      : coverageIsFullyFresh
        ? 'green'
        : 'amber'

  return (
    <PageFrame
      {...frame}
      subtitle={`${num(data.total_assets)} onboarded assets · ${num(data.total_accounts)} discovered accounts · last scan ${fmt(data.last_scan_at)}`}
    >
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <MetricTile label="Privileged accounts" value={data.privileged_accounts} detail="Admin, root or high-impact" />
        <MetricTile label="Dormant privileged" value={data.dormant_privileged} detail="Privileged and inactive" tone={data.dormant_privileged ? 'red' : 'slate'} />
        <MetricTile label="Shared privileged" value={data.shared_privileged} detail="Shared admin identities" tone={data.shared_privileged ? 'amber' : 'slate'} />
        <MetricTile label="Newly privileged" value={data.newly_privileged_last_7d} detail="Escalations in the last 7 days" />
        <MetricTile label="Needs review" value={data.unknown_review_required} detail="Insufficient evidence to classify" tone={data.unknown_review_required ? 'amber' : 'slate'} />
        <MetricTile label="Failed or partial scans" value={failedScans} detail="In the last 8 scans" tone={failedScans ? 'red' : 'slate'} />
        <MetricTile
          label="Pending PID reviews"
          value={lifecycleReady ? lifecycle.data!.totals.pending_privileged : '—'}
          detail={freshnessDetail}
          tone={pendingTone}
          to={lifecycleDeepLink({ disposition: 'pending', privilegedOnly: true })}
          drillLabel="Review unreviewed privileged accounts"
        />
        <MetricTile
          label="New accounts (30d)"
          value={lifecycleReady ? lifecycle.data!.totals.created : '—'}
          detail={lifecycleReady
            ? `${lifecycle.data!.totals.created_privileged} privileged · ${lifecycle.data!.totals.created_normal} normal · ${freshnessDetail.toLocaleLowerCase()}`
            : lifecycleUnavailableDetail}
          tone={lifecycleReady ? 'blue' : lifecycleUnavailableTone}
          to={lifecycleDeepLink({ eventType: 'created', disposition: '' })}
          drillLabel="View newly discovered accounts"
        />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="xl:col-span-2">
          <DataPanel title="Privilege exposure" detail="Discovered accounts by winning classification, most severe first">
            {classRows.length === 0 ? (
              <div className="p-4"><UnavailableState title="No classifications yet" detail="Run a discovery scan to populate privilege classification." /></div>
            ) : (
              <div className="p-5">
                <div className="flex items-baseline gap-3">
                  <span className="text-[2rem] font-medium leading-none tabular-nums text-slate-950">{privilegedShare}%</span>
                  <span className="text-sm text-slate-600">of accounts hold privilege · {num(data.privileged_accounts)} of {num(data.total_accounts)}</span>
                </div>
                <div className="mt-5 flex h-3 w-full gap-[2px] overflow-hidden rounded" role="img" aria-label="Share of accounts by privilege group">
                  {ledger.map((group) => (
                    <div key={group.key} className={cx('h-full min-w-[3px] basis-0', group.segment)} style={{ flexGrow: group.total }} title={`${group.label}: ${num(group.total)}`} />
                  ))}
                </div>
                <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1">
                  {ledger.map((group) => (
                    <span key={group.key} className="inline-flex items-center gap-2 text-xs text-slate-600">
                      <span className={cx('h-2 w-2 rounded-sm', group.segment)} />
                      {group.label}
                      <span className="font-mono text-slate-500">{num(group.total)}</span>
                    </span>
                  ))}
                </div>

                <div className="mt-6 divide-y divide-slate-100 border-t border-slate-200">
                  {ledger.map((group) => group.rows.map((row) => (
                    <div key={row.classification} className={cx('grid grid-cols-[minmax(0,1fr)_auto_4.5rem] items-center gap-4 py-2.5 pl-4 pr-1', group.rule)}>
                      <div className="min-w-0">
                        <div className="text-sm text-slate-950">{row.label}</div>
                        <div className="truncate text-xs text-slate-500">{row.note}</div>
                      </div>
                      <div className="text-right font-mono text-sm tabular-nums text-slate-950">{num(row.count)}</div>
                      <div className="text-right font-mono text-xs tabular-nums text-slate-500">{share(row.count)}</div>
                    </div>
                  )))}
                </div>
              </div>
            )}
          </DataPanel>
        </div>

        <div className="xl:self-start">
        <DataPanel title="Coverage by platform" detail="Discovered accounts per platform">
          {platformRows.length === 0 ? (
            <div className="p-4"><UnavailableState title="No accounts discovered yet" detail="Run a discovery scan to populate platform coverage." /></div>
          ) : (
            <ol className="space-y-1 p-3">
              {platformRows.map((row) => (
                <li key={row.platform} className="grid grid-cols-[7.5rem_minmax(0,1fr)_3.5rem] items-center gap-3 rounded-lg px-2 py-2">
                  <span className="truncate text-sm text-slate-900">{row.label}</span>
                  <span className="h-1.5 rounded-full bg-slate-100">
                    <span className="block h-full rounded-full bg-slate-400" style={{ width: `${(row.count / platformMax) * 100}%` }} />
                  </span>
                  <span className="text-right font-mono text-sm tabular-nums text-slate-700">{num(row.count)}</span>
                </li>
              ))}
            </ol>
          )}
        </DataPanel>
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <DataPanel title="Recent scans" detail="Latest discovery activity">
          {scansQ.isLoading ? <div className="p-4"><LoadingPanel /></div> : (
            <DataTable columns={scanCols} rows={scansQ.data?.items ?? []} getRowKey={(s) => s.id} onRowClick={(s) => navigate(`/scans/${s.id}`)} empty="No scans yet." minWidth={420} />
          )}
        </DataPanel>
        <DataPanel title="Connector health" detail="Direct connectors and remote agents">
          {connectorsQ.isLoading || agentsQ.isLoading ? <div className="p-4"><LoadingPanel label="Loading connector health…" /></div> : connectorsQ.isError || agentsQ.isError ? (
            <div className="p-4"><ErrorState detail={apiErrorMessage(connectorsQ.error ?? agentsQ.error)} onRetry={() => { connectorsQ.refetch(); agentsQ.refetch() }} /></div>
          ) : connectorRows.length === 0 ? (
            <div className="p-4"><UnavailableState title="No connectors configured" detail="Create direct connectors or enroll connector agents to show health here." /></div>
          ) : (
            <div>
              <dl className="grid grid-cols-3 divide-x divide-slate-200 border-b border-slate-200">
                <HealthFigure label="Direct connectors active" value={`${activeConnectors}/${connectors.length}`} />
                <HealthFigure label="Agents online" value={`${onlineAgents}/${agents.length}`} />
                <HealthFigure label="Agents needing attention" value={String(unhealthyAgents)} alert={unhealthyAgents > 0} />
              </dl>
              <DataTable columns={connectorCols} rows={connectorRows} getRowKey={(row) => row.id} onRowClick={(row) => navigate('kind' in row ? '/connectors' : `/connectors/agents/${row.id}`)} empty="No connectors configured." minWidth={520} />
            </div>
          )}
        </DataPanel>
      </div>
    </PageFrame>
  )
}

function HealthFigure({ label, value, alert }: { label: string; value: string; alert?: boolean }) {
  return (
    <div className="px-4 py-3">
      <dt className="flex items-center gap-2 text-xs text-slate-500">
        {alert ? <span className="h-1.5 w-1.5 rounded-full bg-red-600" /> : null}
        {label}
      </dt>
      <dd className="mt-1 font-mono text-lg tabular-nums text-slate-950">{value}</dd>
    </div>
  )
}
