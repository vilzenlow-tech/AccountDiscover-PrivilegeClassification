import type { ReportRun, ReportSchedule } from '../../api/reportTypes'
import {
  ActionButton,
  Badge,
  DataPanel,
  EmptyState,
  ErrorState,
} from '../../components/ui'
import {
  REPORT_RUN_PAGE_LIMIT,
  coverageSummary,
  deliveryPresentation,
  formatGmt8,
  generationPresentation,
  reportRunsPageLabel,
} from './reportSchedulesModel'

export default function ReportRunHistory({
  schedule,
  runs,
  total,
  offset,
  loading,
  refreshing,
  errorDetail,
  busy,
  onRefresh,
  onPrevious,
  onNext,
  onDownload,
}: {
  schedule: ReportSchedule | null
  runs: ReportRun[] | null
  total: number
  offset: number
  loading: boolean
  refreshing: boolean
  errorDetail: string | null
  busy: boolean
  onRefresh: () => void
  onPrevious: () => void
  onNext: () => void
  onDownload: (run: ReportRun) => void
}) {
  if (!schedule) {
    return (
      <DataPanel title="Run history" detail="Select a schedule to inspect its immutable evidence runs.">
        <EmptyState
          title="No schedule selected."
          detail="Choose View history from a schedule row."
        />
      </DataPanel>
    )
  }
  const paginationUnavailable = Boolean(errorDetail || loading || refreshing)
  return (
    <DataPanel
      title={`Run history — ${schedule.name}`}
      detail="Generation and delivery are tracked separately; a delivery failure does not invalidate a generated artifact."
    >
      <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50/60 px-4 py-3">
        <span className="text-xs text-slate-600">All timestamps are shown in GMT+8.</span>
        <ActionButton disabled={busy || loading || refreshing} onClick={onRefresh}>Refresh run history</ActionButton>
      </div>
      {errorDetail ? (
        <div className="p-4"><ErrorState detail={errorDetail} onRetry={onRefresh} /></div>
      ) : refreshing ? (
        <div className="p-6 text-sm text-slate-600" role="status">
          Refreshing run history for {schedule.name}…
        </div>
      ) : loading ? (
        <div className="p-6 text-sm text-slate-600" role="status">
          Loading runs for {schedule.name}…
        </div>
      ) : runs?.length ? (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[1120px] text-left">
            <thead className="bg-slate-50 text-[11px] uppercase tracking-[0.08em] text-slate-500">
              <tr>
                {['Started', 'Evidence window', 'Generation', 'Delivery', 'Rows', 'Coverage', 'Artifact']
                  .map((header) => (
                    <th key={header} className="border-b border-slate-200 px-4 py-3 font-semibold">
                      {header}
                    </th>
                  ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {runs.map((run) => {
                const generation = generationPresentation(run.status)
                const delivery = deliveryPresentation(run.delivery_status)
                const downloadable = run.status === 'success' && Boolean(run.artifact_filename)
                return (
                  <tr key={run.id} className="bg-white text-sm">
                    <td className="px-4 py-3 align-top text-slate-700">
                      {formatGmt8(run.started_at, 'Not started')}
                    </td>
                    <td className="px-4 py-3 align-top text-xs text-slate-700">
                      <span className="block">{formatGmt8(run.window_start)}</span>
                      <span className="block">through {formatGmt8(run.window_end)}</span>
                    </td>
                    <td className="px-4 py-3 align-top">
                      <Badge tone={generation.tone}>{generation.label}</Badge>
                      {run.error_detail ? (
                        <p className="mt-2 max-w-64 text-xs text-red-700">Generation: {run.error_detail}</p>
                      ) : null}
                    </td>
                    <td className="px-4 py-3 align-top">
                      <Badge tone={delivery.tone}>{delivery.label}</Badge>
                      {run.delivery_error ? (
                        <p className="mt-2 max-w-64 text-xs text-red-700">Delivery: {run.delivery_error}</p>
                      ) : null}
                    </td>
                    <td className="px-4 py-3 align-top text-slate-700">{run.row_count ?? '—'}</td>
                    <td className="px-4 py-3 align-top text-xs text-slate-700">
                      {coverageSummary(run.coverage_snapshot)}
                    </td>
                    <td className="px-4 py-3 align-top">
                      {downloadable ? (
                        <ActionButton disabled={busy} onClick={() => onDownload(run)}>
                          Download {run.artifact_filename}
                        </ActionButton>
                      ) : <span className="text-xs text-slate-400">Not available</span>}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      ) : !errorDetail ? (
        <EmptyState title="No report runs yet." detail="Run the schedule now or wait for its next GMT+8 cadence." />
      ) : null}
      <div className="flex items-center justify-between gap-3 border-t border-slate-200 px-4 py-3">
        <ActionButton
          disabled={busy || paginationUnavailable || offset === 0}
          onClick={onPrevious}
        >
          Previous runs
        </ActionButton>
        <span className="text-xs text-slate-600">
          {paginationUnavailable
            ? 'Run pagination unavailable.'
            : reportRunsPageLabel(offset, runs?.length ?? 0, total)}
        </span>
        <ActionButton
          disabled={busy || paginationUnavailable || offset + REPORT_RUN_PAGE_LIMIT >= total}
          onClick={onNext}
        >
          Next runs
        </ActionButton>
      </div>
    </DataPanel>
  )
}
