import type { MutableRefObject, RefObject } from 'react'

import type { ReportSchedule } from '../../api/reportTypes'
import { ActionButton, Badge, EmptyState } from '../../components/ui'
import { cadenceLabel, formatGmt8 } from './reportSchedulesModel'

export default function ReportSchedulesTable({
  rows,
  selectedId,
  confirmingDeleteId,
  canManage,
  canAdmin,
  busy,
  dialogRef,
  triggerRegions,
  onSelect,
  onRun,
  onToggle,
  onRequestDelete,
  onCancelDelete,
  onConfirmDelete,
}: {
  rows: ReportSchedule[]
  selectedId: string | null
  confirmingDeleteId: string | null
  canManage: boolean
  canAdmin: boolean
  busy: boolean
  dialogRef: RefObject<HTMLDivElement | null>
  triggerRegions: MutableRefObject<Map<string, HTMLSpanElement>>
  onSelect: (row: ReportSchedule) => void
  onRun: (row: ReportSchedule) => void
  onToggle: (row: ReportSchedule) => void
  onRequestDelete: (row: ReportSchedule) => void
  onCancelDelete: (row: ReportSchedule) => void
  onConfirmDelete: (row: ReportSchedule) => void
}) {
  if (!rows.length) {
    return (
      <EmptyState
        title="No report schedules yet."
        detail="Create a schedule to generate recurring account-lifecycle evidence."
      />
    )
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[1180px] text-left">
        <thead className="bg-slate-50 text-[11px] uppercase tracking-[0.08em] text-slate-500">
          <tr>
            {['Schedule', 'Cron (GMT+8)', 'Format', 'Status', 'Next run', 'Covered through', 'Actions']
              .map((header) => (
                <th key={header} className="border-b border-slate-200 px-4 py-3 font-semibold">
                  {header}
                </th>
              ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {rows.map((row) => (
            <tr key={row.id} className={selectedId === row.id ? 'bg-blue-50/60' : 'bg-white'}>
              <td className="px-4 py-3 align-top text-sm">
                <span className="block font-semibold text-slate-950">{row.name}</span>
                <span className="mt-1 block text-xs text-slate-500">
                  {row.parameters.only_privileged ? 'Privileged creations' : 'All creations'}
                </span>
              </td>
              <td className="px-4 py-3 align-top text-sm text-slate-700">
                <span className="block">{cadenceLabel(row.cron)}</span>
                <code className="mt-1 block text-xs text-slate-500">{row.cron}</code>
              </td>
              <td className="px-4 py-3 align-top text-sm text-slate-700">{row.format.toUpperCase()}</td>
              <td className="px-4 py-3 align-top">
                <Badge tone={row.enabled ? 'green' : 'slate'}>
                  {row.enabled ? 'Enabled' : 'Disabled'}
                </Badge>
              </td>
              <td className="px-4 py-3 align-top text-sm text-slate-700">
                {formatGmt8(row.next_run_at, 'Not scheduled')}
              </td>
              <td className="px-4 py-3 align-top text-sm text-slate-700">
                {formatGmt8(row.last_success_at, 'Never run')}
              </td>
              <td className="px-4 py-3 align-top">
                {confirmingDeleteId === row.id ? (
                  <div
                    ref={dialogRef}
                    role="alertdialog"
                    aria-modal="false"
                    aria-labelledby={`delete-report-${row.id}-title`}
                    aria-describedby={`delete-report-${row.id}-description`}
                    className="min-w-72 space-y-2 rounded-md border border-red-200 bg-red-50 p-3"
                  >
                    <p id={`delete-report-${row.id}-title`} className="text-xs font-semibold text-red-800">
                      Delete {row.name}?
                    </p>
                    <p id={`delete-report-${row.id}-description`} className="text-xs text-red-700">
                      Deleting this schedule stops future runs. The database retains prior run and artifact records, but this page cannot browse them after deletion. Download needed artifacts first.
                    </p>
                    <div className="flex gap-2">
                      <ActionButton
                        variant="destructive"
                        disabled={busy}
                        onClick={() => onConfirmDelete(row)}
                      >
                        Confirm delete {row.name}
                      </ActionButton>
                      <ActionButton disabled={busy} onClick={() => onCancelDelete(row)}>
                        Cancel
                      </ActionButton>
                    </div>
                  </div>
                ) : (
                  <div className="flex min-w-64 flex-wrap gap-2">
                    <ActionButton disabled={busy} onClick={() => onSelect(row)}>
                      View history for {row.name}
                    </ActionButton>
                    {canManage ? (
                      <ActionButton disabled={busy} onClick={() => onRun(row)}>
                        Run {row.name} now
                      </ActionButton>
                    ) : null}
                    {canAdmin ? (
                      <>
                        <ActionButton disabled={busy} onClick={() => onToggle(row)}>
                          {row.enabled ? 'Disable' : 'Enable'} {row.name}
                        </ActionButton>
                        <span
                          ref={(node) => {
                            if (node) triggerRegions.current.set(row.id, node)
                            else triggerRegions.current.delete(row.id)
                          }}
                        >
                          <ActionButton disabled={busy} onClick={() => onRequestDelete(row)}>
                            Delete {row.name}
                          </ActionButton>
                        </span>
                      </>
                    ) : null}
                  </div>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
