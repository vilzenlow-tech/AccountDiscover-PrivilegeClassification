import { useLayoutEffect, useRef } from 'react'

import type { ReportNotification } from '../../api/reportTypes'
import {
  ActionButton,
  DataPanel,
  EmptyState,
  ErrorState,
} from '../../components/ui'
import { formatGmt8 } from './reportSchedulesModel'

export default function ReportNotificationsPanel({
  notifications,
  loading,
  refreshing,
  errorDetail,
  busy,
  onRetry,
  onDownload,
}: {
  notifications: ReportNotification[] | null
  loading: boolean
  refreshing: boolean
  errorDetail: string | null
  busy: boolean
  onRetry: () => void
  onDownload: (runId: string, filename: string) => void
}) {
  const stateTargetRef = useRef<HTMLDivElement>(null)
  const focusWasInsideRef = useRef(false)

  useLayoutEffect(() => {
    if ((refreshing || errorDetail) && focusWasInsideRef.current) {
      stateTargetRef.current?.focus()
    }
  }, [errorDetail, refreshing])

  let content
  if (errorDetail) {
    content = <div className="p-4"><ErrorState detail={errorDetail} onRetry={onRetry} /></div>
  } else if (refreshing) {
    content = <div className="p-6 text-sm text-slate-600" role="status">Refreshing report notifications…</div>
  } else if (loading) {
    content = <div className="p-6 text-sm text-slate-600" role="status">Loading report notifications…</div>
  } else if (!notifications?.length) {
    content = (
      <EmptyState
        title="No report notifications yet."
        detail="Completed report artifacts will appear here."
      />
    )
  } else {
    content = (
      <ul className="divide-y divide-slate-100">
        {notifications.map((notification) => {
          const filename = notification.filename ?? 'report'
          return (
            <li key={notification.id} className="flex flex-col gap-3 px-4 py-3 lg:flex-row lg:items-center lg:justify-between">
              <div className="min-w-0">
                <p className="text-sm font-semibold text-slate-950">{notification.title}</p>
                {notification.body ? <p className="mt-1 text-sm text-slate-600">{notification.body}</p> : null}
                <p className="mt-1 text-xs text-slate-500">{formatGmt8(notification.created_at)}</p>
              </div>
              {notification.report_run_id ? (
                <ActionButton
                  disabled={busy}
                  onClick={() => onDownload(notification.report_run_id!, filename)}
                >
                  Download {filename}
                </ActionButton>
              ) : null}
            </li>
          )
        })}
      </ul>
    )
  }
  const stateRole = errorDetail ? 'alert' : (refreshing || loading ? 'status' : undefined)
  return (
    <div
      onFocusCapture={() => { focusWasInsideRef.current = true }}
      onBlurCapture={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
          focusWasInsideRef.current = false
        }
      }}
    >
      <DataPanel
        title="Recent report notifications"
        detail="Latest report-ready events, checked every 30 seconds."
      >
        <div
          ref={stateTargetRef}
          role={stateRole}
          aria-live={errorDetail ? 'assertive' : (stateRole ? 'polite' : undefined)}
          aria-atomic={stateRole ? true : undefined}
          tabIndex={-1}
          className="outline-none focus:ring-2 focus:ring-blue-300"
        >
          {content}
        </div>
      </DataPanel>
    </div>
  )
}
