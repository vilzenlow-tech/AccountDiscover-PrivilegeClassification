import { useEffect, useMemo, useRef, useState } from 'react'

import {
  useCreateReportScheduleMutation,
  useDeleteReportScheduleMutation,
  useDownloadReportRunMutation,
  useGetReportNotificationsQuery,
  useGetReportRunsQuery,
  useGetReportSchedulesQuery,
  useRunReportScheduleMutation,
  useUpdateReportScheduleMutation,
} from '../../api/reportApi'
import type { ReportRun, ReportSchedule } from '../../api/reportTypes'
import { useCan } from '../../app/rbac'
import {
  ActionButton,
  DataPanel,
  ErrorState,
  InlineAlert,
  LoadingPanel,
  PageFrame,
  apiErrorMessage,
} from '../../components/ui'
import ReportRunHistory from './ReportRunHistory'
import ReportNotificationsPanel from './ReportNotificationsPanel'
import ReportScheduleForm from './ReportScheduleForm'
import ReportSchedulesTable from './ReportSchedulesTable'
import {
  INITIAL_REPORT_SCHEDULE_FORM,
  REPORT_RUN_PAGE_LIMIT,
  REPORT_NOTIFICATION_PAGE_LIMIT,
  REPORT_SCHEDULE_PAGE_LIMIT,
  buildReportScheduleCreate,
  clearReportScheduleFormError,
  createReportMutationController,
  hasReportScheduleFormErrors,
  type ReportMutationFailure,
  type ReportOperation,
  type ReportScheduleForm as FormState,
  type ReportScheduleFormErrors,
} from './reportSchedulesModel'

const EMPTY_SCHEDULES: ReportSchedule[] = []

export default function ReportSchedules() {
  const can = useCan()
  const canView = can('reports:view')
  const canManage = can('reports:manage')
  const canAdmin = can('reports:admin')
  const schedulesQuery = useGetReportSchedulesQuery(
    { limit: REPORT_SCHEDULE_PAGE_LIMIT, offset: 0 },
    { skip: !canView, refetchOnMountOrArgChange: true },
  )
  const notificationsQuery = useGetReportNotificationsQuery(
    { limit: REPORT_NOTIFICATION_PAGE_LIMIT, offset: 0 },
    {
      skip: !canView,
      pollingInterval: 30_000,
      skipPollingIfUnfocused: true,
      refetchOnMountOrArgChange: true,
    },
  )
  const [selectedScheduleId, setSelectedScheduleId] = useState<string | null>(null)
  const [runOffset, setRunOffset] = useState(0)
  const runsQuery = useGetReportRunsQuery(
    {
      scheduleId: selectedScheduleId ?? '',
      limit: REPORT_RUN_PAGE_LIMIT,
      offset: runOffset,
    },
    {
      skip: !canView || !selectedScheduleId,
      refetchOnMountOrArgChange: true,
    },
  )
  const [createSchedule, createState] = useCreateReportScheduleMutation()
  const [updateSchedule, updateState] = useUpdateReportScheduleMutation()
  const [deleteSchedule, deleteState] = useDeleteReportScheduleMutation()
  const [runSchedule, runState] = useRunReportScheduleMutation()
  const [downloadRun, downloadState] = useDownloadReportRunMutation()
  const [form, setForm] = useState<FormState>(INITIAL_REPORT_SCHEDULE_FORM)
  const [formErrors, setFormErrors] = useState<ReportScheduleFormErrors>({})
  const [operation, setOperation] = useState<ReportOperation | null>(null)
  const [failure, setFailure] = useState<ReportMutationFailure | null>(null)
  const [successMessage, setSuccessMessage] = useState<string | null>(null)
  const [confirmingDeleteId, setConfirmingDeleteId] = useState<string | null>(null)
  const [restoreFocusId, setRestoreFocusId] = useState<string | null>(null)
  const validationSummaryRef = useRef<HTMLDivElement | null>(null)
  const validationFocusRequest = useRef(0)
  const handledValidationFocusRequest = useRef(0)
  const failureRef = useRef<HTMLDivElement | null>(null)
  const successRef = useRef<HTMLDivElement | null>(null)
  const dialogRef = useRef<HTMLDivElement | null>(null)
  const deleteTriggerRegions = useRef(new Map<string, HTMLSpanElement>())
  const controller = useMemo(() => createReportMutationController({
    onOperationChange: setOperation,
    onSuccess: (completed) => {
      setFailure(null)
      if (completed.kind === 'create') {
        setForm(INITIAL_REPORT_SCHEDULE_FORM)
        setFormErrors({})
        setSuccessMessage(`Created report schedule ${completed.name}.`)
      } else if (completed.kind === 'delete') {
        setConfirmingDeleteId(null)
        setSuccessMessage(`Deleted report schedule ${completed.name}.`)
      } else if (completed.kind === 'run') {
        setSuccessMessage(`Queued report run for ${completed.name}.`)
      } else if (completed.kind === 'toggle') {
        setSuccessMessage(`Updated report schedule ${completed.name}.`)
      } else {
        setSuccessMessage(`Downloaded ${completed.name}.`)
      }
    },
    onFailure: (nextFailure) => {
      setFailure(nextFailure)
      if (nextFailure.operation.kind === 'delete') {
        const deletedScheduleId = nextFailure.operation.id
        setConfirmingDeleteId(null)
        setRestoreFocusId(deletedScheduleId)
        setSelectedScheduleId((current) => current ?? deletedScheduleId)
      }
    },
  }), [])

  const schedules = schedulesQuery.currentData?.items ?? EMPTY_SCHEDULES
  const selectedSchedule = schedules.find((row) => row.id === selectedScheduleId) ?? null
  const busy = operation !== null
    || schedulesQuery.isFetching
    || createState.isLoading
    || updateState.isLoading
    || deleteState.isLoading
    || runState.isLoading
    || downloadState.isLoading

  useEffect(() => {
    if (validationFocusRequest.current !== handledValidationFocusRequest.current) {
      handledValidationFocusRequest.current = validationFocusRequest.current
      if (hasReportScheduleFormErrors(formErrors)) {
        validationSummaryRef.current?.focus()
        return
      }
    }
    if (failure?.operation.kind === 'delete' && restoreFocusId) {
      deleteTriggerRegions.current.get(restoreFocusId)?.querySelector<HTMLButtonElement>('button')?.focus()
      return
    }
    if (failure) {
      failureRef.current?.focus()
      return
    }
    if (successMessage) {
      successRef.current?.focus()
      return
    }
    if (confirmingDeleteId) {
      dialogRef.current?.querySelector<HTMLButtonElement>('button')?.focus()
      return
    }
    if (restoreFocusId) {
      deleteTriggerRegions.current.get(restoreFocusId)?.querySelector<HTMLButtonElement>('button')?.focus()
    }
  }, [confirmingDeleteId, failure, formErrors, restoreFocusId, successMessage])

  if (!canView) {
    return (
      <PageFrame
        eyebrow="Assurance"
        title="Scheduled reports"
        subtitle="Recurring account-lifecycle evidence generated on a GMT+8 cadence."
      >
        <InlineAlert tone="amber">
          <strong>Access restricted.</strong> Your role cannot view scheduled reports.
        </InlineAlert>
      </PageFrame>
    )
  }
  if (schedulesQuery.error) {
    return <ErrorState detail={apiErrorMessage(schedulesQuery.error)} onRetry={schedulesQuery.refetch} />
  }
  if (schedulesQuery.isLoading || (schedulesQuery.isFetching && !schedulesQuery.currentData)) {
    return <LoadingPanel label="Loading report schedules" />
  }

  const clearMutationFeedback = () => {
    createState.reset?.()
    updateState.reset?.()
    deleteState.reset?.()
    runState.reset?.()
    downloadState.reset?.()
    setFailure(null)
    setSuccessMessage(null)
    setRestoreFocusId(null)
  }

  const changeForm = <K extends keyof FormState>(field: K, value: FormState[K]) => {
    clearMutationFeedback()
    setConfirmingDeleteId(null)
    setFormErrors((current) => {
      const remaining = clearReportScheduleFormError(current, field)
      return field === 'cadence' && value !== 'custom'
        ? clearReportScheduleFormError(remaining, 'customCron')
        : remaining
    })
    setForm((current) => ({ ...current, [field]: value }))
  }

  const submit = () => {
    clearMutationFeedback()
    setConfirmingDeleteId(null)
    const result = buildReportScheduleCreate(form)
    setFormErrors(result.errors)
    if (!result.payload) {
      validationFocusRequest.current += 1
      return
    }
    if (busy) return
    void controller.execute(
      { kind: 'create', name: result.payload.name },
      () => createSchedule(result.payload!).unwrap(),
    )
  }

  const selectSchedule = (row: ReportSchedule) => {
    if (busy) return
    clearMutationFeedback()
    setConfirmingDeleteId(null)
    setSelectedScheduleId(row.id)
    setRunOffset(0)
  }

  const runNow = (row: ReportSchedule) => {
    clearMutationFeedback()
    setConfirmingDeleteId(null)
    void controller.execute(
      { kind: 'run', id: row.id, name: row.name },
      () => runSchedule(row.id).unwrap(),
    )
  }

  const toggleSchedule = (row: ReportSchedule) => {
    clearMutationFeedback()
    setConfirmingDeleteId(null)
    void controller.execute(
      { kind: 'toggle', id: row.id, name: row.name },
      () => updateSchedule({ id: row.id, body: { enabled: !row.enabled } }).unwrap(),
    )
  }

  const requestDelete = (row: ReportSchedule) => {
    if (busy) return
    clearMutationFeedback()
    setConfirmingDeleteId(row.id)
  }

  const cancelDelete = (row: ReportSchedule) => {
    clearMutationFeedback()
    setConfirmingDeleteId(null)
    setRestoreFocusId(row.id)
  }

  const confirmDelete = (row: ReportSchedule) => {
    clearMutationFeedback()
    if (selectedScheduleId === row.id) setSelectedScheduleId(null)
    void controller.execute(
      { kind: 'delete', id: row.id, name: row.name },
      () => deleteSchedule(row.id).unwrap(),
    )
  }

  const downloadArtifact = (id: string, filename: string) => {
    clearMutationFeedback()
    void controller.execute(
      { kind: 'download', id, name: filename },
      () => downloadRun(id).unwrap(),
    )
  }

  const download = (run: ReportRun) => {
    downloadArtifact(run.id, run.artifact_filename ?? `report-${run.id}`)
  }

  const refreshSchedules = () => {
    clearMutationFeedback()
    if (confirmingDeleteId) setRestoreFocusId(confirmingDeleteId)
    setConfirmingDeleteId(null)
    schedulesQuery.refetch()
  }

  const failureTitle = failure ? failureHeading(failure.operation) : null
  const currentRuns = runsQuery.currentData?.items ?? null
  return (
    <PageFrame
      eyebrow="Assurance"
      title="Scheduled reports"
      subtitle="Recurring account-lifecycle reports use success-anchored windows, so failed runs are re-covered instead of leaving a permanent evidence gap."
      actions={<ActionButton disabled={busy || schedulesQuery.isFetching} onClick={refreshSchedules}>Refresh schedules</ActionButton>}
    >
      <InlineAlert tone="blue">
        Cadences and timestamps use GMT+8. Successful artifacts remain downloadable even when optional email delivery fails.
      </InlineAlert>
      {schedulesQuery.isFetching ? (
        <div role="status" aria-live="polite" className="text-sm font-medium text-blue-700">
          Refreshing schedules… Schedule actions are unavailable until current data arrives.
        </div>
      ) : null}
      <div
        ref={successRef}
        role="status"
        aria-live="polite"
        tabIndex={-1}
        className={successMessage
          ? 'rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2 text-sm font-medium text-emerald-800 outline-none focus:ring-2 focus:ring-emerald-300'
          : 'sr-only'}
      >
        {successMessage ?? ''}
      </div>
      {failure ? (
        <div ref={failureRef} role="alert" tabIndex={-1} className="outline-none focus:ring-2 focus:ring-red-300">
          <ErrorState title={failureTitle ?? undefined} detail={apiErrorMessage(failure.error)} />
        </div>
      ) : null}
      {canManage ? (
        <DataPanel title="New schedule" detail="Choose a standard cadence or enter a five-field cron expression evaluated in GMT+8.">
          <ReportScheduleForm
            form={form}
            errors={formErrors}
            busy={busy}
            creating={operation?.kind === 'create' || createState.isLoading}
            summaryRef={validationSummaryRef}
            onChange={changeForm}
            onSubmit={submit}
          />
        </DataPanel>
      ) : null}
      <DataPanel title="Schedules" detail={`${schedulesQuery.currentData?.total ?? 0} schedules`}>
        <ReportSchedulesTable
          rows={schedules}
          selectedId={selectedScheduleId}
          confirmingDeleteId={confirmingDeleteId}
          canManage={canManage}
          canAdmin={canAdmin}
          busy={busy}
          dialogRef={dialogRef}
          triggerRegions={deleteTriggerRegions}
          onSelect={selectSchedule}
          onRun={runNow}
          onToggle={toggleSchedule}
          onRequestDelete={requestDelete}
          onCancelDelete={cancelDelete}
          onConfirmDelete={confirmDelete}
        />
      </DataPanel>
      <ReportNotificationsPanel
        notifications={notificationsQuery.currentData?.items ?? null}
        loading={notificationsQuery.isLoading || (
          notificationsQuery.isFetching && !notificationsQuery.currentData
        )}
        refreshing={Boolean(notificationsQuery.isFetching && notificationsQuery.currentData)}
        errorDetail={notificationsQuery.error ? apiErrorMessage(notificationsQuery.error) : null}
        busy={busy}
        onRetry={notificationsQuery.refetch}
        onDownload={downloadArtifact}
      />
      <ReportRunHistory
        schedule={selectedSchedule}
        runs={currentRuns}
        total={runsQuery.currentData?.total ?? 0}
        offset={runOffset}
        loading={Boolean(selectedSchedule && (
          runsQuery.isLoading || (runsQuery.isFetching && !runsQuery.currentData)
        ))}
        refreshing={Boolean(selectedSchedule && runsQuery.isFetching && runsQuery.currentData)}
        errorDetail={runsQuery.error ? apiErrorMessage(runsQuery.error) : null}
        busy={busy || runsQuery.isFetching}
        onRefresh={() => {
          clearMutationFeedback()
          runsQuery.refetch()
        }}
        onPrevious={() => {
          clearMutationFeedback()
          setRunOffset((current) => Math.max(0, current - REPORT_RUN_PAGE_LIMIT))
        }}
        onNext={() => {
          clearMutationFeedback()
          setRunOffset((current) => current + REPORT_RUN_PAGE_LIMIT)
        }}
        onDownload={download}
      />
    </PageFrame>
  )
}

function failureHeading(operation: ReportOperation): string {
  if (operation.kind === 'create') return `Could not create ${operation.name}`
  if (operation.kind === 'run') return `Could not run ${operation.name}`
  if (operation.kind === 'toggle') return `Could not update ${operation.name}`
  if (operation.kind === 'delete') return `Could not delete ${operation.name}`
  return `Could not download ${operation.name}`
}
