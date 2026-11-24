import type {
  ReportDeliveryStatus,
  ReportRunStatus,
  ReportScheduleCreate,
} from '../../api/reportTypes'

export const REPORT_SCHEDULE_PAGE_LIMIT = 100
export const REPORT_RUN_PAGE_LIMIT = 25
export const REPORT_NOTIFICATION_PAGE_LIMIT = 10

export const REPORT_CADENCES = [
  { value: '0 7 * * *', label: 'Daily at 07:00 GMT+8' },
  { value: '0 7 * * 0', label: 'Weekly on Monday at 07:00 GMT+8' },
  { value: '0 7 1 * *', label: 'Monthly on day 1 at 07:00 GMT+8' },
  { value: 'custom', label: 'Custom cron (GMT+8)' },
] as const

export type ReportCadence = (typeof REPORT_CADENCES)[number]['value']

export type ReportScheduleForm = {
  name: string
  cadence: ReportCadence
  customCron: string
  format: 'csv' | 'xlsx'
  privilegedOnly: boolean
}

export type ReportScheduleFormErrors = Partial<Record<'name' | 'customCron', string>>

export function hasReportScheduleFormErrors(errors: ReportScheduleFormErrors): boolean {
  return Object.values(errors).some(Boolean)
}

export function clearReportScheduleFormError(
  errors: ReportScheduleFormErrors,
  field: keyof ReportScheduleForm,
): ReportScheduleFormErrors {
  const remaining = { ...errors }
  if (field === 'name' || field === 'customCron') delete remaining[field]
  return remaining
}

export const INITIAL_REPORT_SCHEDULE_FORM: ReportScheduleForm = {
  name: '',
  cadence: '0 7 * * *',
  customCron: '',
  format: 'csv',
  privilegedOnly: true,
}

export function buildReportScheduleCreate(form: ReportScheduleForm): {
  payload?: ReportScheduleCreate
  errors: ReportScheduleFormErrors
} {
  const name = form.name.trim()
  const cron = form.cadence === 'custom' ? form.customCron.trim() : form.cadence
  const errors: ReportScheduleFormErrors = {}
  if (!name) errors.name = 'Enter a schedule name.'
  else if (name.length > 128) errors.name = 'Use 128 characters or fewer.'
  if (form.cadence === 'custom') {
    if (!cron) errors.customCron = 'Enter a five-field cron expression.'
    else if (cron.length > 64) errors.customCron = 'Use 64 characters or fewer.'
  }
  if (Object.keys(errors).length > 0) return { errors }
  return {
    errors,
    payload: {
      name,
      cron,
      format: form.format,
      parameters: {
        event_types: ['created'],
        only_privileged: form.privilegedOnly,
        window_days: 1,
      },
    },
  }
}

const GMT8_FORMAT = new Intl.DateTimeFormat('en-CA', {
  timeZone: 'Asia/Kuala_Lumpur',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  hourCycle: 'h23',
})

export function formatGmt8(value: string | null, empty = '—'): string {
  if (!value) return empty
  const instant = new Date(value)
  if (Number.isNaN(instant.valueOf())) return 'Invalid timestamp'
  const parts = Object.fromEntries(
    GMT8_FORMAT.formatToParts(instant).map((part) => [part.type, part.value]),
  )
  return `${parts.year}-${parts.month}-${parts.day} ${parts.hour}:${parts.minute} GMT+8`
}

export function cadenceLabel(cron: string): string {
  return REPORT_CADENCES.find((cadence) => cadence.value === cron)?.label
    ?? `Custom: ${cron}`
}

type Presentation = { label: string; tone: 'slate' | 'blue' | 'green' | 'amber' | 'red' }

export function generationPresentation(status: ReportRunStatus): Presentation {
  const presentations: Record<ReportRunStatus, Presentation> = {
    pending: { label: 'Pending', tone: 'amber' },
    running: { label: 'Running', tone: 'blue' },
    success: { label: 'Completed', tone: 'green' },
    failed: { label: 'Generation failed', tone: 'red' },
  }
  return presentations[status]
}

export function deliveryPresentation(status: ReportDeliveryStatus): Presentation {
  const presentations: Record<ReportDeliveryStatus, Presentation> = {
    not_requested: { label: 'Not requested', tone: 'slate' },
    pending: { label: 'Delivery pending', tone: 'amber' },
    queued: { label: 'Delivery queued', tone: 'amber' },
    sending: { label: 'Sending', tone: 'blue' },
    sent: { label: 'Delivered', tone: 'green' },
    failed: { label: 'Delivery failed', tone: 'red' },
  }
  return presentations[status]
}

export function coverageSummary(snapshot: Record<string, unknown> | null): string {
  const coverage = snapshot?.coverage_pct
  const stale = snapshot?.assets_stale
  if (typeof coverage !== 'number' || typeof stale !== 'number') return 'Coverage unavailable'
  return `${coverage}% covered · ${stale} stale ${stale === 1 ? 'asset' : 'assets'}`
}

export function reportRunsPageLabel(offset: number, visible: number, total: number): string {
  if (visible === 0 || total === 0) return `Showing 0 of ${total} runs`
  return `Showing runs ${offset + 1}–${Math.min(offset + visible, total)} of ${total}`
}

export type ReportOperation =
  | { kind: 'create'; name: string }
  | { kind: 'run' | 'toggle' | 'delete'; id: string; name: string }
  | { kind: 'download'; id: string; name: string }

export type ReportMutationFailure = { operation: ReportOperation; error: unknown }

export function createReportMutationController(callbacks: {
  onOperationChange: (operation: ReportOperation | null) => void
  onSuccess: (operation: ReportOperation) => void
  onFailure: (failure: ReportMutationFailure) => void
}) {
  let activeOperation: ReportOperation | null = null
  return {
    async execute(operation: ReportOperation, invoke: () => Promise<unknown>): Promise<boolean> {
      if (activeOperation) return false
      activeOperation = operation
      callbacks.onOperationChange(operation)
      try {
        await invoke()
        callbacks.onSuccess(operation)
        return true
      } catch (error) {
        callbacks.onFailure({ operation, error })
        return false
      } finally {
        activeOperation = null
        callbacks.onOperationChange(null)
      }
    },
    getActiveOperation: () => activeOperation,
  }
}
