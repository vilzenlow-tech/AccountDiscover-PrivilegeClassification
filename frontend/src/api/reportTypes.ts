import type { Page } from './types'

export type { Page }

export type ReportType = 'account_lifecycle'
export type ReportFormat = 'csv' | 'xlsx'
export type ReportRunStatus = 'pending' | 'running' | 'success' | 'failed'
export type ReportDeliveryStatus =
  | 'not_requested'
  | 'pending'
  | 'queued'
  | 'sending'
  | 'sent'
  | 'failed'

export type ReportEventType =
  | 'baseline'
  | 'created'
  | 'disappeared'
  | 'reappeared'
  | 'renamed'

export type ReportScheduleParameters = {
  event_types?: ReportEventType[]
  only_privileged?: boolean
  scope?: 'os' | 'db'
  min_risk?: 'critical' | 'high' | 'medium' | 'low'
  window_days?: number
}

export type ReportSchedule = {
  id: string
  name: string
  description: string | null
  report_type: ReportType
  cron: string
  parameters: ReportScheduleParameters
  format: ReportFormat
  enabled: boolean
  email_recipients: string[] | null
  last_run_at: string | null
  last_success_at: string | null
  next_run_at: string | null
  created_by: string | null
}

export type ReportScheduleCreate = {
  name: string
  description?: string | null
  report_type?: ReportType
  cron: string
  parameters?: ReportScheduleParameters
  format?: ReportFormat
  email_recipients?: string[] | null
}

export type ReportScheduleUpdate = {
  description?: string | null
  cron?: string
  parameters?: ReportScheduleParameters
  format?: ReportFormat
  enabled?: boolean
  email_recipients?: string[] | null
}

export type ReportRun = {
  id: string
  schedule_id: string | null
  report_type: ReportType
  window_start: string
  window_end: string
  status: ReportRunStatus
  started_at: string | null
  finished_at: string | null
  row_count: number | null
  coverage_snapshot: Record<string, unknown> | null
  artifact_filename: string | null
  error_detail: string | null
  delivery_status: ReportDeliveryStatus
  delivery_started_at: string | null
  delivery_error: string | null
}

export type ReportNotification = {
  id: string
  title: string
  body: string | null
  created_at: string
  report_run_id: string | null
  filename: string | null
}

export type ReportScheduleListParams = { limit: number; offset: number }
export type ReportNotificationListParams = { limit: number; offset: number }
export type ReportRunListParams = {
  scheduleId: string
  limit: number
  offset: number
}
export type ReportDownloadResult = { filename: string }
