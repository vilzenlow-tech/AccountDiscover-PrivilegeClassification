import type { RefObject } from 'react'

import { ActionButton } from '../../components/ui'
import {
  REPORT_CADENCES,
  type ReportScheduleForm as FormState,
  type ReportScheduleFormErrors,
} from './reportSchedulesModel'

export default function ReportScheduleForm({
  form,
  errors,
  busy,
  creating,
  summaryRef,
  onChange,
  onSubmit,
}: {
  form: FormState
  errors: ReportScheduleFormErrors
  busy: boolean
  creating: boolean
  summaryRef: RefObject<HTMLDivElement | null>
  onChange: <K extends keyof FormState>(field: K, value: FormState[K]) => void
  onSubmit: () => void
}) {
  const errorCount = Object.values(errors).filter(Boolean).length
  return (
    <form
      noValidate
      onSubmit={(event) => {
        event.preventDefault()
        onSubmit()
      }}
      className="space-y-4 p-4"
    >
      {errorCount ? (
        <div
          ref={summaryRef}
          role="alert"
          tabIndex={-1}
          className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800 outline-none focus:ring-2 focus:ring-red-300"
        >
          Correct the highlighted fields before creating the schedule.
        </div>
      ) : null}
      <fieldset disabled={busy} className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
        <legend className="sr-only">New report schedule</legend>
        <div>
          <label htmlFor="report-schedule-name" className="text-sm font-semibold text-slate-800">
            Name <span className="text-red-600">*</span>
          </label>
          <input
            id="report-schedule-name"
            required
            aria-required="true"
            aria-invalid={Boolean(errors.name)}
            aria-describedby={errors.name ? 'report-schedule-name-error' : undefined}
            value={form.name}
            onChange={(event) => onChange('name', event.target.value)}
            className="mt-2 h-9 w-full rounded-md border border-slate-300 px-3 text-sm outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-100"
          />
          {errors.name ? (
            <p id="report-schedule-name-error" className="mt-1 text-xs font-medium text-red-700">
              {errors.name}
            </p>
          ) : null}
        </div>
        <div>
          <label htmlFor="report-schedule-cadence" className="text-sm font-semibold text-slate-800">
            Cadence <span className="text-red-600">*</span>
          </label>
          <select
            id="report-schedule-cadence"
            required
            aria-required="true"
            value={form.cadence}
            onChange={(event) => onChange('cadence', event.target.value as FormState['cadence'])}
            className="mt-2 h-9 w-full rounded-md border border-slate-300 bg-white px-2 text-sm"
          >
            {REPORT_CADENCES.map((cadence) => (
              <option key={cadence.value} value={cadence.value}>{cadence.label}</option>
            ))}
          </select>
        </div>
        {form.cadence === 'custom' ? (
          <div>
            <label htmlFor="report-schedule-cron" className="text-sm font-semibold text-slate-800">
              Cron expression <span className="text-red-600">*</span>
            </label>
            <input
              id="report-schedule-cron"
              required
              aria-required="true"
              aria-invalid={Boolean(errors.customCron)}
              aria-describedby={errors.customCron ? 'report-schedule-cron-error' : 'report-schedule-cron-hint'}
              value={form.customCron}
              onChange={(event) => onChange('customCron', event.target.value)}
              className="mt-2 h-9 w-full rounded-md border border-slate-300 px-3 font-mono text-sm"
            />
            <p id="report-schedule-cron-hint" className="mt-1 text-xs text-slate-500">
              Five fields evaluated in GMT+8, for example 0 7 * * *.
            </p>
            {errors.customCron ? (
              <p id="report-schedule-cron-error" className="mt-1 text-xs font-medium text-red-700">
                {errors.customCron}
              </p>
            ) : null}
          </div>
        ) : null}
        <div>
          <label htmlFor="report-schedule-format" className="text-sm font-semibold text-slate-800">
            Format
          </label>
          <select
            id="report-schedule-format"
            value={form.format}
            onChange={(event) => onChange('format', event.target.value as FormState['format'])}
            className="mt-2 h-9 w-full rounded-md border border-slate-300 bg-white px-2 text-sm"
          >
            <option value="csv">CSV</option>
            <option value="xlsx">Excel (XLSX)</option>
          </select>
        </div>
        <label className="flex items-center gap-2 self-end pb-2 text-sm font-medium text-slate-700">
          <input
            id="report-schedule-privileged-only"
            type="checkbox"
            checked={form.privilegedOnly}
            onChange={(event) => onChange('privilegedOnly', event.target.checked)}
          />
          Privileged creations only
        </label>
      </fieldset>
      <ActionButton type="submit" variant="primary" disabled={busy}>
        {creating ? 'Creating schedule…' : 'Create schedule'}
      </ActionButton>
    </form>
  )
}
