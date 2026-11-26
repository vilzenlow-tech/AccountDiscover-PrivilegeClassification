import { describe, expect, it, vi } from 'vitest'

import type { ReportRun } from '../../api/reportTypes'
import {
  INITIAL_REPORT_SCHEDULE_FORM,
  REPORT_CADENCES,
  buildReportScheduleCreate,
  clearReportScheduleFormError,
  coverageSummary,
  createReportMutationController,
  deliveryPresentation,
  formatGmt8,
  generationPresentation,
  hasReportScheduleFormErrors,
  reportRunsPageLabel,
} from './reportSchedulesModel'

const RUN: ReportRun = {
  id: 'run-1',
  schedule_id: 'schedule-1',
  report_type: 'account_lifecycle',
  window_start: '2026-08-10T23:00:00Z',
  window_end: '2026-08-11T23:00:00Z',
  status: 'success',
  started_at: '2026-08-11T23:00:00Z',
  finished_at: '2026-08-11T23:01:00Z',
  row_count: 12,
  coverage_snapshot: { coverage_pct: 98.4, assets_stale: 2 },
  artifact_filename: 'daily.csv',
  error_detail: null,
  delivery_status: 'failed',
  delivery_started_at: '2026-08-11T23:01:00Z',
  delivery_error: 'Email delivery failed; report remains available.',
}

describe('report schedule model', () => {
  it('uses APScheduler Monday numbering for the weekly preset', () => {
    expect(REPORT_CADENCES.find(({ label }) => label.includes('Monday'))?.value)
      .toBe('0 7 * * 0')
  })

  it('builds the exact daily privileged-only create payload', () => {
    const result = buildReportScheduleCreate({
      ...INITIAL_REPORT_SCHEDULE_FORM,
      name: '  Daily PID creations  ',
      format: 'xlsx',
    })

    expect(result.errors).toEqual({})
    expect(result.payload).toEqual({
      name: 'Daily PID creations',
      cron: '0 7 * * *',
      format: 'xlsx',
      parameters: {
        event_types: ['created'],
        only_privileged: true,
        window_days: 1,
      },
    })
  })

  it('uses a trimmed custom cron and includes non-privileged creations', () => {
    const result = buildReportScheduleCreate({
      ...INITIAL_REPORT_SCHEDULE_FORM,
      name: 'All creations',
      cadence: 'custom',
      customCron: ' 15 9 * * 1-5 ',
      privilegedOnly: false,
    })

    expect(result.payload).toMatchObject({
      cron: '15 9 * * 1-5',
      parameters: { only_privileged: false },
    })
  })

  it('deletes only the corrected error key and ignores empty messages defensively', () => {
    const remaining = clearReportScheduleFormError({
      name: 'Enter a schedule name.',
      customCron: 'Enter a five-field cron expression.',
    }, 'name')

    expect(remaining).toEqual({ customCron: 'Enter a five-field cron expression.' })
    expect(Object.keys(remaining)).toEqual(['customCron'])
    expect(hasReportScheduleFormErrors(remaining)).toBe(true)
    expect(hasReportScheduleFormErrors({ name: undefined })).toBe(false)
  })

  it.each([
    [{ name: ' ' }, ['name']],
    [{ name: 'x'.repeat(129) }, ['name']],
    [{ name: 'Valid', cadence: 'custom', customCron: ' ' }, ['customCron']],
    [{ name: 'Valid', cadence: 'custom', customCron: 'x'.repeat(65) }, ['customCron']],
  ] as const)('blocks invalid required input %o', (change, fields) => {
    const result = buildReportScheduleCreate({
      ...INITIAL_REPORT_SCHEDULE_FORM,
      ...change,
    })

    expect(result.payload).toBeUndefined()
    expect(Object.keys(result.errors)).toEqual(fields)
  })

  it('formats instants deterministically in GMT+8 and rejects invalid timestamps', () => {
    expect(formatGmt8('2026-08-10T23:05:00Z')).toBe('2026-08-11 07:05 GMT+8')
    expect(formatGmt8('not-a-date')).toBe('Invalid timestamp')
    expect(formatGmt8(null, 'Never run')).toBe('Never run')
  })

  it('keeps generation and delivery outcomes semantically separate', () => {
    expect(generationPresentation(RUN.status)).toEqual({ label: 'Completed', tone: 'green' })
    expect(deliveryPresentation(RUN.delivery_status)).toEqual({
      label: 'Delivery failed',
      tone: 'red',
    })
  })

  it('summarizes typed and incomplete coverage without inventing values', () => {
    expect(coverageSummary(RUN.coverage_snapshot)).toBe('98.4% covered · 2 stale assets')
    expect(coverageSummary({ assets_stale: 2 })).toBe('Coverage unavailable')
    expect(coverageSummary(null)).toBe('Coverage unavailable')
  })

  it('produces bounded run-history page labels', () => {
    expect(reportRunsPageLabel(0, 25, 51)).toBe('Showing runs 1–25 of 51')
    expect(reportRunsPageLabel(50, 1, 51)).toBe('Showing runs 51–51 of 51')
    expect(reportRunsPageLabel(25, 0, 51)).toBe('Showing 0 of 51 runs')
  })

  it('serializes every report mutation with a synchronous operation lock', async () => {
    const operations: Array<string | null> = []
    let resolve!: () => void
    const pending = new Promise<void>((done) => { resolve = done })
    const controller = createReportMutationController({
      onOperationChange: (operation) => operations.push(operation?.kind ?? null),
      onSuccess: vi.fn(),
      onFailure: vi.fn(),
    })
    const create = vi.fn(() => pending)
    const run = vi.fn(() => Promise.resolve())

    const first = controller.execute({ kind: 'create', name: 'Daily' }, create)
    await controller.execute({ kind: 'run', id: 'schedule-1', name: 'Daily' }, run)

    expect(create).toHaveBeenCalledOnce()
    expect(run).not.toHaveBeenCalled()
    resolve()
    await first
    expect(operations).toEqual(['create', null])
  })
})
