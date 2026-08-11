import { api } from './apiSlice'
import type {
  Page,
  ReportDownloadResult,
  ReportNotification,
  ReportNotificationListParams,
  ReportRun,
  ReportRunListParams,
  ReportSchedule,
  ReportScheduleCreate,
  ReportScheduleListParams,
  ReportScheduleUpdate,
} from './reportTypes'

const schedulesApi = api.enhanceEndpoints({
  addTagTypes: ['ReportSchedules', 'ReportRuns', 'ReportNotifications'],
})

export const reportApi = schedulesApi.injectEndpoints({
  endpoints: (build) => ({
    getReportSchedules: build.query<Page<ReportSchedule>, ReportScheduleListParams>({
      query: (params) => ({ url: '/report-schedules', params }),
      providesTags: (result) => result
        ? [
            { type: 'ReportSchedules' as const, id: 'LIST' },
            ...result.items.map((schedule) => ({
              type: 'ReportSchedules' as const,
              id: schedule.id,
            })),
          ]
        : [{ type: 'ReportSchedules' as const, id: 'LIST' }],
    }),
    createReportSchedule: build.mutation<ReportSchedule, ReportScheduleCreate>({
      query: (body) => ({ url: '/report-schedules', method: 'POST', body }),
      invalidatesTags: [{ type: 'ReportSchedules', id: 'LIST' }],
    }),
    updateReportSchedule: build.mutation<
      ReportSchedule,
      { id: string; body: ReportScheduleUpdate }
    >({
      query: ({ id, body }) => ({ url: `/report-schedules/${id}`, method: 'PATCH', body }),
      invalidatesTags: (_result, _error, { id }) => [
        { type: 'ReportSchedules', id: 'LIST' },
        { type: 'ReportSchedules', id },
      ],
    }),
    deleteReportSchedule: build.mutation<void, string>({
      query: (id) => ({ url: `/report-schedules/${id}`, method: 'DELETE' }),
      invalidatesTags: (_result, _error, id) => [
        { type: 'ReportSchedules', id: 'LIST' },
        { type: 'ReportSchedules', id },
        { type: 'ReportRuns', id },
      ],
    }),
    runReportSchedule: build.mutation<ReportRun, string>({
      query: (id) => ({ url: `/report-schedules/${id}/run`, method: 'POST' }),
      invalidatesTags: (_result, _error, id) => [
        { type: 'ReportSchedules', id: 'LIST' },
        { type: 'ReportSchedules', id },
        { type: 'ReportRuns', id },
      ],
    }),
    getReportRuns: build.query<Page<ReportRun>, ReportRunListParams>({
      query: ({ scheduleId, ...params }) => ({
        url: `/report-schedules/${scheduleId}/runs`,
        params,
      }),
      providesTags: (_result, _error, { scheduleId }) => [
        { type: 'ReportRuns', id: scheduleId },
      ],
    }),
    getReportNotifications: build.query<
      Page<ReportNotification>,
      ReportNotificationListParams
    >({
      query: (params) => ({ url: '/report-notifications', params }),
      providesTags: [{ type: 'ReportNotifications', id: 'LIST' }],
    }),
    downloadReportRun: build.mutation<ReportDownloadResult, string>({
      query: (id) => ({
        url: `/report-runs/${id}/download`,
        responseHandler: (response) => reportDownloadResponse(response, id),
      }),
    }),
  }),
})

async function reportDownloadResponse(
  response: Response,
  runId: string,
): Promise<ReportDownloadResult | unknown> {
  if (!response.ok) {
    try {
      return await response.json()
    } catch {
      return { detail: `Download failed (${response.status})` }
    }
  }
  const blob = await response.blob()
  const filename = responseFilename(
    response.headers.get('Content-Disposition'),
    `report-${runId}`,
  )
  const objectUrl = URL.createObjectURL(blob)
  let link: HTMLAnchorElement | null = null
  try {
    link = document.createElement('a')
    link.href = objectUrl
    link.download = filename
    link.hidden = true
    document.body.append(link)
    link.click()
  } finally {
    link?.remove()
    setTimeout(() => URL.revokeObjectURL(objectUrl), 100)
  }
  return { filename }
}

function responseFilename(header: string | null, fallback: string): string {
  const match = header?.match(/filename="([^"]+)"/i)
    ?? header?.match(/filename=([^;\s]+)/i)
  const candidate = [...(match?.[1] ?? fallback)]
    .map((character) => {
      const code = character.charCodeAt(0)
      return code <= 31 || code === 127 || character === '/' || character === '\\'
        ? '_'
        : character
    })
    .join('')
    .replace(/^\.+/, '')
    .slice(0, 180)
  return candidate || fallback
}

export const {
  useGetReportSchedulesQuery,
  useCreateReportScheduleMutation,
  useUpdateReportScheduleMutation,
  useDeleteReportScheduleMutation,
  useRunReportScheduleMutation,
  useGetReportRunsQuery,
  useGetReportNotificationsQuery,
  useDownloadReportRunMutation,
} = reportApi
