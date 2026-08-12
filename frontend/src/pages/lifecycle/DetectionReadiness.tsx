import {
  useEnableDefaultScheduleMutation,
  useGetScheduleCoverageQuery,
} from '../../api/apiSlice'
import type { ScheduleCoverage } from '../../api/types'
import { useCan } from '../../app/rbac'
import { ActionButton, InlineAlert, apiErrorMessage } from '../../components/ui'

export type ReadinessMessage = {
  tone: 'green' | 'amber' | 'red' | 'slate'
  headline: string
  detail: string
  showEnable: boolean
}

/** Turns schedule coverage into what the reader should do about it. */
export function detectionReadinessMessage(coverage: ScheduleCoverage): ReadinessMessage {
  if (coverage.detection_mode === 'no_assets' || coverage.assets_total === 0) {
    return {
      tone: 'green',
      headline: 'No assets onboarded',
      detail: 'Add assets before configuring automatic discovery.',
      showEnable: false,
    }
  }
  if (coverage.detection_mode === 'manual_only') {
    return {
      tone: 'red',
      headline: 'Detection is manual only',
      detail:
        `None of your ${coverage.assets_total} assets have a recurring scan, so no new ` +
        'privileged account will be detected until someone launches a scan by hand.',
      showEnable: true,
    }
  }
  if (coverage.detection_mode === 'partial') {
    return {
      tone: 'amber',
      headline: 'Some assets are not scanned automatically',
      detail:
        `${coverage.assets_unscheduled} of ${coverage.assets_total} assets have no recurring ` +
        'scan, so new accounts on them stay invisible until someone launches a scan by hand.',
      showEnable: true,
    }
  }
  return {
    tone: 'green',
    headline: 'Automatic discovery is configured',
    detail:
      `All ${coverage.assets_total} assets are covered by ` +
      `${coverage.enabled_schedule_count} recurring scan(s).`,
    showEnable: false,
  }
}

export default function DetectionReadiness() {
  const can = useCan()
  const { data, isLoading, error } = useGetScheduleCoverageQuery()
  const [enableDefault, enableState] = useEnableDefaultScheduleMutation()

  if (isLoading || error || !data) return null

  const message = detectionReadinessMessage(data)
  const mayEnable = message.showEnable && can('scan:manage')

  return (
    <InlineAlert tone={message.tone}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <strong>{message.headline}.</strong> {message.detail}
          {enableState.error ? (
            <div className="mt-1 text-xs">{apiErrorMessage(enableState.error)}</div>
          ) : null}
        </div>
        {mayEnable ? (
          <ActionButton onClick={() => enableDefault()}>
            Enable daily discovery
          </ActionButton>
        ) : null}
      </div>
    </InlineAlert>
  )
}
