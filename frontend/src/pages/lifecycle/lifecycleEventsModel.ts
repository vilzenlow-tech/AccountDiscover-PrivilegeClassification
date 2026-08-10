import type {
  HumanEventDisposition,
  LifecycleEventFilters,
  LifecycleEventType,
  LifecycleScope,
} from '../../api/types'

export type LifecycleFilterState = {
  eventType: string
  scope: string
  disposition: string
  privilegedOnly: boolean
}

export function lifecycleEventParams(filters: LifecycleFilterState): LifecycleEventFilters {
  const params: LifecycleEventFilters = { limit: 100 }
  if (filters.eventType) params.event_type = filters.eventType as LifecycleEventType
  if (filters.scope) params.scope = filters.scope as LifecycleScope
  if (filters.disposition) {
    params.disposition = filters.disposition as LifecycleEventFilters['disposition']
  }
  if (filters.privilegedOnly) params.is_privileged = true
  return params
}

type DispositionTrigger = (request: {
  id: string
  body: { disposition: HumanEventDisposition }
}) => { unwrap: () => Promise<unknown> }

export async function submitDisposition(
  trigger: DispositionTrigger,
  eventId: string,
  disposition: HumanEventDisposition,
): Promise<void> {
  try {
    await trigger({ id: eventId, body: { disposition } }).unwrap()
  } catch {
    // RTK Query exposes the actionable error through mutationState in the page.
  }
}
