/**
 * Deep links between dashboard tiles and the lifecycle events page.
 *
 * A metric a reader cannot act on is decoration. Every lifecycle count shown
 * elsewhere in the console should be able to hand the reader the exact filtered
 * list behind it, and the resulting URL should be shareable — "look at these 7
 * unreviewed privileged accounts" needs to survive being pasted into a ticket.
 *
 * Pure: no React, no router, no DOM. Unit-tested in lifecycleDeepLink.test.ts.
 */
import { INITIAL_LIFECYCLE_PAGE_STATE, type LifecyclePageState } from './lifecycleEventsModel'

export const LIFECYCLE_PATH = '/lifecycle'

const EVENT_TYPES = new Set(['baseline', 'created', 'disappeared', 'reappeared', 'renamed'])
const SCOPES = new Set(['os', 'db'])
const DISPOSITIONS = new Set([
  'pending',
  'not_applicable',
  'not_reviewed_backfill',
  'auto_suppressed',
  'expected_provisioned',
  'unauthorized_revoked',
  'false_positive_rename',
  'accepted_risk',
])

export type LifecycleDeepLinkFilters = {
  eventType?: string
  scope?: string
  disposition?: string
  privilegedOnly?: boolean
}

/**
 * Derive page state from a URL query string.
 *
 * Unrecognised values are dropped rather than passed through: a stale or
 * hand-edited link must not filter the table down to nothing and leave the
 * reader believing there is no data.
 */
export function lifecyclePageStateFromSearch(
  search: string | URLSearchParams,
): LifecyclePageState {
  const params = typeof search === 'string' ? new URLSearchParams(search) : search

  const eventType = params.get('event_type') ?? ''
  const scope = params.get('scope') ?? ''
  const rawDisposition = params.get('disposition')

  let disposition = INITIAL_LIFECYCLE_PAGE_STATE.disposition
  if (rawDisposition !== null) {
    // An explicit empty value is meaningful — it means "any disposition".
    disposition = rawDisposition === '' || DISPOSITIONS.has(rawDisposition)
      ? rawDisposition
      : INITIAL_LIFECYCLE_PAGE_STATE.disposition
  }

  return {
    eventType: EVENT_TYPES.has(eventType) ? eventType : '',
    scope: SCOPES.has(scope) ? scope : '',
    disposition,
    privilegedOnly: params.get('is_privileged') === 'true',
    // Deep links always land on the first page; a shared offset would point at
    // a different slice once new events arrive.
    offset: 0,
  }
}

/** Build a shareable `/lifecycle` URL for the given filters. */
export function lifecycleDeepLink(filters: LifecycleDeepLinkFilters): string {
  const params = new URLSearchParams()
  if (filters.eventType) params.set('event_type', filters.eventType)
  if (filters.scope) params.set('scope', filters.scope)
  if (filters.disposition !== undefined) params.set('disposition', filters.disposition)
  if (filters.privilegedOnly) params.set('is_privileged', 'true')
  const query = params.toString()
  return query ? `${LIFECYCLE_PATH}?${query}` : LIFECYCLE_PATH
}
