import type {
  HumanEventDisposition,
  LifecycleEventFilters,
  LifecycleEventType,
  LifecycleScope,
} from '../../api/types'

export const LIFECYCLE_PAGE_LIMIT = 100

export type LifecyclePageState = {
  eventType: string
  scope: string
  disposition: string
  privilegedOnly: boolean
  offset: number
}

export const INITIAL_LIFECYCLE_PAGE_STATE: LifecyclePageState = {
  eventType: '',
  scope: '',
  disposition: 'pending',
  privilegedOnly: false,
  offset: 0,
}

export type LifecyclePageAction =
  | { type: 'set_event_type'; value: string }
  | { type: 'set_scope'; value: string }
  | { type: 'set_disposition'; value: string }
  | { type: 'set_privileged_only'; value: boolean }
  | { type: 'previous_page' }
  | { type: 'next_page'; total: number }

export function lifecyclePageReducer(
  state: LifecyclePageState,
  action: LifecyclePageAction,
): LifecyclePageState {
  switch (action.type) {
    case 'set_event_type':
      return { ...state, eventType: action.value, offset: 0 }
    case 'set_scope':
      return { ...state, scope: action.value, offset: 0 }
    case 'set_disposition':
      return { ...state, disposition: action.value, offset: 0 }
    case 'set_privileged_only':
      return { ...state, privilegedOnly: action.value, offset: 0 }
    case 'previous_page':
      return { ...state, offset: Math.max(0, state.offset - LIFECYCLE_PAGE_LIMIT) }
    case 'next_page':
      return state.offset + LIFECYCLE_PAGE_LIMIT < action.total
        ? { ...state, offset: state.offset + LIFECYCLE_PAGE_LIMIT }
        : state
  }
}

type PageDispatch = (action: LifecyclePageAction) => void

export function createLifecyclePageHandlers(
  dispatch: PageDispatch,
  refreshers: { metrics: () => void; events: () => void; readiness?: () => void },
) {
  return {
    setEventType: (value: string) => dispatch({ type: 'set_event_type', value }),
    setScope: (value: string) => dispatch({ type: 'set_scope', value }),
    setDisposition: (value: string) => dispatch({ type: 'set_disposition', value }),
    setPrivilegedOnly: (value: boolean) => dispatch({ type: 'set_privileged_only', value }),
    previousPage: () => dispatch({ type: 'previous_page' }),
    nextPage: (total: number) => dispatch({ type: 'next_page', total }),
    refresh: () => {
      refreshers.metrics()
      refreshers.events()
      refreshers.readiness?.()
    },
  }
}

export function lifecycleEventParams(state: LifecyclePageState): LifecycleEventFilters {
  const params: LifecycleEventFilters = { limit: LIFECYCLE_PAGE_LIMIT, offset: state.offset }
  if (state.eventType) params.event_type = state.eventType as LifecycleEventType
  if (state.scope) params.scope = state.scope as LifecycleScope
  if (state.disposition) params.disposition = state.disposition as LifecycleEventFilters['disposition']
  if (state.privilegedOnly) params.is_privileged = true
  return params
}

export function lifecyclePageLabel(offset: number, visible: number, total: number): string {
  if (visible === 0 || total === 0) return `Showing 0 of ${total} matching events`
  return `Showing ${offset + 1}–${Math.min(offset + visible, total)} of ${total} matching events`
}

type DispositionTrigger = (request: {
  id: string
  body: { disposition: HumanEventDisposition }
}) => { unwrap: () => Promise<unknown> }

export type DispositionTarget = {
  id: string
  identity: string
}

export function createDispositionController(
  onActiveEventChange: (id: string | null) => void,
  onFailureIdentityChange: (identity: string | null) => void,
) {
  let activeEventId: string | null = null

  return {
    getActiveEventId: () => activeEventId,
    async submit(
      trigger: DispositionTrigger,
      target: DispositionTarget,
      disposition: HumanEventDisposition,
    ): Promise<void> {
      if (activeEventId !== null) return
      activeEventId = target.id
      onActiveEventChange(target.id)
      onFailureIdentityChange(null)
      try {
        await trigger({ id: target.id, body: { disposition } }).unwrap()
      } catch {
        onFailureIdentityChange(target.identity)
      } finally {
        activeEventId = null
        onActiveEventChange(null)
      }
    },
  }
}
