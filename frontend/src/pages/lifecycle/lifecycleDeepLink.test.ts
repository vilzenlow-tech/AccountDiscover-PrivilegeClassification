import { describe, expect, it } from 'vitest'
import { INITIAL_LIFECYCLE_PAGE_STATE } from './lifecycleEventsModel'
import { lifecycleDeepLink, lifecyclePageStateFromSearch } from './lifecycleDeepLink'

describe('lifecyclePageStateFromSearch', () => {
  it('falls back to the default state when no params are present', () => {
    expect(lifecyclePageStateFromSearch('')).toEqual(INITIAL_LIFECYCLE_PAGE_STATE)
  })

  it('reads a privileged pending drill-down', () => {
    const state = lifecyclePageStateFromSearch('?disposition=pending&is_privileged=true')
    expect(state.disposition).toBe('pending')
    expect(state.privilegedOnly).toBe(true)
  })

  it('reads event type and scope', () => {
    const state = lifecyclePageStateFromSearch('?event_type=created&scope=db')
    expect(state.eventType).toBe('created')
    expect(state.scope).toBe('db')
  })

  it('ignores an unknown event type rather than filtering to nothing', () => {
    // A bad deep link must not silently produce an empty table.
    const state = lifecyclePageStateFromSearch('?event_type=bogus')
    expect(state.eventType).toBe('')
  })

  it('ignores an unknown scope', () => {
    expect(lifecyclePageStateFromSearch('?scope=mainframe').scope).toBe('')
  })

  it('ignores an unknown disposition and keeps the default', () => {
    const state = lifecyclePageStateFromSearch('?disposition=not_a_disposition')
    expect(state.disposition).toBe(INITIAL_LIFECYCLE_PAGE_STATE.disposition)
  })

  it('accepts an explicit empty disposition meaning "any"', () => {
    expect(lifecyclePageStateFromSearch('?disposition=').disposition).toBe('')
  })

  it('treats any value other than true as not privileged-only', () => {
    expect(lifecyclePageStateFromSearch('?is_privileged=false').privilegedOnly).toBe(false)
    expect(lifecyclePageStateFromSearch('?is_privileged=1').privilegedOnly).toBe(false)
  })

  it('always starts at the first page', () => {
    expect(lifecyclePageStateFromSearch('?offset=500').offset).toBe(0)
  })

  it('accepts a URLSearchParams instance as well as a string', () => {
    const params = new URLSearchParams({ scope: 'os', is_privileged: 'true' })
    const state = lifecyclePageStateFromSearch(params)
    expect(state.scope).toBe('os')
    expect(state.privilegedOnly).toBe(true)
  })
})

describe('lifecycleDeepLink', () => {
  it('builds a bare path when no filters are given', () => {
    expect(lifecycleDeepLink({})).toBe('/lifecycle')
  })

  it('builds a pending privileged link', () => {
    expect(lifecycleDeepLink({ disposition: 'pending', privilegedOnly: true })).toBe(
      '/lifecycle?disposition=pending&is_privileged=true',
    )
  })

  it('omits privilegedOnly when false rather than emitting a noisy param', () => {
    expect(lifecycleDeepLink({ eventType: 'created', privilegedOnly: false })).toBe(
      '/lifecycle?event_type=created',
    )
  })

  it('round-trips through lifecyclePageStateFromSearch', () => {
    const link = lifecycleDeepLink({ eventType: 'created', scope: 'os', privilegedOnly: true })
    const search = link.slice(link.indexOf('?'))
    const state = lifecyclePageStateFromSearch(search)
    expect(state.eventType).toBe('created')
    expect(state.scope).toBe('os')
    expect(state.privilegedOnly).toBe(true)
  })
})
