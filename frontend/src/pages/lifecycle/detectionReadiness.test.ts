import { describe, expect, it } from 'vitest'

import { detectionReadinessMessage } from './DetectionReadiness'

const base = {
  assets_total: 10,
  assets_scheduled: 10,
  assets_unscheduled: 0,
  enabled_schedule_count: 1,
  unscheduled_asset_ids: [] as string[],
  detection_mode: 'automatic' as const,
}

describe('detectionReadinessMessage', () => {
  it('is reassuring and offers no action when everything is scheduled', () => {
    const message = detectionReadinessMessage(base)

    expect(message.tone).toBe('green')
    expect(message.showEnable).toBe(false)
  })

  it('warns in red and offers the fix when nothing is scheduled', () => {
    const message = detectionReadinessMessage({
      ...base,
      assets_scheduled: 0,
      assets_unscheduled: 10,
      enabled_schedule_count: 0,
      detection_mode: 'manual_only',
    })

    expect(message.tone).toBe('red')
    expect(message.showEnable).toBe(true)
    expect(message.headline.toLowerCase()).toContain('manual')
  })

  it('names how many assets are uncovered when partially scheduled', () => {
    const message = detectionReadinessMessage({
      ...base,
      assets_scheduled: 7,
      assets_unscheduled: 3,
      detection_mode: 'partial',
    })

    expect(message.tone).toBe('amber')
    expect(message.detail).toContain('3')
    expect(message.showEnable).toBe(true)
  })

  it('does not nag about scheduling when there are no assets at all', () => {
    const message = detectionReadinessMessage({
      ...base,
      assets_total: 0,
      assets_scheduled: 0,
      enabled_schedule_count: 0,
      detection_mode: 'no_assets',
    })

    expect(message.showEnable).toBe(false)
    expect(message.tone).toBe('green')
  })

  it('states the consequence, not just the state', () => {
    const message = detectionReadinessMessage({
      ...base,
      assets_scheduled: 0,
      assets_unscheduled: 10,
      enabled_schedule_count: 0,
      detection_mode: 'manual_only',
    })

    expect(message.detail.toLowerCase()).toContain('until someone')
  })
})
