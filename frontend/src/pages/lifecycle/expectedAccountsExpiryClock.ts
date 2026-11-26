import { useEffect, useMemo, useState } from 'react'

import type { ExpectedAccountRule } from '../../api/types'

// Browsers clamp larger delays inconsistently; re-arm long expiries below the signed 32-bit limit.
export const MAX_EXPIRY_TIMER_DELAY_MS = 2_147_000_000

export function useExpectedAccountsNow(rules: ExpectedAccountRule[]): Date {
  const [nowMs, setNowMs] = useState(() => Date.now())

  useEffect(() => {
    const synchronization = window.setTimeout(() => setNowMs(Date.now()), 0)
    return () => window.clearTimeout(synchronization)
  }, [rules])

  useEffect(() => {
    let nearestExpiry = Number.POSITIVE_INFINITY
    for (const rule of rules) {
      if (!rule.active || !rule.expires_at) continue
      const expiry = new Date(rule.expires_at).valueOf()
      if (Number.isFinite(expiry) && expiry > nowMs) {
        nearestExpiry = Math.min(nearestExpiry, expiry)
      }
    }
    if (!Number.isFinite(nearestExpiry)) return

    const fullDelay = nearestExpiry - nowMs
    const delay = Math.min(fullDelay, MAX_EXPIRY_TIMER_DELAY_MS)
    const timer = window.setTimeout(() => {
      setNowMs(delay === fullDelay ? Math.max(Date.now(), nearestExpiry) : Date.now())
    }, delay)
    return () => window.clearTimeout(timer)
  }, [nowMs, rules])

  return useMemo(() => new Date(nowMs), [nowMs])
}
