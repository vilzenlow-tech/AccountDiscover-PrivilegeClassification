import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'

import type { LifecycleCoverage, LifecycleTimeseriesPoint } from '../../api/types'
import CoverageNotice from './CoverageNotice'
import LifecycleChart from './LifecycleChart'

const COMPLETE_COVERAGE: LifecycleCoverage = {
  as_of: '2026-08-08T12:00:00Z',
  basis: 'latest_eligible_account_enumeration_freshness',
  basis_definition: 'Latest eligible account-enumeration scan per asset.',
  sla_days: 7,
  assets_total: 10,
  assets_in_sla: 10,
  assets_stale: 0,
  assets_never_scanned: 0,
  coverage_pct: 100,
  stale_asset_ids: [],
}

function renderChart(points: LifecycleTimeseriesPoint[]): string {
  return renderToStaticMarkup(createElement(LifecycleChart, { points }))
}

function renderCoverage(coverage: LifecycleCoverage): string {
  return renderToStaticMarkup(createElement(CoverageNotice, { coverage }))
}

describe('LifecycleChart', () => {
  it.each([
    ['empty', []],
    [
      'all-zero',
      [
        { date: '2026-08-01', normal: 0, privileged: 0 },
        { date: '2026-08-02', normal: 0, privileged: 0 },
      ],
    ],
  ] as const)('renders the empty state for an %s series', (_label, points) => {
    const markup = renderChart([...points])

    expect(markup).toContain('No account creations recorded in this window.')
    expect(markup).not.toContain('<svg')
  })

  it('renders an accessible responsive SVG with both account bands', () => {
    const markup = renderChart([
      { date: '2026-08-01', normal: 3, privileged: 1 },
      { date: '2026-08-02', normal: 2, privileged: 2 },
    ])

    expect(markup).toContain('class="overflow-x-auto')
    expect(markup).toContain('<svg')
    expect(markup).toContain('role="img"')
    expect(markup).toContain('aria-labelledby="lifecycle-chart-title lifecycle-chart-description"')
    expect(markup).toContain('<title id="lifecycle-chart-title">Account creations over time</title>')
    expect(markup).toContain('viewBox="0 0 720 220"')
    expect(markup).toContain('width="100%"')
    expect(markup).toContain('class="block min-w-[36rem]"')
    expect(markup).toMatch(/<path[^>]+fill="#bfdbfe"[^>]+d="M [^"]+ Z"/)
    expect(markup).toMatch(/<path[^>]+fill="#fecaca"[^>]+d="M [^"]+ Z"/)
    expect(markup).toContain('Normal accounts')
    expect(markup).toContain('Privileged (PID)')
  })
})

describe('CoverageNotice', () => {
  it('explains that zero registered assets means no scan coverage', () => {
    const markup = renderCoverage({
      ...COMPLETE_COVERAGE,
      assets_total: 0,
      assets_in_sla: 0,
      coverage_pct: 0,
    })

    expect(markup).toContain('No assets are registered, so nothing has been scanned.')
  })

  it('states when coverage includes the full estate', () => {
    const markup = renderCoverage(COMPLETE_COVERAGE)

    expect(markup).toContain('All 10 assets scanned within 7 days')
    expect(markup).toContain('counts below cover the full estate')
  })

  it('keeps stale, never-scanned, and coverage counts together', () => {
    const markup = renderCoverage({
      ...COMPLETE_COVERAGE,
      assets_in_sla: 8,
      assets_stale: 2,
      assets_never_scanned: 1,
      coverage_pct: 80,
      stale_asset_ids: ['asset-1', 'asset-2'],
    })

    expect(markup).toContain('<strong>2</strong> of 10 assets')
    expect(markup).toContain('(1 never scanned)')
    expect(markup).toContain('Coverage is 80%')
    expect(markup).toContain('only what was scanned, not the whole estate')
  })

  it('does not claim an asset was never scanned when all stale assets were scanned before', () => {
    const markup = renderCoverage({
      ...COMPLETE_COVERAGE,
      assets_in_sla: 7,
      assets_stale: 3,
      coverage_pct: 70,
      stale_asset_ids: ['asset-1', 'asset-2', 'asset-3'],
    })

    expect(markup).toContain('<strong>3</strong> of 10 assets')
    expect(markup).toContain('Coverage is 70%')
    expect(markup).not.toContain('never scanned')
  })
})
