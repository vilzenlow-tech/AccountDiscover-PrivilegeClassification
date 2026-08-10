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

function seriesPath(markup: string, series: 'normal' | 'privileged'): string {
  const tag = markup.match(new RegExp(`<path(?=[^>]*data-series="${series}")[^>]*>`))?.[0]
  if (!tag) throw new Error(`Missing ${series} series path`)
  return tag.match(/ d="([^"]+)"/)?.[1] ?? ''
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

  it('renders a responsive chart with unique accessible names and a data summary', () => {
    const markup = renderChart([
      { date: '2026-08-01', normal: 3, privileged: 1 },
      { date: '2026-08-02', normal: 2, privileged: 2 },
    ])

    expect(markup).toContain('class="overflow-x-auto')
    expect(markup).toContain('viewBox="0 0 720 220"')
    expect(markup).toContain('width="720"')
    expect(markup).toContain('height="220"')
    expect(markup).toContain('class="block h-auto w-full min-w-[45rem]"')

    const labelledBy = markup.match(/aria-labelledby="([^"]+)"/)?.[1].split(' ') ?? []
    expect(labelledBy).toHaveLength(2)
    expect(markup).toContain(`<title id="${labelledBy[0]}">Account creations over time</title>`)
    expect(markup).toContain(`<desc id="${labelledBy[1]}">`)
    expect(markup).toContain(
      '2026-08-01 to 2026-08-02: 5 normal account creations and 3 privileged (PID) account creations.',
    )
  })

  it('provides every supplied daily value as an equivalent text table', () => {
    const markup = renderChart([
      { date: '2026-08-01', normal: 3, privileged: 1 },
      { date: '2026-08-03', normal: 2, privileged: 4 },
    ])

    expect(markup).toContain('<table class="sr-only">')
    expect(markup).toContain('<th scope="col">Date</th>')
    expect(markup).toContain('<th scope="col">Normal accounts</th>')
    expect(markup).toContain('<th scope="col">Privileged (PID) accounts</th>')
    expect(markup).toMatch(/<tr><th scope="row">2026-08-01<\/th><td>3<\/td><td>1<\/td><\/tr>/)
    expect(markup).toMatch(/<tr><th scope="row">2026-08-03<\/th><td>2<\/td><td>4<\/td><\/tr>/)
  })

  it('uses non-color encodings and keeps normal below privileged in the SVG and legend', () => {
    const markup = renderChart([
      { date: '2026-08-01', normal: 3, privileged: 1 },
      { date: '2026-08-02', normal: 2, privileged: 2 },
    ])
    const normalTag = markup.match(/<path(?=[^>]*data-series="normal")[^>]*>/)?.[0] ?? ''
    const privilegedTag = markup.match(/<path(?=[^>]*data-series="privileged")[^>]*>/)?.[0] ?? ''
    const hatchId = privilegedTag.match(/fill="url\(#([^)]*)\)"/)?.[1]

    expect(normalTag).toContain('data-layer="1"')
    expect(normalTag).toContain('fill="#dbeafe"')
    expect(normalTag).toContain('stroke="#1d4ed8"')
    expect(privilegedTag).toContain('data-layer="2"')
    expect(privilegedTag).toContain('stroke="#b91c1c"')
    expect(hatchId).toBeTruthy()
    expect(markup).toContain(`<pattern id="${hatchId}"`)
    expect(markup.indexOf(normalTag)).toBeLessThan(markup.indexOf(privilegedTag))
    expect(seriesPath(markup, 'normal')).toBe(
      'M 28.00 142.80 L 692.00 159.20 L 692.00 192.00 L 28.00 192.00 Z',
    )
    expect(seriesPath(markup, 'privileged')).toBe(
      'M 28.00 126.40 L 692.00 126.40 L 692.00 159.20 L 28.00 142.80 Z',
    )
    expect(markup).toContain('data-legend-series="normal" data-encoding="solid"')
    expect(markup).toContain('data-legend-series="privileged" data-encoding="hatch"')
  })

  it.each([
    {
      label: 'privileged-only',
      points: [
        { date: '2026-08-01', normal: 0, privileged: 4 },
        { date: '2026-08-02', normal: 0, privileged: 4 },
      ],
      summary: '0 normal account creations and 8 privileged (PID) account creations.',
      normalPath: 'M 28.00 192.00 L 692.00 192.00 L 692.00 192.00 L 28.00 192.00 Z',
      privilegedPath: 'M 28.00 126.40 L 692.00 126.40 L 692.00 192.00 L 28.00 192.00 Z',
    },
    {
      label: 'normal-only',
      points: [
        { date: '2026-08-01', normal: 4, privileged: 0 },
        { date: '2026-08-02', normal: 4, privileged: 0 },
      ],
      summary: '8 normal account creations and 0 privileged (PID) account creations.',
      normalPath: 'M 28.00 126.40 L 692.00 126.40 L 692.00 192.00 L 28.00 192.00 Z',
      privilegedPath: 'M 28.00 126.40 L 692.00 126.40 L 692.00 126.40 L 28.00 126.40 Z',
    },
  ])('keeps the series mapping accurate for $label data', ({ points, summary, normalPath, privilegedPath }) => {
    const markup = renderChart(points)

    expect(markup).toContain(summary)
    expect(seriesPath(markup, 'normal')).toBe(normalPath)
    expect(seriesPath(markup, 'privileged')).toBe(privilegedPath)
  })

  it('uses distinct IDs when two charts are rendered together', () => {
    const points = [{ date: '2026-08-01', normal: 1, privileged: 1 }]
    const markup = renderToStaticMarkup(
      createElement('div', null, createElement(LifecycleChart, { points }), createElement(LifecycleChart, { points })),
    )
    const labelledBy = [...markup.matchAll(/aria-labelledby="([^"]+)"/g)].map((match) => match[1])
    const patternIds = [...markup.matchAll(/<pattern id="([^"]+)"/g)].map((match) => match[1])

    expect(new Set(labelledBy).size).toBe(2)
    expect(new Set(patternIds).size).toBe(2)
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
    expect(markup).toContain('Point-in-time freshness as of 2026-08-08T12:00:00Z')
    expect(markup).toContain('Counts are observations from completed scans')
  })

  it('qualifies complete current freshness without claiming historical window coverage', () => {
    const markup = renderCoverage(COMPLETE_COVERAGE)

    expect(markup).toContain('data-coverage-basis="latest_eligible_account_enumeration_freshness"')
    expect(markup).toContain('Point-in-time freshness as of 2026-08-08T12:00:00Z')
    expect(markup).toContain('10 of 10 assets have an eligible scan within 7 days')
    expect(markup).toContain('Latest eligible account-enumeration scan per asset.')
    expect(markup).toContain('does not prove every asset was observed throughout the lifecycle window')
    expect(markup).toContain('Counts are observations from completed scans')
    expect(markup).not.toContain('cover the full estate')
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

    expect(markup).toContain('<strong>2</strong> of 10 assets are outside current freshness')
    expect(markup).toContain('(1 never scanned)')
    expect(markup).toContain('Coverage is 80%')
    expect(markup).toContain('does not prove every asset was observed throughout the lifecycle window')
    expect(markup).toContain('Counts are observations from completed scans')
  })

  it('does not claim an asset was never scanned when all stale assets were scanned before', () => {
    const markup = renderCoverage({
      ...COMPLETE_COVERAGE,
      assets_in_sla: 7,
      assets_stale: 3,
      coverage_pct: 70,
      stale_asset_ids: ['asset-1', 'asset-2', 'asset-3'],
    })

    expect(markup).toContain('<strong>3</strong> of 10 assets are outside current freshness')
    expect(markup).toContain('Coverage is 70%')
    expect(markup).not.toContain('never scanned')
  })
})
