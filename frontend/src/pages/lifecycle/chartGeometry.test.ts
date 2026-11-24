import { describe, expect, it } from 'vitest'

import { niceMax, stackedAreaGeometry } from './chartGeometry'

const OPTS = { width: 600, height: 200, padding: 20 }

describe('niceMax', () => {
  it('keeps an all-zero series from collapsing its axis', () => {
    expect(niceMax(0)).toBeGreaterThan(0)
  })

  it('rounds values up to readable decimal bounds', () => {
    expect(niceMax(7)).toBe(10)
    expect(niceMax(11)).toBe(20)
    expect(niceMax(23)).toBe(30)
  })

  it('does not reduce the axis bound as the data maximum grows', () => {
    expect(niceMax(5)).toBeLessThanOrEqual(niceMax(50))
  })
})

describe('stackedAreaGeometry', () => {
  it('flags an empty series instead of producing paths', () => {
    const geometry = stackedAreaGeometry([], OPTS)

    expect(geometry.isEmpty).toBe(true)
    expect(geometry.normalPath).toBe('')
    expect(geometry.privilegedPath).toBe('')
  })

  it('gives a single point a visible, centred twelve-pixel footprint', () => {
    const geometry = stackedAreaGeometry(
      [{ date: '2026-08-01', normal: 3, privileged: 1 }],
      OPTS,
    )

    const normalXs = allX(geometry.normalPath)
    const privilegedXs = allX(geometry.privilegedPath)

    expect(geometry.isEmpty).toBe(false)
    expect(geometry.normalPath).not.toMatch(/NaN|Infinity/)
    expect(geometry.privilegedPath).not.toMatch(/NaN|Infinity/)
    expect(Math.max(...normalXs) - Math.min(...normalXs)).toBeCloseTo(12, 2)
    expect((Math.max(...normalXs) + Math.min(...normalXs)) / 2).toBeCloseTo(
      OPTS.width / 2,
      2,
    )
    expect(Math.max(...privilegedXs) - Math.min(...privilegedXs)).toBeCloseTo(12, 2)
  })

  it('scales the y axis to the stacked total', () => {
    const geometry = stackedAreaGeometry(
      [{ date: '2026-08-01', normal: 6, privileged: 6 }],
      OPTS,
    )

    expect(geometry.maxY).toBeGreaterThanOrEqual(12)
  })

  it('places the privileged band above the normal band', () => {
    const geometry = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 2, privileged: 2 },
        { date: '2026-08-02', normal: 2, privileged: 2 },
      ],
      OPTS,
    )

    expect(firstY(geometry.privilegedPath)).toBeLessThan(firstY(geometry.normalPath))
  })

  it('spreads points across the padded plot width in series order', () => {
    const geometry = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 1, privileged: 0 },
        { date: '2026-08-02', normal: 1, privileged: 0 },
        { date: '2026-08-03', normal: 1, privileged: 0 },
      ],
      OPTS,
    )
    const xs = allX(geometry.normalPath)

    expect(xs[0]).toBeCloseTo(OPTS.padding, 1)
    expect(Math.max(...xs)).toBeCloseTo(OPTS.width - OPTS.padding, 1)
  })

  it('keeps path coordinates inside the padded plot area', () => {
    const geometry = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 10, privileged: 5 },
        { date: '2026-08-02', normal: 1, privileged: 0 },
      ],
      OPTS,
    )

    for (const { x, y } of coords(geometry.privilegedPath)) {
      expect(x).toBeGreaterThanOrEqual(OPTS.padding - 0.01)
      expect(x).toBeLessThanOrEqual(OPTS.width - OPTS.padding + 0.01)
      expect(y).toBeGreaterThanOrEqual(OPTS.padding - 0.01)
      expect(y).toBeLessThanOrEqual(OPTS.height - OPTS.padding + 0.01)
    }
  })

  it('returns one date-labelled x tick per point', () => {
    const geometry = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 1, privileged: 0 },
        { date: '2026-08-02', normal: 1, privileged: 0 },
      ],
      OPTS,
    )

    expect(geometry.xTicks).toEqual([
      { x: OPTS.padding, label: '2026-08-01' },
      { x: OPTS.width - OPTS.padding, label: '2026-08-02' },
    ])
  })

  it('positions supplied-date ticks by UTC calendar distance', () => {
    const geometry = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 2, privileged: 0 },
        { date: '2026-08-02', normal: 3, privileged: 0 },
        { date: '2026-08-30', normal: 4, privileged: 0 },
      ],
      OPTS,
    )

    expect(geometry.xTicks).toHaveLength(3)
    expect(geometry.xTicks.map(({ label }) => label)).toEqual([
      '2026-08-01',
      '2026-08-02',
      '2026-08-30',
    ])
    expect(geometry.xTicks[0].x).toBeCloseTo(OPTS.padding, 2)
    expect(geometry.xTicks[2].x).toBeCloseTo(OPTS.width - OPTS.padding, 2)
    expect(geometry.xTicks[1].x - geometry.xTicks[0].x).toBeLessThan(
      geometry.xTicks[2].x - geometry.xTicks[1].x,
    )
  })

  it('inserts zero-valued daily buckets between sparse observations', () => {
    const geometry = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 2, privileged: 1 },
        { date: '2026-08-02', normal: 3, privileged: 1 },
        { date: '2026-08-30', normal: 4, privileged: 1 },
      ],
      OPTS,
    )
    const normalUpperEdge = coords(geometry.normalPath).slice(0, 30)
    const privilegedUpperEdge = coords(geometry.privilegedPath).slice(0, 30)

    expect(normalUpperEdge).toHaveLength(30)
    expect(privilegedUpperEdge).toHaveLength(30)
    expect(normalUpperEdge[2].y).toBeCloseTo(OPTS.height - OPTS.padding, 2)
    expect(privilegedUpperEdge[2].y).toBeCloseTo(OPTS.height - OPTS.padding, 2)
    expect(normalUpperEdge[29].y).toBeLessThan(OPTS.height - OPTS.padding)
  })

  it('returns bottom, midpoint, and top y ticks within the padded plot', () => {
    const geometry = stackedAreaGeometry(
      [{ date: '2026-08-01', normal: 7, privileged: 3 }],
      OPTS,
    )

    expect(geometry.yTicks).toEqual([
      { y: OPTS.height - OPTS.padding, label: '0' },
      { y: OPTS.height / 2, label: '5' },
      { y: OPTS.padding, label: '10' },
    ])
  })

  it('handles an all-zero series without non-finite coordinates', () => {
    const geometry = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 0, privileged: 0 },
        { date: '2026-08-02', normal: 0, privileged: 0 },
      ],
      OPTS,
    )

    expect(geometry.maxY).toBeGreaterThan(0)
    expect(geometry.normalPath).not.toMatch(/NaN|Infinity/)
    expect(geometry.privilegedPath).not.toMatch(/NaN|Infinity/)
    expect(new Set(geometry.yTicks.map(({ label }) => label)).size).toBe(
      geometry.yTicks.length,
    )
  })

  it('closes both paths so they render as filled areas', () => {
    const geometry = stackedAreaGeometry(
      [
        { date: '2026-08-01', normal: 1, privileged: 1 },
        { date: '2026-08-02', normal: 2, privileged: 1 },
      ],
      OPTS,
    )

    expect(geometry.normalPath.trim().endsWith('Z')).toBe(true)
    expect(geometry.privilegedPath.trim().endsWith('Z')).toBe(true)
  })
})

function coords(path: string): Array<{ x: number; y: number }> {
  return [...path.matchAll(/[ML]\s*(-?[\d.]+)\s+(-?[\d.]+)/g)].map((match) => ({
    x: Number(match[1]),
    y: Number(match[2]),
  }))
}

function firstY(path: string): number {
  return coords(path)[0].y
}

function allX(path: string): number[] {
  return coords(path).map(({ x }) => x)
}
