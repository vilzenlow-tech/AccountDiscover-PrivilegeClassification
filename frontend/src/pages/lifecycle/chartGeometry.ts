import type { LifecycleTimeseriesPoint } from '../../api/types'

const DAY_MS = 86_400_000

export type GeometryOptions = {
  width: number
  height: number
  padding: number
}

export type Tick = { x?: number; y?: number; label: string }

export type ChartGeometry = {
  width: number
  height: number
  maxY: number
  normalPath: string
  privilegedPath: string
  xTicks: Array<{ x: number; label: string }>
  yTicks: Array<{ y: number; label: string }>
  isEmpty: boolean
}

/** Return a readable, non-zero upper bound for the chart's y axis. */
export function niceMax(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 2

  const magnitude = 10 ** Math.max(1, Math.floor(Math.log10(value)))
  return Math.ceil(value / magnitude) * magnitude
}

/** Convert normal and privileged daily counts into two stacked SVG areas. */
export function stackedAreaGeometry(
  points: LifecycleTimeseriesPoint[],
  opts: GeometryOptions,
): ChartGeometry {
  const { width, height, padding } = opts
  const emptyGeometry: ChartGeometry = {
    width,
    height,
    maxY: 1,
    normalPath: '',
    privilegedPath: '',
    xTicks: [],
    yTicks: [],
    isEmpty: true,
  }
  if (points.length === 0) return emptyGeometry

  const datedPoints = points.map((point) => ({ point, day: utcDay(point.date) }))
  const firstDay = Math.min(...datedPoints.map(({ day }) => day))
  const lastDay = Math.max(...datedPoints.map(({ day }) => day))
  const densePoints = dailyBuckets(datedPoints, firstDay, lastDay)
  const maxY = niceMax(
    Math.max(...densePoints.map(({ normal, privileged }) => normal + privileged)),
  )
  const plotWidth = width - padding * 2
  const plotHeight = height - padding * 2
  const bottom = height - padding
  const xAtDay = (day: number) =>
    firstDay === lastDay
      ? padding + plotWidth / 2
      : padding + (plotWidth * (day - firstDay)) / (lastDay - firstDay)
  const yAt = (value: number) => bottom - (plotHeight * value) / maxY

  const areaPath = (
    upper: (point: LifecycleTimeseriesPoint) => number,
    lower: (point: LifecycleTimeseriesPoint) => number,
  ): string => {
    if (densePoints.length === 1) {
      const point = densePoints[0]
      const centreX = xAtDay(firstDay)
      const halfWidth = Math.min(6, plotWidth / 2)
      const left = (centreX - halfWidth).toFixed(2)
      const right = (centreX + halfWidth).toFixed(2)
      const upperY = yAt(upper(point)).toFixed(2)
      const lowerY = yAt(lower(point)).toFixed(2)

      return `M ${left} ${upperY} L ${right} ${upperY} L ${right} ${lowerY} L ${left} ${lowerY} Z`
    }

    const upperEdge = densePoints
      .map(
        (point, index) =>
          `${index === 0 ? 'M' : 'L'} ${xAtDay(firstDay + index).toFixed(2)} ${yAt(upper(point)).toFixed(2)}`,
      )
      .join(' ')
    const lowerEdge = densePoints
      .slice()
      .reverse()
      .map((point, reverseIndex) => {
        const day = lastDay - reverseIndex
        return `L ${xAtDay(day).toFixed(2)} ${yAt(lower(point)).toFixed(2)}`
      })
      .join(' ')

    return `${upperEdge} ${lowerEdge} Z`
  }

  return {
    width,
    height,
    maxY,
    normalPath: areaPath(({ normal }) => normal, () => 0),
    privilegedPath: areaPath(
      ({ normal, privileged }) => normal + privileged,
      ({ normal }) => normal,
    ),
    xTicks: datedPoints.map(({ point, day }) => ({ x: xAtDay(day), label: point.date })),
    yTicks: [0, maxY / 2, maxY].map((value) => ({
      y: yAt(value),
      label: String(Math.round(value)),
    })),
    isEmpty: false,
  }
}

function utcDay(date: string): number {
  return Date.parse(`${date}T00:00:00.000Z`) / DAY_MS
}

function dailyBuckets(
  datedPoints: Array<{ point: LifecycleTimeseriesPoint; day: number }>,
  firstDay: number,
  lastDay: number,
): LifecycleTimeseriesPoint[] {
  const suppliedByDay = new Map(datedPoints.map(({ point, day }) => [day, point]))
  const buckets: LifecycleTimeseriesPoint[] = []

  for (let day = firstDay; day <= lastDay; day += 1) {
    buckets.push(
      suppliedByDay.get(day) ?? {
        date: new Date(day * DAY_MS).toISOString().slice(0, 10),
        normal: 0,
        privileged: 0,
      },
    )
  }

  return buckets
}
