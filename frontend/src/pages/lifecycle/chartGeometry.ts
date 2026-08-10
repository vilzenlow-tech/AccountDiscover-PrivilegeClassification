import type { LifecycleTimeseriesPoint } from '../../api/types'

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
  if (!Number.isFinite(value) || value <= 0) return 1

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

  const maxY = niceMax(Math.max(...points.map(({ normal, privileged }) => normal + privileged)))
  const plotWidth = width - padding * 2
  const plotHeight = height - padding * 2
  const bottom = height - padding
  const xAt = (index: number) =>
    points.length === 1
      ? padding + plotWidth / 2
      : padding + (plotWidth * index) / (points.length - 1)
  const yAt = (value: number) => bottom - (plotHeight * value) / maxY

  const areaPath = (
    upper: (point: LifecycleTimeseriesPoint) => number,
    lower: (point: LifecycleTimeseriesPoint) => number,
  ): string => {
    const upperEdge = points
      .map(
        (point, index) =>
          `${index === 0 ? 'M' : 'L'} ${xAt(index).toFixed(2)} ${yAt(upper(point)).toFixed(2)}`,
      )
      .join(' ')
    const lowerEdge = points
      .slice()
      .reverse()
      .map((point, reverseIndex) => {
        const index = points.length - 1 - reverseIndex
        return `L ${xAt(index).toFixed(2)} ${yAt(lower(point)).toFixed(2)}`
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
    xTicks: points.map(({ date }, index) => ({ x: xAt(index), label: date })),
    yTicks: [0, maxY / 2, maxY].map((value) => ({
      y: yAt(value),
      label: String(Math.round(value)),
    })),
    isEmpty: false,
  }
}
