import { useId } from 'react'

import type { LifecycleTimeseriesPoint } from '../../api/types'
import { stackedAreaGeometry } from './chartGeometry'

const WIDTH = 720
const HEIGHT = 220
const PADDING = 28

/**
 * Presentation for the unit-tested lifecycle geometry. The scroll container
 * keeps axis labels readable on narrow screens without escaping its panel.
 */
export default function LifecycleChart({ points }: { points: LifecycleTimeseriesPoint[] }) {
  const chartId = useId()
  const titleId = `${chartId}-title`
  const descriptionId = `${chartId}-description`
  const hatchId = `${chartId}-privileged-hatch`
  const geometry = stackedAreaGeometry(points, {
    width: WIDTH,
    height: HEIGHT,
    padding: PADDING,
  })
  const hasCreations = points.some(({ normal, privileged }) => normal + privileged > 0)

  if (geometry.isEmpty || !hasCreations) {
    return (
      <div className="px-4 py-10 text-center text-sm text-slate-500">
        No account creations recorded in this window.
      </div>
    )
  }

  const labelStep = Math.ceil(geometry.xTicks.length / 8)
  const dates = points.map(({ date }) => date).sort()
  const totals = points.reduce(
    (sum, point) => ({
      normal: sum.normal + point.normal,
      privileged: sum.privileged + point.privileged,
    }),
    { normal: 0, privileged: 0 },
  )
  const summary = `${dates[0]} to ${dates[dates.length - 1]}: ${totals.normal} normal account creations and ${totals.privileged} privileged (PID) account creations.`

  return (
    <div className="overflow-x-auto px-4 py-4">
      <svg
        className="block h-auto w-full min-w-[45rem]"
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        width={WIDTH}
        height={HEIGHT}
        role="img"
        aria-labelledby={`${titleId} ${descriptionId}`}
      >
        <title id={titleId}>Account creations over time</title>
        <desc id={descriptionId}>{summary}</desc>
        <defs>
          <pattern id={hatchId} width="8" height="8" patternUnits="userSpaceOnUse">
            <rect width="8" height="8" fill="#fee2e2" />
            <path d="M -2 2 L 2 -2 M 0 8 L 8 0 M 6 10 L 10 6" stroke="#b91c1c" strokeWidth="2" />
          </pattern>
        </defs>

        {geometry.yTicks.map((tick, index) => (
          <g key={`y-${tick.label}-${index}`}>
            <line
              x1={PADDING}
              x2={WIDTH - PADDING}
              y1={tick.y}
              y2={tick.y}
              stroke="#e2e8f0"
              strokeWidth={1}
            />
            <text x={4} y={tick.y + 4} fontSize={10} fill="#64748b">
              {tick.label}
            </text>
          </g>
        ))}

        <path
          data-series="normal"
          data-layer="1"
          fill="#dbeafe"
          stroke="#1d4ed8"
          strokeWidth={2}
          d={geometry.normalPath}
        />
        <path
          data-series="privileged"
          data-layer="2"
          fill={`url(#${hatchId})`}
          stroke="#b91c1c"
          strokeWidth={2}
          d={geometry.privilegedPath}
        />

        {geometry.xTicks.map((tick, index) =>
          index % labelStep === 0 ? (
            <text
              key={`${tick.label}-${index}`}
              x={tick.x}
              y={HEIGHT - 6}
              fontSize={10}
              fill="#64748b"
              textAnchor="middle"
            >
              {tick.label.slice(5)}
            </text>
          ) : null,
        )}
      </svg>

      <table className="sr-only">
        <caption>Account creations by supplied date</caption>
        <thead>
          <tr>
            <th scope="col">Date</th>
            <th scope="col">Normal accounts</th>
            <th scope="col">Privileged (PID) accounts</th>
          </tr>
        </thead>
        <tbody>
          {points.map((point, index) => (
            <tr key={`${point.date}-${index}`}>
              <th scope="row">{point.date}</th>
              <td>{point.normal}</td>
              <td>{point.privileged}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <div className="mt-2 flex flex-wrap gap-4 px-1 text-xs text-slate-600">
        <span data-legend-series="normal" data-encoding="solid" className="flex items-center gap-1.5">
          <svg aria-hidden="true" className="h-3 w-4" viewBox="0 0 16 12">
            <rect x="1" y="1" width="14" height="10" fill="#dbeafe" stroke="#1d4ed8" strokeWidth="2" />
          </svg>
          Normal accounts
        </span>
        <span data-legend-series="privileged" data-encoding="hatch" className="flex items-center gap-1.5">
          <svg aria-hidden="true" className="h-3 w-4" viewBox="0 0 16 12">
            <rect x="1" y="1" width="14" height="10" fill="#fee2e2" stroke="#b91c1c" strokeWidth="2" />
            <path d="M 1 8 L 7 2 M 6 11 L 15 2 M 12 11 L 15 8" stroke="#b91c1c" strokeWidth="1.5" />
          </svg>
          Privileged (PID)
        </span>
      </div>
    </div>
  )
}
