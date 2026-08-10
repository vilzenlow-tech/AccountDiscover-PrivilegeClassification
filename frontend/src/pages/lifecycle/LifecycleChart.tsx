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

  return (
    <div className="overflow-x-auto px-4 py-4">
      <svg
        className="block min-w-[36rem]"
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        width="100%"
        height={HEIGHT}
        role="img"
        aria-labelledby="lifecycle-chart-title lifecycle-chart-description"
      >
        <title id="lifecycle-chart-title">Account creations over time</title>
        <desc id="lifecycle-chart-description">
          Daily account creations split into normal accounts and privileged PID accounts.
        </desc>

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
          fill="#bfdbfe"
          stroke="#60a5fa"
          strokeWidth={1}
          d={geometry.normalPath}
        />
        <path
          fill="#fecaca"
          stroke="#ef4444"
          strokeWidth={1}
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

      <div className="mt-2 flex flex-wrap gap-4 px-1 text-xs text-slate-600">
        <span className="flex items-center gap-1.5">
          <span
            aria-hidden="true"
            className="inline-block h-2.5 w-2.5 rounded-sm bg-blue-200 ring-1 ring-blue-400"
          />
          Normal accounts
        </span>
        <span className="flex items-center gap-1.5">
          <span
            aria-hidden="true"
            className="inline-block h-2.5 w-2.5 rounded-sm bg-red-200 ring-1 ring-red-500"
          />
          Privileged (PID)
        </span>
      </div>
    </div>
  )
}
