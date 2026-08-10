import type { LifecycleCoverage } from '../../api/types'
import { InlineAlert } from '../../components/ui'

/** Keep lifecycle counts honest by presenting their scan coverage beside them. */
export default function CoverageNotice({ coverage }: { coverage: LifecycleCoverage }) {
  const qualification = (
    <span className="mt-1 block text-xs opacity-90">
      {coverage.basis_definition} This point-in-time status does not prove every asset was observed
      throughout the lifecycle window. Counts are observations from completed scans, not continuous
      monitoring of the whole estate.
    </span>
  )

  if (coverage.assets_total === 0) {
    return (
      <div data-coverage-basis={coverage.basis}>
        <InlineAlert tone="slate">
          Point-in-time freshness as of {coverage.as_of}: No assets are registered, so nothing has
          been scanned.
          {qualification}
        </InlineAlert>
      </div>
    )
  }

  if (coverage.assets_stale === 0) {
    return (
      <div data-coverage-basis={coverage.basis}>
        <InlineAlert tone="green">
          Point-in-time freshness as of {coverage.as_of}: {coverage.assets_in_sla} of{' '}
          {coverage.assets_total} assets have an eligible scan within {coverage.sla_days} days.
          {qualification}
        </InlineAlert>
      </div>
    )
  }

  return (
    <div data-coverage-basis={coverage.basis}>
      <InlineAlert tone="amber">
        Point-in-time freshness as of {coverage.as_of}: <strong>{coverage.assets_stale}</strong> of{' '}
        {coverage.assets_total} assets are outside current freshness ({coverage.sla_days} days)
        {coverage.assets_never_scanned > 0
          ? ` (${coverage.assets_never_scanned} never scanned)`
          : ''}
        . Coverage is {coverage.coverage_pct}%.
        {qualification}
      </InlineAlert>
    </div>
  )
}
