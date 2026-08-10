import type { LifecycleCoverage } from '../../api/types'
import { InlineAlert } from '../../components/ui'

/** Keep lifecycle counts honest by presenting their scan coverage beside them. */
export default function CoverageNotice({ coverage }: { coverage: LifecycleCoverage }) {
  if (coverage.assets_total === 0) {
    return <InlineAlert tone="slate">No assets are registered, so nothing has been scanned.</InlineAlert>
  }

  if (coverage.assets_stale === 0) {
    return (
      <InlineAlert tone="green">
        All {coverage.assets_total} assets scanned within {coverage.sla_days} days — counts below
        cover the full estate.
      </InlineAlert>
    )
  }

  return (
    <InlineAlert tone="amber">
      <strong>{coverage.assets_stale}</strong> of {coverage.assets_total} assets have no successful
      scan in the last {coverage.sla_days} days
      {coverage.assets_never_scanned > 0
        ? ` (${coverage.assets_never_scanned} never scanned)`
        : ''}
      . Coverage is {coverage.coverage_pct}% — the counts below describe only what was scanned, not
      the whole estate.
    </InlineAlert>
  )
}
