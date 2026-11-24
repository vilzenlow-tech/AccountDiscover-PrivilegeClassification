import type { ConnectorAgentJob } from '../../api/types'
import type { AgentJobResultResponse } from '../../api/agentScanTypes'
import { InlineAlert, StatusBadge } from '../../components/ui'

interface Props {
  job: Pick<ConnectorAgentJob, 'id' | 'status' | 'targets_done' | 'targets_failed' | 'targets_total'> & Partial<ConnectorAgentJob>
  result?: AgentJobResultResponse
  resultError?: string
}

export default function AgentJobResult({ job, result, resultError }: Props) {
  return <section id={`agent-job-${job.id}`} className="space-y-3 border-t border-slate-200 p-4">
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <strong>Enrolled-agent job</strong><a className="break-all text-blue-700 underline" href={`#agent-job-${job.id}`}>{job.id}</a><StatusBadge value={job.status} />
    </div>
    <p className="text-sm text-slate-600">{job.targets_done} done · {job.targets_failed} failed · {job.targets_total} targets{job.progress_message ? ` · ${job.progress_message}` : ''}</p>
    {job.error_message && <InlineAlert tone="red">{job.error_message}</InlineAlert>}
    {resultError && <InlineAlert tone="red">{resultError}</InlineAlert>}
    {!result && !resultError && <p className="text-sm text-slate-600">No uploaded evidence is available for this job yet.</p>}
    {result && <>
      <p className="text-sm text-slate-600">This upload: {result.accounts_discovered} accounts · {result.assets_scanned} assets · {result.is_complete ? 'Upload complete' : 'Upload incomplete'} · {result.processed_at ? `Processed ${new Date(result.processed_at).toLocaleString()}` : 'Processing pending'}</p>
      {result.processing_error && <InlineAlert tone="red">Result ingestion failed: {result.processing_error}</InlineAlert>}
      {(result.payload.target_results ?? []).map((target, index) => <article key={`${target.asset_id}-${index}`} className="space-y-2 rounded-md border border-slate-200 p-3 text-sm">
        <div className="flex flex-wrap gap-2"><strong>{target.hostname || target.ip_address || target.asset_id}</strong><StatusBadge value={target.status} /></div>
        <p>{target.platform} · {target.execution_mode ?? 'legacy local'}{target.port ? ` · port ${target.port}` : ''}{target.instance ? ` · instance ${target.instance}` : ''}{target.collector_version ? ` · collector ${target.collector_version}` : ''}</p>
        <p>{target.accounts?.length ?? 'unreported'} accounts · {target.probes?.length ?? 'unreported'} probes · {target.password_policies?.length ?? 'unreported'} policies</p>
        {(target.started_at || target.completed_at) && <p>{target.started_at ?? '—'} → {target.completed_at ?? '—'}{target.duration_ms != null ? ` · ${target.duration_ms} ms` : ''}</p>}
        {target.coverage && <ul className="flex flex-wrap gap-x-4 gap-y-1">{Object.entries(target.coverage).map(([section, status]) => <li key={section}>{section}: {status}</li>)}</ul>}
        {!Object.keys(target.coverage ?? {}).length && <InlineAlert tone="amber">Coverage was not reported; completeness has not been established.</InlineAlert>}
        {target.status === 'partial_success' && <InlineAlert tone="amber">Partial evidence: review coverage and warnings before accepting this scan.</InlineAlert>}
        {target.warnings?.map((warning, i) => <InlineAlert tone="amber" key={i}>{warning}</InlineAlert>)}
        {(target.error_message || target.error_code) && <InlineAlert tone="red">{[target.error_code, target.error_message].filter(Boolean).join(': ')}</InlineAlert>}
        <details><summary className="cursor-pointer text-blue-700">View uploaded target evidence</summary><pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap rounded bg-slate-50 p-3 text-xs">{JSON.stringify(target, null, 2)}</pre></details>
      </article>)}
    </>}
  </section>
}
