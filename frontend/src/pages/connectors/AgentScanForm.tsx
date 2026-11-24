import { useRef, useState } from 'react'
import type { Asset, ConnectorAgent, ConnectorAgentJob, ScanType } from '../../api/types'
import type { AgentCapabilities, AgentCapability, AgentScanDispatch } from '../../api/agentScanTypes'
import { ActionButton, Field, InlineAlert, NativeSelect, apiErrorMessage } from '../../components/ui'

interface Props {
  agent: ConnectorAgent
  assets: Asset[]
  capabilities?: AgentCapabilities
  onDispatch: (body: AgentScanDispatch) => Promise<ConnectorAgentJob | null>
}
const legacyCapability: AgentCapability = {
  platform: 'rhel', modes: ['local'], scan_types: ['basic_discovery'], available: true,
}
const label = (value: string) => value.replace(/_/g, ' ')

export default function AgentScanForm({ agent, assets, capabilities, onDispatch }: Props) {
  const [platformChoice, setPlatform] = useState('')
  const [modeChoice, setMode] = useState('')
  const [assetId, setAssetId] = useState('')
  const [scanChoice, setScan] = useState('')
  const [collectPolicy, setCollectPolicy] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const submitting = useRef(false)
  const legacy = capabilities?.schema_version === 1
  const entries = legacy ? [legacyCapability] : capabilities?.capabilities ?? []
  const platforms = [...new Set(entries.map((c) => c.platform))]
  const platform = platforms.includes(platformChoice as Asset['platform']) ? platformChoice : entries.find((c) => c.available)?.platform ?? ''
  const active = entries.filter((c) => c.platform === platform && c.available)
  const modes = [...new Set(active.flatMap((c) => c.modes))]
  const mode = modes.includes(modeChoice as typeof modes[number]) ? modeChoice : modes[0] ?? ''
  const scans = [...new Set(active.filter((c) => c.modes.includes(mode as typeof modes[number])).flatMap((c) => c.scan_types))]
  const scan = scans.includes(scanChoice as ScanType) ? scanChoice as ScanType : scans[0]
  const normalize = (value?: string | null) => value?.trim().toLowerCase()
  const compatibleAssets = assets.filter((asset) => asset.discovery_enabled && asset.platform === platform && (
    mode !== 'local' || (normalize(agent.ip_address) && normalize(agent.ip_address) === normalize(asset.ip_address)) ||
    (normalize(agent.hostname) && normalize(agent.hostname) === normalize(asset.hostname))
  ))
  const selected = compatibleAssets.find((asset) => asset.id === assetId)
  const ready = Boolean(capabilities && selected && mode && scan && agent.status === 'online' && agent.is_enabled)

  async function launch() {
    if (!ready || !selected || submitting.current) return
    submitting.current = true
    setPending(true)
    setError('')
    try {
      await onDispatch({
        job_type: scan === 'basic_discovery' ? 'discovery_basic' : 'discovery_credentialed',
        payload: legacy ? {
          scan_profile: 'standard', scan_mode: 'safe',
          targets: [{ asset_id: selected.id, hostname: selected.hostname, ip_address: selected.ip_address, platform: 'rhel' }],
        } : {
          schema_version: 2, scan_profile: 'standard', scan_mode: 'safe', scan_type: scan,
          collect_password_policy: collectPolicy || scan === 'password_policy',
          targets: [{ asset_id: selected.id, execution_mode: mode as typeof modes[number] }],
        },
      })
    } catch (failure) {
      setError(apiErrorMessage(failure))
    } finally {
      submitting.current = false
      setPending(false)
    }
  }

  return <div className="space-y-3 p-4">
    <p className="text-sm text-slate-600">Run discovery through this enrolled agent. Remote targets use the asset’s stored credential; local mode inspects this agent’s host.</p>
    {legacy && <InlineAlert tone="amber">Upgrade this agent to enable database, remote OS and full discovery. Only the existing local RHEL basic scan is available.</InlineAlert>}
    {!capabilities && <InlineAlert tone="amber">Agent capabilities are unavailable. Refresh capabilities before dispatching.</InlineAlert>}
    {entries.filter((c) => !c.available).map((c, i) => <InlineAlert key={`${c.platform}-${i}`} tone="amber">{label(c.platform)} ({c.modes.join(', ')}): {c.reason || 'Scanner unavailable on this agent.'}</InlineAlert>)}
    <div className="grid gap-3 md:grid-cols-2">
      <Field label="Platform"><NativeSelect value={platform} options={platforms.map((value) => ({ value, label: label(value), disabled: !entries.some((c) => c.platform === value && c.available) }))} onChange={(value) => { setPlatform(value); setAssetId(''); setMode(''); setScan('') }} /></Field>
      <Field label="Execution mode"><NativeSelect value={mode} options={modes.map((value) => ({ value, label: value === 'local' ? 'local — agent host' : value }))} onChange={(value) => { setMode(value); setAssetId(''); setScan('') }} /></Field>
      <Field label="Asset"><NativeSelect value={selected?.id ?? ''} placeholder="Select one asset" options={compatibleAssets.map((asset) => ({ value: asset.id, label: `${asset.hostname} · ${asset.ip_address ?? 'no IP'}${asset.port ? `:${asset.port}` : ''}${asset.instance ? ` / ${asset.instance}` : ''} · ${asset.id.slice(0, 8)}` }))} onChange={setAssetId} /></Field>
      <Field label="Scan type"><NativeSelect value={scan ?? ''} options={scans.map((value) => ({ value, label: label(value) }))} onChange={setScan} /></Field>
    </div>
    {!legacy && <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={collectPolicy || scan === 'password_policy'} disabled={scan === 'password_policy'} onChange={(e) => setCollectPolicy(e.target.checked)} />Collect password policy</label>}
    {compatibleAssets.length === 0 && <InlineAlert tone="amber">No enabled asset matches this platform and execution mode.</InlineAlert>}
    {mode && mode !== 'local' && <p className="text-sm text-slate-600">Requires a stored credential for this asset and network access from the agent. The server validates credential scope before queuing.</p>}
    {(agent.status !== 'online' || !agent.is_enabled) && <InlineAlert tone="amber">The agent must be online and enabled to launch a job.</InlineAlert>}
    {error && <InlineAlert tone="red">{error}</InlineAlert>}
    <ActionButton variant="primary" disabled={!ready || pending} onClick={launch}>{pending ? 'Dispatching…' : 'Run discovery on selected asset'}</ActionButton>
  </div>
}
