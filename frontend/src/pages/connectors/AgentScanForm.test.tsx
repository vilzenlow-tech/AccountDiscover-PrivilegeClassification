import { fireEvent, render, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import AgentScanForm from './AgentScanForm'
import AgentJobResult from './AgentJobResult'

const agent = { id: 'agent-1', hostname: 'gateway', ip_address: '10.0.0.1', status: 'online', is_enabled: true }
const assets = [
  { id: 'db-1', hostname: 'oracle-server', ip_address: '10.0.0.2', platform: 'oracle_db', instance: 'service1', port: 1521, discovery_enabled: true },
  { id: 'local-1', hostname: 'gateway', ip_address: '10.0.0.1', platform: 'rhel', discovery_enabled: true },
  { id: 'remote-1', hostname: 'remote-linux', ip_address: '10.0.0.3', platform: 'rhel', discovery_enabled: true },
  { id: 'disabled-1', hostname: 'disabled-oracle', platform: 'oracle_db', discovery_enabled: false },
]
const capabilities = { schema_version: 2, capabilities: [
  { platform: 'oracle_db', modes: ['database'], scan_types: ['credentialed_discovery', 'full_discovery'], available: true },
  { platform: 'rhel', modes: ['local', 'ssh'], scan_types: ['basic_discovery', 'full_discovery'], available: true },
  { platform: 'redis', modes: ['database'], scan_types: ['credentialed_discovery'], available: false, reason: 'Redis driver missing' },
] }
const base: any = { agent, assets, capabilities, onDispatch: async () => ({ id: 'job-1' }) }

describe('enrolled agent scan', () => {
  it('filters assets by platform and local host, while SSH permits a remote asset', () => {
    render(<AgentScanForm {...base} />)
    fireEvent.change(screen.getByLabelText('Platform'), { target: { value: 'rhel' } })
    fireEvent.change(screen.getByLabelText('Execution mode'), { target: { value: 'local' } })
    expect(within(screen.getByLabelText('Asset')).queryByRole('option', { name: /remote-linux/ })).toBeNull()
    expect(within(screen.getByLabelText('Asset')).getByRole('option', { name: /gateway/ })).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Execution mode'), { target: { value: 'ssh' } })
    expect(within(screen.getByLabelText('Asset')).getByRole('option', { name: /remote-linux/ })).toBeInTheDocument()
  })

  it('dispatches only asset references and prevents a second submission while awaiting the server', () => {
    const onDispatch = vi.fn(() => new Promise(() => {}))
    render(<AgentScanForm {...base} onDispatch={onDispatch} />)
    fireEvent.change(screen.getByLabelText('Platform'), { target: { value: 'oracle_db' } })
    fireEvent.change(screen.getByLabelText('Asset'), { target: { value: 'db-1' } })
    fireEvent.change(screen.getByLabelText('Scan type'), { target: { value: 'full_discovery' } })
    fireEvent.click(screen.getByLabelText('Collect password policy'))
    const button = screen.getByRole('button', { name: 'Run discovery on selected asset' })
    fireEvent.click(button); fireEvent.click(button)
    expect(onDispatch).toHaveBeenCalledTimes(1)
    expect(onDispatch).toHaveBeenCalledWith({ job_type: 'discovery_credentialed', payload: {
      schema_version: 2, scan_profile: 'standard', scan_mode: 'safe', scan_type: 'full_discovery',
      collect_password_policy: true, targets: [{ asset_id: 'db-1', execution_mode: 'database' }],
    } })
    expect(button).toBeDisabled()
    expect(screen.queryByRole('option', { name: /disabled-oracle/ })).toBeNull()
  })

  it('shows unavailable capability reasons and blocks offline agents', () => {
    render(<AgentScanForm {...base} agent={{ ...agent, status: 'offline' }} />)
    expect(screen.getByText(/Redis driver missing/)).toBeInTheDocument()
    expect(screen.getByRole('option', { name: /redis/i })).toBeDisabled()
    fireEvent.change(screen.getByLabelText('Asset'), { target: { value: 'db-1' } })
    expect(screen.getByRole('button', { name: /Run discovery/ })).toBeDisabled()
  })

  it('limits an old agent to the existing local RHEL basic scan', () => {
    render(<AgentScanForm {...base} capabilities={{ schema_version: 1, capabilities: [] }} />)
    expect(screen.queryByRole('option', { name: /oracle/i })).toBeNull()
    expect(screen.queryByRole('option', { name: /full discovery/i })).toBeNull()
    expect(screen.getByText(/Upgrade.*agent/i)).toBeInTheDocument()
  })

  it('shows job-specific partial coverage, evidence counts and a submitted job link', () => {
    render(<AgentJobResult job={{ id: 'job-1', status: 'partial_success', targets_done: 1, targets_failed: 0, targets_total: 1 }} result={{
      job_id: 'job-1', result_id: 'result-1', is_complete: true, accounts_discovered: 2, assets_scanned: 1,
      payload: { target_results: [{ asset_id: 'db-1', hostname: 'oracle-server', platform: 'oracle_db', instance: 'service1', execution_mode: 'database', status: 'partial_success',
        accounts: [{ account_name: 'SYS' }, { account_name: 'APP' }], probes: [{ probe_name: 'users' }], password_policies: [], coverage: { accounts: 'complete', privileges: 'partial' }, warnings: ['Role metadata permission missing'] }] },
    }} />)
    expect(screen.getByRole('link', { name: 'job-1' })).toHaveAttribute('href', '#agent-job-job-1')
    expect(screen.getByText('Role metadata permission missing')).toBeInTheDocument()
    expect(screen.getByText(/privileges: partial/)).toBeInTheDocument()
    expect(screen.getByText('2 accounts · 1 probes · 0 policies')).toBeInTheDocument()
    expect(screen.getByText(/instance service1/)).toBeInTheDocument()
  })

  it('does not claim zero collected evidence when a legacy result omits it', () => {
    render(<AgentJobResult job={{ id: 'old-job', status: 'success', targets_done: 1, targets_failed: 0, targets_total: 1 }} result={{
      result_id: 'old-result', job_id: 'old-job', is_complete: true, accounts_discovered: 1, assets_scanned: 1,
      payload: { target_results: [{ hostname: 'gateway', status: 'success', accounts: [{ account_name: 'root' }] }] },
    }} />)
    expect(screen.getByText('1 accounts · unreported probes · unreported policies')).toBeInTheDocument()
    expect(screen.getByText(/Coverage was not reported/)).toBeInTheDocument()
  })
})
