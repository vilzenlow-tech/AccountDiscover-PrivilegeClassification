import type { Platform, ScanType } from './types'

export type AgentExecutionMode = 'local' | 'ssh' | 'winrm' | 'database'
export interface AgentCapability {
  platform: Platform
  modes: AgentExecutionMode[]
  scan_types: ScanType[]
  available: boolean
  reason?: string | null
}
export interface AgentCapabilities {
  schema_version: 1 | 2
  capabilities: AgentCapability[]
  agent_version?: string | null
  reported_at?: string | null
}
export interface AgentScanDispatch {
  job_type: 'discovery_basic' | 'discovery_credentialed'
  payload: {
    schema_version?: 2
    scan_type?: ScanType
    collect_password_policy?: boolean
    scan_profile: 'standard'
    scan_mode: 'safe'
    targets: Array<{
      asset_id: string
      execution_mode?: AgentExecutionMode
      hostname?: string
      ip_address?: string | null
      platform?: Platform
    }>
  }
}
export interface AgentTargetResult {
  asset_id?: string
  hostname?: string
  ip_address?: string
  platform?: string
  port?: number | null
  instance?: string | null
  execution_mode?: string
  status: string
  accounts?: Array<{ account_name?: string; entitlements?: unknown[]; evidence_summary?: unknown }>
  probes?: Array<Record<string, unknown>>
  password_policies?: Array<Record<string, unknown>>
  coverage?: Record<string, string>
  warnings?: string[]
  error_code?: string | null
  error_message?: string | null
  started_at?: string | null
  completed_at?: string | null
  duration_ms?: number
  collector_version?: string | null
}
export interface AgentJobResultResponse {
  result_id: string
  job_id: string
  is_complete: boolean
  processed_at?: string | null
  processing_error?: string | null
  accounts_discovered: number
  assets_scanned: number
  payload: { target_results?: AgentTargetResult[] }
}
