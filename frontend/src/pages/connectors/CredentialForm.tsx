import { useState } from 'react'
import { useCreateCredentialMutation, useGetAppStatusQuery, useUpdateCredentialMutation } from '../../api/apiSlice'
import type { Credential } from '../../api/types'
import { ActionButton, DataPanel, Field, InlineAlert, NativeSelect, TextInput, apiErrorMessage } from '../../components/ui'

const AUTH_METHODS = ['password', 'key', 'token', 'cert']
const BACKENDS = [
  { value: 'local', label: 'Local (development only)' },
  { value: 'hashicorp', label: 'HashiCorp Vault' },
]
const HASHICORP_HINT = 'Format vault://mount/path#key — the secret stays in Vault'
// Under the prefix the runbook's AppRole policy grants (secret/data/adpct/credentials/*).
const HASHICORP_PLACEHOLDER = 'vault://secret/adpct/credentials/<name>#password'
const LOCAL_PLACEHOLDER = 'local/windows-domain'

type Draft = {
  name: string; description: string; username: string; auth_method: string
  rotation_policy_days: string; is_active: boolean; secret_material: string
}

function draftFrom(c: Credential | null): Draft {
  return {
    name: c?.name ?? '',
    description: c?.description ?? '',
    username: c?.username ?? '',
    auth_method: c?.auth_method ?? 'password',
    rotation_policy_days: c?.rotation_policy_days != null ? String(c.rotation_policy_days) : '',
    is_active: c?.is_active ?? true,
    secret_material: '',
  }
}

/** Create/edit form for a credential. `initial` is null for a new credential. */
export default function CredentialForm({ initial, onDone, onCancel }: {
  initial: Credential | null
  onDone: (message: string) => void
  onCancel: () => void
}) {
  const status = useGetAppStatusQuery()
  const [createCredential, createState] = useCreateCredentialMutation()
  const [updateCredential, updateState] = useUpdateCredentialMutation()
  const [draft, setDraft] = useState<Draft>(() => draftFrom(initial))
  // null = untouched, so a new credential follows the environment default as the status loads.
  const [backendChoice, setBackendChoice] = useState<string | null>(null)
  const [refChoice, setRefChoice] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  // Safe default: HashiCorp everywhere except development (including while status is loading).
  const envDefault = status.data?.env === 'development' ? 'local' : 'hashicorp'
  const backend = backendChoice ?? initial?.vault_backend ?? envDefault
  const hashicorp = backend === 'hashicorp'
  const defaultRef = initial && initial.vault_backend === backend ? initial.vault_ref : hashicorp ? '' : 'local/'
  const vaultRef = refChoice ?? defaultRef
  const busy = createState.isLoading || updateState.isLoading
  const canSubmit = !!draft.name.trim() && !!vaultRef.trim() && !busy
  const set = (patch: Partial<Draft>) => setDraft((d) => ({ ...d, ...patch }))

  function body() {
    const base = {
      name: draft.name.trim(),
      description: draft.description.trim() || null,
      vault_backend: backend,
      vault_ref: vaultRef.trim(),
      username: draft.username.trim(),
      auth_method: draft.auth_method,
      rotation_policy_days: draft.rotation_policy_days ? Number(draft.rotation_policy_days) : null,
      is_active: draft.is_active,
    }
    // The app never writes to Vault: a HashiCorp credential must not carry secret material.
    return hashicorp ? base : { ...base, secret_material: draft.secret_material || null }
  }

  async function submit() {
    if (!canSubmit) return
    setError(null)
    try {
      if (initial) await updateCredential({ id: initial.id, body: body() }).unwrap()
      else await createCredential(body()).unwrap()
      onDone(`Credential ${initial ? 'updated' : 'created'}.`)
    } catch (err) {
      setError(apiErrorMessage(err))
    }
  }

  return (
    <DataPanel
      title={initial ? `Edit credential · ${initial.name}` : 'Create credential'}
      detail={hashicorp ? 'Metadata only — the secret itself stays in HashiCorp Vault.' : 'Credential metadata plus optional write-only secret material.'}
    >
      <div className="grid gap-3 p-4 md:grid-cols-2 xl:grid-cols-4">
        <Field label="Name" required><TextInput value={draft.name} onChange={(e) => set({ name: e.target.value })} placeholder="Windows Domain" /></Field>
        <Field label="Username"><TextInput value={draft.username} onChange={(e) => set({ username: e.target.value })} placeholder="DEMO\\scanner" /></Field>
        <Field label="Vault backend">
          <NativeSelect value={backend} options={BACKENDS} onChange={(v) => { setBackendChoice(v); setRefChoice(null) }} />
        </Field>
        <Field label="Vault ref" required hint={hashicorp ? HASHICORP_HINT : undefined}>
          <TextInput value={vaultRef} onChange={(e) => setRefChoice(e.target.value)} placeholder={hashicorp ? HASHICORP_PLACEHOLDER : LOCAL_PLACEHOLDER} />
        </Field>
        <Field label="Auth method"><NativeSelect value={draft.auth_method} options={AUTH_METHODS.map((m) => ({ value: m, label: m }))} onChange={(v) => set({ auth_method: v })} /></Field>
        <Field label="Rotation days"><TextInput type="number" value={draft.rotation_policy_days} onChange={(e) => set({ rotation_policy_days: e.target.value })} placeholder="90" /></Field>
        <Field label="Description"><TextInput value={draft.description} onChange={(e) => set({ description: e.target.value })} /></Field>
        {!hashicorp && (
          <Field label="Secret material" hint={initial ? 'Leave blank to keep existing secret.' : 'Optional, but needed before credentialed scans.'}>
            <TextInput type="password" value={draft.secret_material} onChange={(e) => set({ secret_material: e.target.value })} autoComplete="new-password" />
          </Field>
        )}
        <Field label="Status"><label className="flex h-10 items-center gap-2 text-sm text-slate-700"><input type="checkbox" checked={draft.is_active} onChange={(e) => set({ is_active: e.target.checked })} />Active</label></Field>
      </div>
      <div className="flex flex-wrap items-center gap-3 border-t border-slate-200 px-4 py-3">
        <ActionButton variant="primary" disabled={!canSubmit} onClick={submit}>{initial ? 'Save credential' : 'Create credential'}</ActionButton>
        <ActionButton variant="ghost" onClick={onCancel}>Cancel</ActionButton>
        {error ? <InlineAlert tone="red">{error}</InlineAlert> : null}
      </div>
    </DataPanel>
  )
}
