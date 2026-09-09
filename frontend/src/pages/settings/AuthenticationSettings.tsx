import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { authenticationRequest, type AuthenticationMethod, type AuthenticationPolicy } from '../../api/authentication'
import { useCan } from '../../app/rbac'
import { ActionButton, Badge, DataPanel, ErrorState, InlineAlert, LoadingPanel, PageFrame } from '../../components/ui'
import { logout, selectAuth } from '../../store/authSlice'
import { useAppDispatch, useAppSelector } from '../../store/hooks'

const choices: { value: AuthenticationMethod; label: string; detail: string }[] = [
  { value: 'password', label: 'Password only', detail: 'Require the account password to sign in. Users can register passkeys in preparation for a future change.' },
  { value: 'passkey', label: 'Passkey only', detail: 'Require a passkey to access the application. Users without one must complete restricted setup first.' },
  { value: 'either', label: 'Password or passkey', detail: 'Let each user choose a password or a registered passkey when signing in.' },
]

export default function AuthenticationSettings() {
  const can = useCan()
  const allowed = can('settings:manage')
  const auth = useAppSelector(selectAuth)
  const dispatch = useAppDispatch()
  const [policy, setPolicy] = useState<AuthenticationPolicy | null>(null)
  const [method, setMethod] = useState<AuthenticationMethod>('password')
  const [activityRetentionDays, setActivityRetentionDays] = useState('90')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState(false)
  const load = useCallback(async () => {
    setError('')
    try {
      const result = await authenticationRequest<AuthenticationPolicy>('/settings/authentication', auth.accessToken)
      setPolicy(result); setMethod(result.method); setActivityRetentionDays(String(result.activity_retention_days))
    } catch (error) { setError((error as Error).message) }
  }, [auth.accessToken])
  useEffect(() => { if (allowed) void load() }, [allowed, load])

  async function save(event: React.FormEvent) {
    event.preventDefault(); setBusy(true); setError('')
    try {
      const result = await authenticationRequest<AuthenticationPolicy>('/settings/authentication', auth.accessToken, 'PUT', {
        method, activity_retention_days: Number(activityRetentionDays),
      })
      setPolicy(result); setActivityRetentionDays(String(result.activity_retention_days)); setSaved(true)
    } catch (error) { setError((error as Error).message) }
    finally { setBusy(false) }
  }

  if (!allowed) return <ErrorState title="Administrator access required" detail="Only administrators can change application authentication settings." />
  return <PageFrame eyebrow="Administration" title="Application authentication" subtitle="Choose how users authenticate to this application. This setting applies to every application account." actions={<Link to="/my-passkeys" className="text-sm font-semibold text-blue-700 underline">Manage my passkeys</Link>}>
    {error ? <div role="alert"><ErrorState title="Unable to update authentication settings" detail={error} onRetry={load} /></div> : null}
    {!policy ? !error ? <LoadingPanel label="Loading authentication settings…" /> : null : saved ? <DataPanel title="Authentication settings saved"><div role="status" className="space-y-4 p-5"><InlineAlert tone="green">The required sign-in method is now {choices.find((choice) => choice.value === policy.method)?.label.toLowerCase()}.</InlineAlert><p className="text-sm text-slate-600">Sign in again using an allowed method. Sessions using a method that is no longer allowed cannot access the application.</p><ActionButton variant="primary" onClick={() => dispatch(logout())}>Sign in again</ActionButton></div></DataPanel> : <form onSubmit={save} className="space-y-5">
      <DataPanel title="Allowed sign-in method" detail="The server enforces this policy for sign-in and existing sessions.">
        <div className="space-y-5 p-5">
          <div className="flex items-center gap-3 text-sm text-slate-600">Current policy <Badge tone="blue">{choices.find((choice) => choice.value === policy.method)?.label}</Badge></div>
          <fieldset className="grid gap-3 lg:grid-cols-3"><legend className="sr-only">Authentication method</legend>
            {choices.map((choice) => <label key={choice.value} className={`cursor-pointer rounded-lg border p-4 ${method === choice.value ? 'border-blue-600 bg-blue-50 ring-1 ring-blue-200' : 'border-slate-200'}`}>
              <div className="flex items-center gap-2"><input type="radio" name="authentication-method" value={choice.value} checked={method === choice.value} onChange={() => setMethod(choice.value)} disabled={busy || (choice.value !== 'password' && !policy.passkey_available)} /><span className="text-sm font-semibold text-slate-900">{choice.label}</span></div>
              <p className="mt-3 text-sm leading-6 text-slate-600">{choice.detail}</p>
            </label>)}
          </fieldset>
          {method === 'passkey' ? <InlineAlert tone="amber">Register your own passkey before saving. Users without a passkey can use their password only to complete setup; it will not grant application access.</InlineAlert> : null}
          {!policy.passkey_available ? <InlineAlert tone="amber">Passkeys are not configured on the server. Configure the application’s WebAuthn domain and origin before enabling this method.</InlineAlert> : null}
          <p className="text-sm text-slate-600">Changing this policy takes effect immediately. You will be asked to sign in again after saving.</p>
          <ActionButton type="submit" variant="primary" disabled={busy || (method === policy.method && Number(activityRetentionDays) === policy.activity_retention_days)}>{busy ? 'Saving…' : 'Save authentication settings'}</ActionButton>
        </div>
      </DataPanel>
      <DataPanel title="Sign-in activity retention" detail="Controls how long users can view their successful sign-ins.">
        <div className="max-w-xl space-y-3 p-5">
          <label htmlFor="activity-retention-days" className="block text-sm font-semibold text-slate-900">Keep activity for (days)</label>
          <input id="activity-retention-days" type="number" min={1} max={365} required value={activityRetentionDays} onChange={(event) => setActivityRetentionDays(event.target.value)} disabled={busy} className="block w-full rounded-md border border-slate-300 px-3 py-2 text-sm shadow-sm outline-none focus:border-blue-500 focus:ring-2 focus:ring-blue-100" />
          <p className="text-sm text-slate-600">The default is 90 days. Users see browser and operating-system labels, never their raw IP address or a browser fingerprint.</p>
        </div>
      </DataPanel>
      <DataPanel title="Passkey configuration" detail="Passkeys are bound to the application’s configured domain."><dl className="grid gap-4 p-5 text-sm sm:grid-cols-2"><div><dt className="text-slate-500">Relying party domain</dt><dd className="mt-1 break-all font-medium text-slate-900">{policy.rp_id || 'Not configured'}</dd></div><div><dt className="text-slate-500">Application origin</dt><dd className="mt-1 break-all font-medium text-slate-900">{policy.origin || 'Not configured'}</dd></div></dl></DataPanel>
    </form>}
  </PageFrame>
}
