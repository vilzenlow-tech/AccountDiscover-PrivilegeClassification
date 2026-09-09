import { useCallback, useEffect, useState } from 'react'
import { Navigate } from 'react-router-dom'
import { authenticationRequest, passkeySupported, registerPasskey, type AuthenticationActivityPage, type Passkey } from '../../api/authentication'
import { ActionButton, DataPanel, Field, InlineAlert, PageFrame, TextInput } from '../../components/ui'
import { logout, selectAuth } from '../../store/authSlice'
import { useAppDispatch, useAppSelector } from '../../store/hooks'

export default function Passkeys({ enrollment = false }: { enrollment?: boolean }) {
  const auth = useAppSelector(selectAuth)
  const dispatch = useAppDispatch()
  const [passkeys, setPasskeys] = useState<Passkey[] | null>(null)
  const [activity, setActivity] = useState<AuthenticationActivityPage | null>(null)
  const [name, setName] = useState('')
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [removing, setRemoving] = useState<string | null>(null)
  const load = useCallback(async () => {
    try {
      const keys = await authenticationRequest<Passkey[]>('/auth/passkeys', auth.accessToken)
      setPasskeys(keys)
      if (!enrollment) setActivity(await authenticationRequest<AuthenticationActivityPage>('/auth/activity', auth.accessToken))
    }
    catch (error) { setError((error as Error).message) }
  }, [auth.accessToken, enrollment])
  useEffect(() => { if (auth.accessToken) void load() }, [auth.accessToken, load])

  if (!auth.accessToken) return <Navigate to="/login" replace />
  if (auth.user?.mustChangePassword) return <Navigate to="/change-password" replace />

  async function add(event: React.FormEvent) {
    event.preventDefault()
    setBusy(true); setError(''); setMessage('')
    try {
      await registerPasskey(auth.accessToken!, name.trim())
      setName('')
      if (enrollment) setMessage('Passkey registered. Sign out below, then sign in with your new passkey to enter the application.')
      else setMessage('Passkey registered successfully.')
      await load()
    } catch (error) { setError((error as Error).message) }
    finally { setBusy(false) }
  }

  async function remove(id: string) {
    setBusy(true); setError(''); setMessage('')
    try {
      await authenticationRequest(`/auth/passkeys/${id}`, auth.accessToken, 'DELETE')
      setRemoving(null)
      setMessage('Passkey removed from your account.')
      await load()
    } catch (error) { setError((error as Error).message) }
    finally { setBusy(false) }
  }

  const content = <PageFrame eyebrow="Account security" title={enrollment ? 'Set up your passkey' : 'My passkeys'} subtitle={enrollment ? 'Your administrator requires passkey authentication. Register a passkey to finish setting up access.' : 'Register a device, password manager, or security key for your application account.'}
    actions={enrollment ? <ActionButton onClick={() => dispatch(logout())}>Return to sign-in</ActionButton> : undefined}>
    {error ? <div role="alert"><InlineAlert tone="red">{error}</InlineAlert></div> : null}
    {message ? <div role="status"><InlineAlert tone="green">{message}</InlineAlert></div> : null}
    {!passkeySupported() ? <InlineAlert tone="amber">Passkeys require a supported browser and HTTPS (or localhost). Open the application using its secure address.</InlineAlert> : null}
    <DataPanel title="Register a passkey" detail="Your device will ask you to verify with a fingerprint, face, PIN, or security key.">
      <form onSubmit={add} className="max-w-xl space-y-4 p-5">
        <Field label="Passkey name" hint="Choose a name you can recognize, such as Work laptop or Backup security key." required>
          <TextInput value={name} onChange={(event) => setName(event.target.value)} maxLength={80} required placeholder="Work laptop" disabled={busy} />
        </Field>
        <ActionButton type="submit" variant="primary" disabled={busy || !name.trim() || !passkeySupported()}>{busy ? 'Please wait…' : 'Register passkey'}</ActionButton>
      </form>
    </DataPanel>
    <DataPanel title="Registered passkeys" detail="Only passkeys belonging to your account are shown.">
      {passkeys === null ? <div className="p-5 text-sm text-slate-500">{error ? <ActionButton onClick={() => void load()}>Retry loading passkeys</ActionButton> : 'Loading passkeys…'}</div> : passkeys.length === 0 ? <p className="p-5 text-sm text-slate-500">You have no registered passkeys yet.</p> : <ul className="divide-y divide-slate-100">
        {passkeys.map((passkey) => <li key={passkey.id} className="flex flex-wrap items-center justify-between gap-4 p-5">
          <div><div className="text-sm font-semibold text-slate-900">{passkey.name}</div><div className="mt-1 text-xs text-slate-500">Added {new Date(passkey.created_at).toLocaleDateString()} · {passkey.last_used_at ? `Last used ${new Date(passkey.last_used_at).toLocaleString()}` : 'Not used yet'}</div></div>
          {!enrollment ? removing === passkey.id ? <div className="space-y-2"><p className="text-sm text-slate-600">Remove this passkey from your account?</p><div className="flex gap-2"><ActionButton variant="destructive" disabled={busy} onClick={() => void remove(passkey.id)}>Confirm removal</ActionButton><ActionButton disabled={busy} onClick={() => setRemoving(null)}>Cancel</ActionButton></div></div> : <ActionButton disabled={busy} onClick={() => setRemoving(passkey.id)}>Remove</ActionButton> : null}
        </li>)}
      </ul>}
    </DataPanel>
    {!enrollment ? <DataPanel title="Recent sign-in activity" detail="Successful sign-ins retained under your organization’s authentication policy.">
      {activity === null ? <div className="p-5 text-sm text-slate-500">{error ? <ActionButton onClick={() => void load()}>Retry loading activity</ActionButton> : 'Loading sign-in activity…'}</div> : activity.items.length === 0 ? <p className="p-5 text-sm text-slate-500">No sign-in activity is available for the current retention period.</p> : <ul className="divide-y divide-slate-100">
        {activity.items.map((event) => <li key={event.id} className="flex flex-wrap items-center justify-between gap-4 p-5">
          <div><div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-slate-900"><span>{event.method === 'passkey' ? 'Passkey sign-in' : 'Password sign-in'}</span>{event.new_environment ? <span className="rounded-full bg-amber-100 px-2 py-0.5 text-xs font-semibold text-amber-800">New environment</span> : null}</div><div className="mt-1 text-xs text-slate-500">{event.browser} on {event.operating_system} · {new Date(event.occurred_at).toLocaleString()}{event.passkey_name ? ` · ${event.passkey_name}` : ''}</div>{event.new_environment ? <p className="mt-2 text-xs text-amber-800">This is a changed browser or network environment. It does not confirm a new physical device.</p> : null}</div>
        </li>)}
      </ul>}
    </DataPanel> : null}
  </PageFrame>
  return enrollment ? <main className="mx-auto min-h-screen max-w-4xl bg-slate-50 p-6">{content}</main> : content
}
