import { useEffect, useState } from 'react'
import { TextInput, cx } from '../components/ui'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { changePassword, fetchMe, login, loginWithPasskey, logout, selectAuth } from '../store/authSlice'
import { authenticationRequest, passkeySupported, type AuthenticationPolicy } from '../api/authentication'
import { useAppDispatch, useAppSelector } from '../store/hooks'

export function LoginPage() {
  const dispatch = useAppDispatch()
  const navigate = useNavigate()
  const location = useLocation()
  const auth = useAppSelector(selectAuth)
  const [policy, setPolicy] = useState<AuthenticationPolicy | null>(null)
  const [policyError, setPolicyError] = useState('')
  const [email, setEmail] = useState('')
  const [enroll, setEnroll] = useState(false)

  function loadPolicy() {
    setPolicyError('')
    void authenticationRequest<AuthenticationPolicy>('/auth/policy').then(setPolicy).catch((error: Error) => setPolicyError(error.message))
  }
  useEffect(loadPolicy, [])

  useEffect(() => {
    if (auth.accessToken && auth.user?.mustChangePassword) navigate('/change-password', { replace: true })
    else if (auth.accessToken && auth.user?.enrollmentRequired) navigate('/enroll-passkey', { replace: true })
    else if (auth.accessToken) navigate((location.state as { from?: string } | null)?.from ?? '/', { replace: true })
  }, [auth.accessToken, auth.user?.mustChangePassword, auth.user?.enrollmentRequired, location.state, navigate])

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    await dispatch(login({ email: email.trim(), password: String(form.get('password') ?? '') }))
  }

  const busy = auth.status === 'loading'
  return (
    <AuthCard title="Sign in" subtitle="Access the discovery console with your application account.">
      {!policy && !policyError ? <p role="status" className="text-sm text-slate-500">Loading sign-in options…</p> : null}
      {policyError ? <div role="alert" className="space-y-3 text-sm text-red-800"><p>{policyError}</p><Button onClick={loadPolicy}>Retry</Button></div> : null}
      {policy ? <form onSubmit={submit} className="space-y-4">
        <label className="block text-sm font-medium text-slate-700">Email
          <TextInput className="mt-1.5" name="email" type="email" autoComplete="username webauthn" value={email} onChange={(event) => setEmail(event.target.value)} required />
        </label>
        {policy.method !== 'password' && !enroll ? <>
          <p className="text-sm text-slate-600">{policy.method === 'passkey' ? 'Your administrator requires a passkey to access the application.' : 'Use a passkey or your password to sign in.'}</p>
          <Button type="button" color="dark" className="w-full" disabled={busy || !email.trim() || !policy.passkey_available || !passkeySupported()} onClick={() => void dispatch(loginWithPasskey(email.trim()))}>
            {busy ? 'Signing in…' : 'Sign in with a passkey'}
          </Button>
          {!policy.passkey_available ? <p role="alert" className="text-sm text-amber-800">Passkey sign-in is not configured. Contact your administrator.</p> : !passkeySupported() ? <p role="alert" className="text-sm text-amber-800">Passkeys require a supported browser and HTTPS (or localhost).</p> : null}
        </> : null}
        {policy.method !== 'passkey' || enroll ? <>
          {enroll ? <p className="text-sm text-slate-600">Use your account password to register your first passkey. This grants access only to setup.</p> : null}
          <label className="block text-sm font-medium text-slate-700">Password
            <TextInput className="mt-1.5" name="password" type="password" autoComplete="current-password" required />
          </label>
          <Button type="submit" color="dark" className="w-full" disabled={busy}>{busy ? 'Signing in…' : enroll ? 'Continue to passkey setup' : 'Sign in with password'}</Button>
        </> : null}
        {auth.error ? <div role="alert" className="rounded border border-red-200 bg-red-50 p-3 text-sm text-red-800">{auth.error}</div> : null}
        {policy.method === 'passkey' ? <button type="button" className="text-sm font-medium text-blue-700 underline" disabled={busy} onClick={() => setEnroll(!enroll)}>{enroll ? 'Back to passkey sign-in' : 'Set up your first passkey'}</button> : null}
      </form> : null}
    </AuthCard>
  )
}

export function ChangePasswordPage() {
  const dispatch = useAppDispatch()
  const navigate = useNavigate()
  const auth = useAppSelector(selectAuth)

  useEffect(() => {
    async function validateSession() {
      if (!auth.accessToken) return
      const result = await dispatch(fetchMe())
      if (fetchMe.rejected.match(result)) {
        dispatch(logout())
        navigate('/login', { replace: true })
      }
    }
    void validateSession()
  }, [auth.accessToken, dispatch, navigate])

  if (!auth.accessToken) return <Navigate to="/login" replace />

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const result = await dispatch(changePassword({ currentPassword: String(form.get('currentPassword') ?? ''), newPassword: String(form.get('newPassword') ?? '') }))
    if (changePassword.fulfilled.match(result)) navigate('/', { replace: true })
    if (changePassword.rejected.match(result) && result.error.message?.toLowerCase().includes('token')) {
      dispatch(logout())
      navigate('/login', { replace: true })
    }
  }

  return (
    <AuthCard title="Change password" subtitle="The seeded administrator must set a stronger password before continuing.">
      <form onSubmit={submit} className="space-y-4">
        <TextInput name="currentPassword" type="password" placeholder="Current password" required />
        <TextInput name="newPassword" type="password" placeholder="New password, minimum 12 characters" minLength={12} required />
        {auth.error ? <div className="rounded border border-red-200 bg-red-50 p-3 text-sm text-red-800">{auth.error}</div> : null}
        <Button type="submit" color="dark" className="w-full" disabled={auth.status === 'loading'}>Update password</Button>
      </form>
    </AuthCard>
  )
}

function AuthCard({ title, subtitle, children }: { title: string; subtitle: string; children: React.ReactNode }) {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[var(--page)] px-4">
      <div className="mb-6 w-full max-w-md text-[15px] font-medium text-slate-950">Account Discovery</div>
      <div className="w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-[0_1px_2px_rgb(0_0_0/0.04)]">
        <div className="mb-6">
          <h1 className="text-xl font-medium text-slate-950">{title}</h1>
          <p className="mt-1 text-sm text-slate-500">{subtitle}</p>
        </div>
        {children}
      </div>
    </div>
  )
}

// The console's own button styles; flowbite-react's Button rendered without styles here.
function Button({ color, className, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement> & { color?: 'dark' }) {
  return (
    <button
      type="button"
      {...props}
      className={cx('btn h-10 justify-center disabled:cursor-not-allowed disabled:opacity-50', color === 'dark' ? 'btn-primary' : 'btn-secondary', className)}
    />
  )
}
