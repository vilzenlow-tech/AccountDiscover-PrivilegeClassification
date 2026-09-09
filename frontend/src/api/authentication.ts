import { browserSupportsWebAuthn, startAuthentication, startRegistration } from '@simplewebauthn/browser'

export type AuthenticationMethod = 'password' | 'passkey' | 'either'
export type AuthenticationPolicy = {
  method: AuthenticationMethod
  passkey_available: boolean
  activity_retention_days: number
  rp_id?: string
  origin?: string
}
export type Passkey = { id: string; name: string; created_at: string; last_used_at: string | null }
export type AuthenticationActivity = {
  id: string
  method: 'password' | 'passkey'
  passkey_name: string | null
  browser: string
  operating_system: string
  new_environment: boolean
  occurred_at: string
}
export type AuthenticationActivityPage = {
  items: AuthenticationActivity[]
  total: number
  limit: number
  offset: number
}
const baseUrl = import.meta.env.VITE_API_BASE_URL ?? '/api/v1'
let refreshing: Promise<string | null> | null = null

async function renewToken(expiredToken: string): Promise<string | null> {
  // Load only when needed: authSlice itself imports the passkey login helper.
  const { store } = await import('../store')
  const { tokensRefreshed, logout } = await import('../store/authSlice')
  const auth = store.getState().auth
  if (auth.accessToken && auth.accessToken !== expiredToken) return auth.accessToken
  if (!refreshing) {
    refreshing = (async () => {
      if (auth.refreshToken) {
        const response = await fetch(`${baseUrl}/auth/refresh`, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ refresh_token: auth.refreshToken }),
        })
        if (response.ok) {
          const data = await response.json()
          const accessToken = data.access_token ?? data.accessToken
          const refreshToken = data.refresh_token ?? data.refreshToken
          if (accessToken && refreshToken) {
            store.dispatch(tokensRefreshed({ accessToken, refreshToken }))
            return accessToken as string
          }
        }
      }
      store.dispatch(logout())
      return null
    })().finally(() => { refreshing = null })
  }
  return refreshing
}

export async function authenticationRequest<T>(path: string, token?: string | null, method = 'GET', body?: unknown): Promise<T> {
  const send = (accessToken?: string | null) => fetch(`${baseUrl}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}) },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  })
  let response = await send(token)
  if (response.status === 401 && token) {
    const renewed = await renewToken(token)
    if (renewed) response = await send(renewed)
  }
  if (!response.ok) {
    const data = await response.json().catch(() => null)
    throw new Error(typeof data?.detail === 'string' ? data.detail : `Request failed (${response.status}). Please try again.`)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export function passkeySupported() {
  return window.isSecureContext && browserSupportsWebAuthn()
}

export function authenticationError(error: unknown): string {
  if (error instanceof Error) {
    if (error.name === 'NotAllowedError') return 'The passkey request was cancelled or timed out. Please try again.'
    if (error.name === 'InvalidStateError') return 'This device already has a passkey for your account. Try another device or security key.'
    return error.message
  }
  return 'Unable to complete the passkey request. Please try again.'
}

export async function authenticateWithPasskey<T>(email: string): Promise<T> {
  if (!passkeySupported()) throw new Error('Passkeys require a supported browser and HTTPS (or localhost).')
  try {
    const result = await authenticationRequest<{ challenge_id: string; options: Parameters<typeof startAuthentication>[0]['optionsJSON'] }>(
      '/auth/passkeys/login/options', null, 'POST', { email },
    )
    const credential = await startAuthentication({ optionsJSON: result.options })
    return await authenticationRequest<T>('/auth/passkeys/login/verify', null, 'POST', { challenge_id: result.challenge_id, credential })
  } catch (error) {
    throw new Error(authenticationError(error))
  }
}

export async function registerPasskey(token: string, name: string): Promise<Passkey> {
  if (!passkeySupported()) throw new Error('Passkeys require a supported browser and HTTPS (or localhost).')
  try {
    const result = await authenticationRequest<{ challenge_id: string; options: Parameters<typeof startRegistration>[0]['optionsJSON'] }>(
      '/auth/passkeys/register/options', token, 'POST', {},
    )
    const credential = await startRegistration({ optionsJSON: result.options })
    return await authenticationRequest<Passkey>('/auth/passkeys/register/verify', token, 'POST', { challenge_id: result.challenge_id, credential, name })
  } catch (error) {
    throw new Error(authenticationError(error))
  }
}
