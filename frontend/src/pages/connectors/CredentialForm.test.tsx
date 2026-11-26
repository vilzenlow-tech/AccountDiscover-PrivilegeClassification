import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import CredentialForm from './CredentialForm'

const mocks = vi.hoisted(() => ({
  status: { data: undefined as { env: string } | undefined },
  create: vi.fn(),
  update: vi.fn(),
}))

vi.mock('../../api/apiSlice', () => ({
  useGetAppStatusQuery: () => mocks.status,
  useCreateCredentialMutation: () => [mocks.create, { isLoading: false }],
  useUpdateCredentialMutation: () => [mocks.update, { isLoading: false }],
}))

const HINT = 'Format vault://mount/path#key — the secret stays in Vault'
const PLACEHOLDER = 'vault://secret/adpct/credentials/<name>#password'
const stored = {
  id: 'c1', name: 'Domain', description: null, vault_backend: 'hashicorp', vault_ref: 'vault://secret/adpct/credentials/domain#password',
  username: 'svc', auth_method: 'password', rotation_policy_days: null, last_rotated_at: null, rotation_overdue: false,
  is_active: true, created_at: '', updated_at: '',
}

function ok(value: unknown = {}) {
  return vi.fn(() => ({ unwrap: () => Promise.resolve(value) }))
}

beforeEach(() => {
  mocks.status.data = { env: 'uat' }
  mocks.create = ok()
  mocks.update = ok()
})

describe('credential form vault backend', () => {
  it('offers Local and HashiCorp Vault backends only', () => {
    mocks.status.data = { env: 'development' }
    render(<CredentialForm initial={null} onDone={vi.fn()} onCancel={vi.fn()} />)
    const options = within(screen.getByLabelText(/Vault backend/)).getAllByRole('option').map((o) => o.textContent)
    expect(options).toEqual(['Local (development only)', 'HashiCorp Vault'])
  })

  it('defaults to HashiCorp outside development', () => {
    render(<CredentialForm initial={null} onDone={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.getByLabelText(/Vault backend/)).toHaveValue('hashicorp')
  })

  it('defaults to HashiCorp while the environment is still loading', () => {
    mocks.status.data = undefined
    render(<CredentialForm initial={null} onDone={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.getByLabelText(/Vault backend/)).toHaveValue('hashicorp')
  })

  it('defaults to Local in development and shows the secret field', () => {
    mocks.status.data = { env: 'development' }
    render(<CredentialForm initial={null} onDone={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.getByLabelText(/Vault backend/)).toHaveValue('local')
    expect(screen.getByLabelText(/Secret material/)).toBeInTheDocument()
  })

  it('hides secret material and shows the ref format for HashiCorp', () => {
    render(<CredentialForm initial={null} onDone={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.queryByLabelText(/Secret material/)).toBeNull()
    expect(screen.getByText(HINT)).toBeInTheDocument()
    expect(screen.getByPlaceholderText(PLACEHOLDER)).toBeInTheDocument()
  })

  it('switching to Local brings back the secret field', async () => {
    render(<CredentialForm initial={null} onDone={vi.fn()} onCancel={vi.fn()} />)
    await userEvent.selectOptions(screen.getByLabelText(/Vault backend/), 'local')
    expect(screen.getByLabelText(/Secret material/)).toBeInTheDocument()
    expect(screen.queryByText(HINT)).toBeNull()
  })

  it('sends no secret_material for a HashiCorp credential', async () => {
    const onDone = vi.fn()
    render(<CredentialForm initial={null} onDone={onDone} onCancel={vi.fn()} />)
    await userEvent.type(screen.getByLabelText(/^Name/), 'Domain')
    await userEvent.type(screen.getByPlaceholderText(PLACEHOLDER), 'vault://secret/adpct/credentials/domain#password')
    await userEvent.click(screen.getByRole('button', { name: 'Create credential' }))
    expect(mocks.create).toHaveBeenCalledTimes(1)
    const body = (mocks.create.mock.calls[0] as unknown[])[0] as Record<string, unknown>
    expect(body.vault_backend).toBe('hashicorp')
    expect(body.vault_ref).toBe('vault://secret/adpct/credentials/domain#password')
    expect('secret_material' in body).toBe(false)
    expect(onDone).toHaveBeenCalledWith('Credential created.')
  })

  it('still sends secret_material for a Local credential', async () => {
    mocks.status.data = { env: 'development' }
    render(<CredentialForm initial={null} onDone={vi.fn()} onCancel={vi.fn()} />)
    await userEvent.type(screen.getByLabelText(/^Name/), 'Dev')
    await userEvent.type(screen.getByLabelText(/Secret material/), 's3cret')
    await userEvent.click(screen.getByRole('button', { name: 'Create credential' }))
    const body = (mocks.create.mock.calls[0] as unknown[])[0] as Record<string, unknown>
    expect(body.vault_backend).toBe('local')
    expect(body.secret_material).toBe('s3cret')
  })

  it('edits a stored HashiCorp credential without secret material', async () => {
    render(<CredentialForm initial={stored} onDone={vi.fn()} onCancel={vi.fn()} />)
    expect(screen.getByLabelText(/Vault backend/)).toHaveValue('hashicorp')
    expect(screen.queryByLabelText(/Secret material/)).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: 'Save credential' }))
    const arg = (mocks.update.mock.calls[0] as unknown[])[0] as { id: string; body: Record<string, unknown> }
    expect(arg.id).toBe('c1')
    expect('secret_material' in arg.body).toBe(false)
  })

  it('shows the backend detail text when the request is rejected', async () => {
    mocks.create = vi.fn(() => ({ unwrap: () => Promise.reject({ status: 422, data: { detail: 'Invalid HashiCorp vault_ref: missing path' } }) }))
    const onDone = vi.fn()
    render(<CredentialForm initial={null} onDone={onDone} onCancel={vi.fn()} />)
    await userEvent.type(screen.getByLabelText(/^Name/), 'Bad')
    await userEvent.type(screen.getByPlaceholderText(PLACEHOLDER), 'nope')
    await userEvent.click(screen.getByRole('button', { name: 'Create credential' }))
    expect(await screen.findByText('Invalid HashiCorp vault_ref: missing path')).toBeInTheDocument()
    expect(onDone).not.toHaveBeenCalled()
  })
})
