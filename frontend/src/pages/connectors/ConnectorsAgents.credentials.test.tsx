import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import ConnectorsAgents from './ConnectorsAgents'

vi.mock('../../api/apiSlice', () => {
  const query = (data: unknown) => () => ({ data, isLoading: false, isError: false, refetch: vi.fn() })
  const mutation = () => [vi.fn(), { isLoading: false, isError: false, reset: vi.fn() }]
  return {
    useGetConnectorsQuery: query({ items: [], total: 0 }),
    useGetConnectorAgentsQuery: query({ items: [], total: 0 }),
    useGetAssetsQuery: query({ items: [], total: 0 }),
    useGetCredentialsQuery: query({ total: 2, items: [
      { id: 'h', name: 'Vaulted', description: null, vault_backend: 'hashicorp', vault_ref: 'vault://secret/adpct/v#password', username: 'svc', auth_method: 'password', rotation_policy_days: null, last_rotated_at: null, rotation_overdue: false, is_active: true, created_at: '', updated_at: '' },
      { id: 'l', name: 'Localcred', description: null, vault_backend: 'local', vault_ref: 'local/x', username: 'svc', auth_method: 'password', rotation_policy_days: null, last_rotated_at: null, rotation_overdue: false, is_active: true, created_at: '', updated_at: '' },
    ] }),
    useGetAppStatusQuery: query({ env: 'uat' }),
    useUpdateCredentialMutation: mutation, useUpdateConnectorMutation: mutation, useTestConnectionMutation: mutation,
    useAgentActionMutation: mutation, useCreateConnectorMutation: mutation, useCreateCredentialMutation: mutation,
    useCreateConnectorAgentMutation: mutation, useDeleteConnectorMutation: mutation, useCreateEnrollmentTokenMutation: mutation,
  }
})
vi.mock('../../app/rbac', () => ({ useCan: () => () => true }))

describe('credentials table', () => {
  it('offers Restore secret for local credentials only, not HashiCorp ones', async () => {
    render(<MemoryRouter><ConnectorsAgents /></MemoryRouter>)
    await userEvent.click(screen.getByRole('button', { name: 'credentials' }))
    const hashicorpRow = screen.getByText('Vaulted').closest('tr') as HTMLElement
    const localRow = screen.getByText('Localcred').closest('tr') as HTMLElement
    expect(within(hashicorpRow).getByRole('button', { name: 'Edit' })).toBeInTheDocument()
    expect(within(hashicorpRow).queryByRole('button', { name: 'Restore secret' })).toBeNull()
    expect(within(localRow).getByRole('button', { name: 'Restore secret' })).toBeInTheDocument()
  })

  it('opens the credential form defaulting to HashiCorp in a production-like environment', async () => {
    render(<MemoryRouter><ConnectorsAgents /></MemoryRouter>)
    await userEvent.click(screen.getByRole('button', { name: 'credentials' }))
    await userEvent.click(screen.getByRole('button', { name: 'New credential' }))
    expect(screen.getByLabelText(/Vault backend/)).toHaveValue('hashicorp')
    expect(screen.queryByLabelText(/Secret material/)).toBeNull()
  })
})
