import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import type { ScanJob } from '../../api/types'
import ScansList, { scanProgress } from './ScansList'
import ScanDetail from './ScanDetail'

const { job } = vi.hoisted(() => ({ job: {
  id: 'mixed-job', name: 'Mixed completed scan', status: 'partial_success',
  totals: { total: 6, success: 2, partial: 3, failed: 1 },
} }))

vi.mock('react-router-dom', () => ({ useNavigate: () => vi.fn(), useParams: () => ({ id: job.id }) }))
vi.mock('../../app/rbac', () => ({ useCan: () => () => true }))
vi.mock('../../api/apiSlice', () => ({
  useGetScansQuery: () => ({ data: { items: [job], total: 1 } }),
  useGetScanQuery: () => ({ data: job }),
  useGetScanTargetsQuery: () => ({ data: [] }),
  useGetAccountsQuery: () => ({ data: { items: [] } }),
  useRetryFailedTargetsMutation: () => [vi.fn(), {}],
  useCancelScanMutation: () => [vi.fn(), {}],
}))

describe('partial scan completion', () => {
  it('counts disjoint partial targets in completed and active progress', () => {
    expect(scanProgress(job as ScanJob)).toBe(100)
    expect(scanProgress({ ...job, status: 'running', totals: { total: 10, success: 2, partial: 3, failed: 1 } } as ScanJob)).toBe(60)
    expect(scanProgress({ ...job, totals: {} } as ScanJob)).toBe(100)
  })

  it('shows partial targets and completed progress in the list', () => {
    render(<ScansList />)
    expect(screen.getByText('100%')).toBeInTheDocument()
    expect(screen.getByText('3 partial')).toBeInTheDocument()
    expect(screen.getByText('1 failed')).toBeInTheDocument()
  })

  it('shows partial totals in detail and retries only failed targets', () => {
    render(<ScanDetail />)
    expect(screen.getByText('100% complete')).toBeInTheDocument()
    expect(screen.getByText('Partial')).toBeInTheDocument()
    expect(screen.getByText('3')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Retry 1 failed' })).toBeInTheDocument()
  })
})
