import type { ManagedUser } from '../../api/types'

export interface StatusAction { label: string; is_active: boolean }

/** Row actions that change a user's status. A locked user is still active, so it can be unlocked or disabled. */
export function statusActions(status: ManagedUser['status']): StatusAction[] {
  if (status === 'disabled') return [{ label: 'Enable', is_active: true }]
  if (status === 'locked') return [{ label: 'Unlock', is_active: true }, { label: 'Disable', is_active: false }]
  return [{ label: 'Disable', is_active: false }]
}
