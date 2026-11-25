import { describe, expect, it } from 'vitest'
import { statusActions } from './userStatusActions'

describe('user status actions', () => {
  it('offers Unlock, which sends is_active true, for a locked user', () => {
    expect(statusActions('locked')).toEqual([
      { label: 'Unlock', is_active: true },
      { label: 'Disable', is_active: false },
    ])
  })

  it('offers Enable for a disabled user and Disable for an active one', () => {
    expect(statusActions('disabled')).toEqual([{ label: 'Enable', is_active: true }])
    expect(statusActions('active')).toEqual([{ label: 'Disable', is_active: false }])
    expect(statusActions('pending_password_change')).toEqual([{ label: 'Disable', is_active: false }])
  })
})
