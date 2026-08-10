import { describe, expect, it } from 'vitest'

import { permissionsForRoles } from './rbac'

describe('lifecycle disposition permission', () => {
  it.each(['admin', 'security_analyst'])('grants lifecycle:dispose to %s', (role) => {
    expect(permissionsForRoles([role]).has('lifecycle:dispose')).toBe(true)
  })

  it.each(['auditor', 'viewer'])('does not grant lifecycle:dispose to %s', (role) => {
    expect(permissionsForRoles([role]).has('lifecycle:dispose')).toBe(false)
  })
})
