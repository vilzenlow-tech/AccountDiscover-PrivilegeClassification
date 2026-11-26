import { describe, expect, it } from 'vitest'

import type { Permission } from './rbac'
import { permissionsForRoles } from './rbac'

const expectedAccountPermissions = [
  'expected_accounts:view',
  'expected_accounts:create',
  'expected_accounts:manage',
] as const satisfies readonly Permission[]

const reportPermissions = [
  'reports:view',
  'reports:manage',
  'reports:admin',
] as const satisfies readonly Permission[]

describe('lifecycle disposition permission', () => {
  it.each(['admin', 'security_analyst'])('grants lifecycle:dispose to %s', (role) => {
    expect(permissionsForRoles([role]).has('lifecycle:dispose')).toBe(true)
  })

  it.each(['auditor', 'viewer'])('does not grant lifecycle:dispose to %s', (role) => {
    expect(permissionsForRoles([role]).has('lifecycle:dispose')).toBe(false)
  })
})

describe('expected-account permissions', () => {
  it.each([
    ['admin', [true, true, true]],
    ['security_analyst', [true, true, false]],
    ['auditor', [true, false, false]],
    ['operator', [false, false, false]],
    ['viewer', [false, false, false]],
  ] as const)('matches backend access for %s', (role, expected) => {
    const permissions = permissionsForRoles([role])
    expect(expectedAccountPermissions.map((permission) => permissions.has(permission)))
      .toEqual(expected)
  })
})

describe('scheduled-report permissions', () => {
  it.each([
    ['admin', [true, true, true]],
    ['security_analyst', [true, true, false]],
    ['auditor', [true, false, false]],
    ['viewer', [false, false, false]],
  ] as const)('matches the backend schedule access for %s', (role, expected) => {
    const permissions = permissionsForRoles([role])
    expect(reportPermissions.map((permission) => permissions.has(permission))).toEqual(expected)
  })
})
