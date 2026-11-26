import type React from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { useGetAppStatusQuery, useGetDashboardMetricsQuery } from '../api/apiSlice'
import { permissionsForRoles, type Permission } from '../app/rbac'
import { navItemMatchesPath } from './navMatching'
import { cx } from './ui'

export type NavItem = { to: string; label: string; permission?: Permission }
export type NavGroup = { label: string; items: NavItem[] }

export const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Operations',
    items: [
      { to: '/', label: 'Dashboard' },
      { to: '/assets', label: 'Assets' },
      { to: '/scans', label: 'Scans' },
      { to: '/accounts', label: 'Accounts' },
      { to: '/findings', label: 'Privileged findings', permission: 'findings:view' },
    ],
  },
  {
    label: 'Governance',
    items: [
      { to: '/password-policy', label: 'Password policy' },
      { to: '/lifecycle', label: 'Account lifecycle' },
      { to: '/expected-accounts', label: 'Expected accounts', permission: 'expected_accounts:view' },
      { to: '/connectors', label: 'Connectors and agents' },
      { to: '/tags', label: 'Tags and applications' },
    ],
  },
  {
    label: 'Assurance',
    items: [
      { to: '/reports', label: 'Reports and exports' },
      { to: '/report-schedules', label: 'Scheduled reports', permission: 'reports:view' },
      { to: '/audit', label: 'Audit log' },
      { to: '/users', label: 'User management', permission: 'user:manage' },
      { to: '/authentication', label: 'Authentication', permission: 'settings:manage' },
      { to: '/my-passkeys', label: 'My passkeys' },
      { to: '/settings', label: 'Settings' },
    ],
  },
]

function StatusDot({ tone, children }: { tone: 'green' | 'amber' | 'red'; children: React.ReactNode }) {
  const dot = { green: 'bg-emerald-600', amber: 'bg-amber-500', red: 'bg-red-600' }[tone]
  return (
    <span className="inline-flex items-center gap-2 text-xs text-slate-600">
      <span className={cx('h-1.5 w-1.5 rounded-full', dot)} />{children}
    </span>
  )
}

function HealthPill() {
  // Honest backend health derived from a real API query (not a hardcoded value).
  const { isLoading, isError } = useGetDashboardMetricsQuery()
  const tone = isLoading ? 'amber' : isError ? 'red' : 'green'
  const label = isLoading ? 'Checking API' : isError ? 'API offline' : 'API online'
  return <StatusDot tone={tone}>{label}</StatusDot>
}

function DataSourcePill() {
  const { data, isError } = useGetAppStatusQuery()
  if (isError) return <StatusDot tone="red">Backend support not available</StatusDot>
  if (!data) return null
  const showDemo = data.env === 'development' && data.demo_mode
  if (showDemo) return <StatusDot tone="amber">Demo mode · {data.collector_mode} collectors</StatusDot>
  return <StatusDot tone="green">Real backend data</StatusDot>
}

export function AppShell({
  userEmail, roles, children, onLogout,
}: {
  userEmail?: string
  roles?: string[]
  children: React.ReactNode
  onLogout: () => void
}) {
  const location = useLocation()
  const permissions = permissionsForRoles(roles ?? [])
  const visibleGroups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => !item.permission || permissions.has(item.permission)),
  })).filter((group) => group.items.length)
  const current = NAV_GROUPS.flatMap((g) => g.items)
    .find((item) => navItemMatchesPath(item.to, location.pathname))

  return (
    <div className="min-h-screen bg-[var(--page)] text-slate-950">
      <div className="grid min-h-screen grid-cols-1 lg:grid-cols-[256px_minmax(0,1fr)]">
        <aside className="hidden bg-slate-950 text-slate-300 lg:sticky lg:top-0 lg:flex lg:h-screen lg:flex-col">
          <div className="px-5 pb-2 pt-5">
            <div className="text-[15px] font-medium leading-5 text-white">Account Discovery</div>
            <div className="text-xs leading-4 text-slate-500">Privilege control console</div>
          </div>
          <nav className="flex-1 overflow-y-auto px-3 pb-4">
            {visibleGroups.map((group) => (
              <div key={group.label} className="mt-6">
                <div className="px-3 pb-2 text-xs text-slate-500">{group.label}</div>
                <div className="space-y-0.5">
                  {group.items.map((item) => (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === '/'}
                      className={({ isActive }) => cx(
                        'flex h-9 items-center rounded-lg px-3 text-sm transition-colors',
                        isActive
                          ? 'bg-white/[0.08] text-white shadow-[inset_0_1px_0_rgb(255_255_255/0.06)]'
                          : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-100',
                      )}
                    >
                      {item.label}
                    </NavLink>
                  ))}
                </div>
              </div>
            ))}
          </nav>
          <div className="border-t border-white/[0.08] px-5 py-4">
            <div className="truncate text-sm text-slate-200">{userEmail ?? 'Operator'}</div>
            {roles?.length ? <div className="mt-0.5 truncate font-mono text-xs text-slate-500">{roles.join(', ')}</div> : null}
            <button className="mt-3 text-xs text-slate-400 transition-colors hover:text-white" onClick={onLogout}>Sign out</button>
          </div>
        </aside>

        <div className="min-w-0">
          <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur">
            <div className="mx-auto flex h-14 max-w-[1600px] items-center justify-between gap-4 px-4 lg:px-8">
              <div className="text-sm font-medium text-slate-950">{current?.label ?? 'Workspace'}</div>
              <div className="flex items-center gap-5">
                <DataSourcePill />
                <HealthPill />
              </div>
            </div>
          </header>
          <main className="mx-auto min-w-0 max-w-[1600px] px-4 py-6 lg:px-8">{children}</main>
        </div>
      </div>
    </div>
  )
}
