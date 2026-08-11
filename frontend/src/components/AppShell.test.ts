// @vitest-environment jsdom
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'

vi.mock('../api/apiSlice', () => ({
  useGetAppStatusQuery: () => ({ data: { env: 'production', demo_mode: false, collector_mode: 'live' } }),
  useGetDashboardMetricsQuery: () => ({ isLoading: false, isError: false }),
}))

import { AppShell } from './AppShell'
import { navItemMatchesPath } from './navMatching'

function navigationFor(role: string): HTMLElement {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/lifecycle'] },
      createElement(
        AppShell,
        {
          roles: [role],
          onLogout: () => undefined,
          children: createElement('main', null, 'Workspace'),
        },
      ),
    ),
  )
  const root = document.createElement('div')
  root.innerHTML = markup
  const navigation = root.querySelector('nav')
  if (!navigation) throw new Error('AppShell did not render its navigation')
  return navigation
}

function links(navigation: HTMLElement): Record<string, string> {
  return Object.fromEntries(
    [...navigation.querySelectorAll('a')].map((link) => [link.textContent?.trim() ?? '', link.getAttribute('href') ?? '']),
  )
}

describe('lifecycle navigation permissions', () => {
  it.each(['admin', 'security_analyst', 'auditor', 'viewer'])('shows Account Lifecycle to authenticated %s users', (role) => {
    expect(links(navigationFor(role))['Account Lifecycle']).toBe('/lifecycle')
  })

  it.each(['admin', 'security_analyst', 'auditor'])('shows Expected Accounts to %s users with view permission', (role) => {
    expect(links(navigationFor(role))['Expected Accounts']).toBe('/expected-accounts')
  })

  it('hides Expected Accounts from viewers', () => {
    expect(links(navigationFor('viewer'))).not.toHaveProperty('Expected Accounts')
  })
})

describe('scheduled-report navigation permissions', () => {
  it.each(['admin', 'security_analyst', 'auditor'])(
    'shows Scheduled Reports to %s users with view permission',
    (role) => {
      expect(links(navigationFor(role))['Scheduled Reports']).toBe('/report-schedules')
    },
  )

  it.each(['operator', 'viewer'])('hides Scheduled Reports from %s users', (role) => {
    expect(links(navigationFor(role))).not.toHaveProperty('Scheduled Reports')
  })
})

describe('current navigation matching', () => {
  it.each([
    ['/lifecycle', '/lifecycle', true],
    ['/lifecycle', '/lifecycle/events/event-1', true],
    ['/lifecycle', '/lifecycle-foo', false],
    ['/expected-accounts', '/expected-accounts-old', false],
    ['/', '/', true],
    ['/', '/lifecycle', false],
  ])('matches nav target %s against %s as %s', (target, pathname, expected) => {
    expect(navItemMatchesPath(target, pathname)).toBe(expected)
  })
})
