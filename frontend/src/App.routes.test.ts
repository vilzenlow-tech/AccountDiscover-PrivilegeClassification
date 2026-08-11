// @vitest-environment jsdom
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'

vi.mock('./pages/lifecycle/LifecycleEvents', () => ({
  default: () => createElement('h1', null, 'Lifecycle route leaf'),
}))
vi.mock('./pages/lifecycle/ExpectedAccounts', () => ({
  default: () => createElement('h1', null, 'Expected accounts route leaf'),
}))

import { ConsoleRoutes } from './App'

function renderRoute(path: string): string {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [path] },
      createElement(ConsoleRoutes),
    ),
  )
}

describe('console lifecycle routes', () => {
  it.each([
    ['/lifecycle', 'Lifecycle route leaf'],
    ['/expected-accounts', 'Expected accounts route leaf'],
  ])('renders the registered page at %s', (path, expected) => {
    const markup = renderRoute(path)

    expect(markup).toContain(expected)
    expect(markup).not.toContain('This route does not exist')
  })
})
