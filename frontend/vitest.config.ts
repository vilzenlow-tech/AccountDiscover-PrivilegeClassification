import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

// This file replaces vite.config.js's `test` block for Vitest, so it carries both
// suites with their own contracts:
// - unit (*.test.ts): node by default (files opt into jsdom with a pragma) and a
//   fixed API base URL, set here so the production build is unaffected.
// - components (*.test.tsx): jsdom with Testing Library globals and matchers.
export default defineConfig({
  plugins: [react()],
  define: {
    'import.meta.env.VITE_API_BASE_URL': JSON.stringify('http://localhost/api/v1'),
  },
  test: {
    projects: [
      {
        extends: true,
        test: { name: 'unit', environment: 'node', include: ['src/**/*.test.ts'] },
      },
      {
        extends: true,
        test: {
          name: 'components',
          environment: 'jsdom',
          globals: true,
          setupFiles: ['./src/tests/setup.ts'],
          include: ['src/**/*.test.tsx'],
        },
      },
    ],
  },
})
