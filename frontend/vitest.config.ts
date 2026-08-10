import { defineConfig } from 'vitest/config'

export default defineConfig({
  define: {
    'import.meta.env.VITE_API_BASE_URL': JSON.stringify('http://localhost/api/v1'),
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
})
