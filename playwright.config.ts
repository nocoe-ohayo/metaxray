import { defineConfig } from '@playwright/test';

// E2E runs against the production build (vite preview), not the dev server,
// so the CSP / zero-exfiltration assertions cover what users actually get
// (no Vite HMR client, no dev-only inline scripts).
export default defineConfig({
  testDir: 'tests/e2e',
  timeout: 30_000,
  use: { baseURL: 'http://127.0.0.1:5173' },
  webServer: {
    command: 'npm run build && npx vite preview --host 127.0.0.1 --port 5173 --strictPort',
    url: 'http://127.0.0.1:5173/',
    // No @types/node in this repo; read CI via globalThis instead.
    reuseExistingServer: !(globalThis as { process?: { env?: Record<string, string | undefined> } })
      .process?.env?.CI,
    timeout: 120_000,
  },
});
