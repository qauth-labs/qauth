import { defineConfig } from '@playwright/test';

import { ORIGINS } from './harness/ports.mts';

/**
 * The stack spike's browser checks (#471), in Chromium. One worker, in order:
 * the checks read the CSP reports each proxy keeps, which a parallel test
 * would mix in. `harness/serve.mts` starts the whole set-up from the build in
 * `dist/apps/ceremony-spike`, so build first (`nx run ceremony-spike:e2e`
 * does).
 */
export default defineConfig({
  testDir: './e2e',
  testMatch: '**/*.e2e.ts',
  fullyParallel: false,
  workers: 1,
  forbidOnly: true,
  retries: 0,
  reporter: [['list']],
  outputDir: '../../dist/.playwright/apps/ceremony-spike',
  use: {
    browserName: 'chromium',
    trace: 'off',
  },
  webServer: {
    command: 'node harness/serve.mts',
    url: `${ORIGINS.static}/__spike/csp-reports`,
    reuseExistingServer: false,
    timeout: 30_000,
    stdout: 'pipe',
  },
});
