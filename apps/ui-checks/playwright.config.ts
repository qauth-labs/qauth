import { join } from 'node:path';

import { defineConfig } from '@playwright/test';

import {
  loadPages,
  selectApps,
  servedApps,
  WORKSPACE_ROOT,
} from './src/registry.js';

/**
 * The UI checks (#557). `UI_CHECKS_APP` names the projects whose registered pages
 * (`pages.json`) a run checks; each UI project's `ui-checks` target sets its own name, so CI's
 * `nx affected -t ui-checks` checks the projects a change reaches. Each named app's server is
 * started, with those of the apps its end-to-end tests go on to (`alsoServes`), and nine suites run on its pages: `a11y`, `keyboard`, `phone`, `mirror` and
 * `links` on every page, `visual` on libs/ui's component gallery (ADR-020 §5 criterion 8), `no-js`, `size` and `csp` on its ceremony pages (ADR-020 §5 criterion 5,
 * #618). With no app named, the run is the checks' own tests (`self-test`), on the pages in
 * fixtures/.
 *
 * Chromium only, at the version `@playwright/test` pins. No retries: a check that passes only on
 * a second try is a flaky check, and CI should say so.
 */
const pages = loadPages();
const apps = selectApps(pages, process.env['UI_CHECKS_APP']);
const CI = Boolean(process.env['CI']);
// One output directory per run, so two runs side by side (CI runs every affected project's
// target at once) do not clear each other's results.
const OUTPUT = join(
  WORKSPACE_ROOT,
  'dist/ui-checks',
  apps.length > 0 ? apps.map((app) => app.project).join('+') : 'self-test'
);

export const PAGE_SUITES = [
  'a11y',
  'keyboard',
  'phone',
  'mirror',
  'visual',
  'links',
  'no-js',
  'size',
  'csp',
] as const;

export default defineConfig({
  testDir: './e2e',
  testMatch: '**/*.e2e.ts',
  // The baselines of the visual check: snapshots/ui/<page>[--<state>]-<scheme>-<width>.png,
  // with no platform suffix, as only the CI container's image makes them (README).
  snapshotPathTemplate: '{testDir}/../snapshots/{arg}{ext}',
  outputDir: join(OUTPUT, 'test-results'),
  fullyParallel: true,
  forbidOnly: CI,
  retries: 0,
  // CI's runner has four cores, and runs one project's checks at a time.
  workers: CI ? 4 : undefined,
  timeout: 90_000,
  reporter: [
    ['list'],
    ['html', { outputFolder: join(OUTPUT, 'report'), open: 'never' }],
  ],
  expect: {
    // Any changed pixel fails, by any amount: Playwright's default tolerance (0.2 per pixel)
    // lets a colour token move a step or two unseen. The baselines come from the same image and
    // browser build as the run, so an unchanged page draws the same pixels.
    toHaveScreenshot: {
      animations: 'disabled',
      caret: 'hide',
      scale: 'css',
      threshold: 0,
      maxDiffPixels: 0,
    },
  },
  use: {
    browserName: 'chromium',
    viewport: { width: 1280, height: 800 },
    deviceScaleFactor: 1,
    locale: 'en-US',
    timezoneId: 'UTC',
    trace: 'off',
  },
  projects:
    apps.length > 0
      ? PAGE_SUITES.map((name) => ({ name, testMatch: `${name}.e2e.ts` }))
      : [{ name: 'self-test', testMatch: /self-test(?:-[a-z-]+)?\.e2e\.ts$/ }],
  webServer: servedApps(pages, apps).map((app) => ({
    name: app.project,
    command: app.server.command,
    cwd: join(WORKSPACE_ROOT, app.server.cwd),
    url: app.server.url,
    // A server already on the port may be another checkout's: never test it by mistake.
    reuseExistingServer: false,
    timeout: 180_000,
    stdout: 'ignore',
    stderr: 'pipe',
    gracefulShutdown: { signal: 'SIGTERM', timeout: 5_000 },
  })),
});
