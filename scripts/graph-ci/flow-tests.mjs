#!/usr/bin/env node
/**
 * CI's `flow-tests` job (ADR-021 §3), as `nx run graphs:flow-tests`: runs QAuth's own tests that walk
 * a flow graph where no replay can, and leaves the `delurio-coverage/0` report each of them writes in
 * dist/flow-reports, for `coverage.mjs --tests`.
 *
 * Which tests: every one that is named `*.flow.*test.ts(x)` or imports `@qauth-labs/shared-testing/flow-walk`,
 * so a new one needs no list; `flow-walk-browser` is the same for a test on a page. The name finds a test that
 * walks through a helper of its app (`apps/admin-console/src/testing/page-walk.tsx`). The `*.integration.test.ts`
 * among them start Postgres and Redis in Docker, and the `*.browser.test.tsx` run in the pinned Playwright's
 * Chromium.
 * One more, FIXTURE_TEST, imports no library of the repository, as nothing under apps/ui-checks may.
 *
 * Exit: 0 every test passed, 1 one did not, or there is none.
 */
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, rmSync } from 'node:fs';
import { join, relative } from 'node:path';
import { pathToFileURL } from 'node:url';

import { ROOT } from '../graph-bindings/flows.mjs';

/** Vitest's command, which the package does not export. */
const VITEST = join(ROOT, 'node_modules/vitest/vitest.mjs');
const UI_CHECKS = join(ROOT, 'apps/ui-checks');
const PLAYWRIGHT = join(UI_CHECKS, 'node_modules/@playwright/test/cli.js');
const REPORTS = join(ROOT, 'dist/flow-reports');
const FLOW_WALK = /from '@qauth-labs\/shared-testing\/flow-walk(-browser)?'/;
const FLOW_TEST = /\.flow(\.browser|\.integration)?\.test\.tsx?$/;
/** The Playwright test that walks the replay's fixture page, from apps/ui-checks. */
export const FIXTURE_TEST = [
  'e2e/self-test-replay.e2e.ts',
  '--project=self-test',
  '--grep=the walks reach every state and transition',
];
const NOT_SOURCE = new Set([
  'node_modules',
  'dist',
  'coverage',
  '.next',
  '.output',
]);

/** The test files under a folder, without what is installed or built. */
function testsUnder(folder) {
  return readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name);
    if (entry.isDirectory())
      return NOT_SOURCE.has(entry.name) ? [] : testsUnder(path);
    return entry.isFile() && /\.test\.tsx?$/.test(entry.name) ? [path] : [];
  });
}

/** The tests that walk a flow, relative to the repository, by the Vitest configuration that runs them. */
export function flowTests() {
  const files = ['apps', 'libs']
    .flatMap((folder) => testsUnder(join(ROOT, folder)))
    .filter(
      (file) =>
        FLOW_TEST.test(file) || FLOW_WALK.test(readFileSync(file, 'utf8'))
    )
    .map((file) => relative(ROOT, file))
    .sort((a, b) => (a < b ? -1 : 1));
  const configOf = (file) => {
    if (file.endsWith('.integration.test.ts'))
      return 'vitest.integration.config.mts';
    // The UI projects' own configs, which run a page's tests in Chromium.
    return /\.browser\.test\.tsx?$/.test(file)
      ? 'vitest.unit.config.mts'
      : 'vitest.config.mts';
  };
  return Object.fromEntries(
    [
      'vitest.config.mts',
      'vitest.unit.config.mts',
      'vitest.integration.config.mts',
    ].map((config) => [
      config,
      files.filter((file) => configOf(file) === config),
    ])
  );
}

function main() {
  rmSync(REPORTS, { recursive: true, force: true });
  const env = { ...process.env, QAUTH_FLOW_REPORTS: REPORTS };
  const run = (cwd, args) =>
    spawnSync(process.execPath, args, { cwd, stdio: 'inherit', env }).status ===
    0;
  let passed = true;
  for (const [config, files] of Object.entries(flowTests())) {
    if (files.length === 0)
      throw new Error(`no test of ${config} walks a flow`);
    passed = run(ROOT, [VITEST, 'run', '--config', config, ...files]) && passed;
  }
  passed = run(UI_CHECKS, [PLAYWRIGHT, 'test', ...FIXTURE_TEST]) && passed;
  return passed ? 0 : 1;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href)
  process.exitCode = main();
