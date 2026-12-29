#!/usr/bin/env node
/**
 * CI's `flow-tests` job (ADR-021 §3), as `nx run graphs:flow-tests`: runs QAuth's own tests that walk
 * a flow graph where no replay can, and leaves the `delurio-coverage/0` report each of them writes in
 * dist/flow-reports, for `coverage.mjs --tests`.
 *
 * Which tests: every one that imports `@qauth-labs/shared-testing/flow-walk`, so a new one needs no
 * list; `flow-walk-browser` is the same for a test on a page. The `*.integration.test.ts` among them start
 * Postgres and Redis in Docker, and the `*.browser.test.tsx` run in the pinned Playwright's Chromium.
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
const REPORTS = join(ROOT, 'dist/flow-reports');
const FLOW_WALK = /from '@qauth-labs\/shared-testing\/flow-walk(-browser)?'/;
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
    .filter((file) => FLOW_WALK.test(readFileSync(file, 'utf8')))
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
  let failed = false;
  for (const [config, files] of Object.entries(flowTests())) {
    if (files.length === 0)
      throw new Error(`no test of ${config} walks a flow`);
    const { status } = spawnSync(
      process.execPath,
      [VITEST, 'run', '--config', config, ...files],
      {
        cwd: ROOT,
        stdio: 'inherit',
        env: { ...process.env, QAUTH_FLOW_REPORTS: REPORTS },
      }
    );
    failed ||= status !== 0;
  }
  return failed ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href)
  process.exitCode = main();
