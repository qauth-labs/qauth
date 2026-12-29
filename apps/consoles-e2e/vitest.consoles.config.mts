import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitest/config';

import { takesSuite } from './src/config';

const projectRoot = dirname(fileURLToPath(import.meta.url));

/**
 * The consoles' end-to-end suite (#1601): the commands of the docs page
 * operate/consoles, run as they stand on a copy of the checkout, and a sign-in
 * to both consoles in Chromium. The `test-integration` target runs it, and
 * CI's `integration` job runs that target when a pull request changes what the
 * suite covers (the target's inputs).
 *
 * Standalone rather than merged with the root `vitest.config.mts`, like the
 * distributed deployment's suites: that config excludes `*.consoles.test.ts`
 * from the fast suite and carries coverage thresholds for code this test never
 * loads.
 */
export default defineConfig({
  root: projectRoot,
  test: {
    environment: 'node',
    watch: false,
    clearMocks: false,
    // A shard without the suite: a pattern that matches nothing.
    include: takesSuite(process.env['QAUTH_INTEGRATION_SHARD'])
      ? ['src/suites/*.consoles.test.ts']
      : ['src/suites/no-suite-on-this-shard'],
    passWithNoTests: true,
    fileParallelism: false,
    // Each test starts where the one before it stopped, as the page's steps do.
    bail: 1,
    testTimeout: 180_000,
    hookTimeout: 180_000,
  },
});
