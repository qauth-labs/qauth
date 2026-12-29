import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitest/config';

import { suiteFile, suitesOfShard } from './src/config';

const projectRoot = dirname(fileURLToPath(import.meta.url));

/** The suites this run takes: every one, or a shard's (`src/config.ts`). */
const suites = suitesOfShard(process.env['QAUTH_INTEGRATION_SHARD']);

/**
 * The distributed end-to-end suites (#543): each starts the reference
 * distributed deployment with Docker Compose, checks it from outside and
 * removes it. The `test-integration` target runs them, and CI's
 * `integration` job runs that target when a pull request changes what they
 * cover (the target's inputs).
 *
 * Standalone rather than merged with the root `vitest.config.mts`, like the
 * wire and upgrade suites': that config excludes `*.distributed.test.ts`
 * from the fast suite and carries coverage thresholds for code this test
 * never loads. The suites run one after the other: each owns a deployment.
 */
export default defineConfig({
  root: projectRoot,
  test: {
    environment: 'node',
    watch: false,
    clearMocks: false,
    globalSetup: ['./src/global-setup.ts'],
    // A shard past the last suite takes none: a pattern that matches nothing.
    include:
      suites.length > 0
        ? suites.map(suiteFile)
        : ['src/suites/no-suite-on-this-shard'],
    passWithNoTests: true,
    fileParallelism: false,
    // Every request crosses Docker's network to a node that hashes passwords
    // with Argon2id, and a test may stop and start a node.
    testTimeout: 180_000,
    hookTimeout: 180_000,
  },
});
