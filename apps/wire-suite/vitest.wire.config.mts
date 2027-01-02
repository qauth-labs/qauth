import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitest/config';

import { AUTHORITY_TREE_URL_VARIABLE, hasAuthorityTree } from './src/config';

const projectRoot = dirname(fileURLToPath(import.meta.url));

const authorityTree = hasAuthorityTree();

// Vitest reads this file once for each project.
const SAID_SKIPPED = Symbol.for('qauth.wire-suite.authority-tree-skipped');
const run = globalThis as { [SAID_SKIPPED]?: true };
if (!authorityTree && run[SAID_SKIPPED] === undefined) {
  run[SAID_SKIPPED] = true;
  console.warn(
    `wire-suite: the project authority-tree is skipped: ${AUTHORITY_TREE_URL_VARIABLE} is not set`
  );
}

/**
 * The wire suite (ADR-018 §5): black-box tests against a RUNNING QAuth.
 *
 * Deliberately standalone rather than merged with the root `vitest.config.mts`:
 * that config excludes `*.wire.test.ts` from the fast suite, carries coverage
 * thresholds for code this suite never loads, and inlines server-side modules
 * this suite must never import.
 *
 * The global setup refuses to start unless `QAUTH_WIRE_ALLOW_WRITES=1`, before
 * any test file is collected (see `src/global-setup.ts`). Each project names
 * its own: one the root config had would run whichever project was asked for.
 *
 * Two projects for the server of `QAUTH_BASE_URL`, run one after the other.
 * `suites/rate-limit/**` spends a per-address budget on purpose, so it runs in a
 * later group (`sequence.groupOrder`) and cannot starve a test that needs that
 * budget.
 *
 * A third, `authority-tree`, for a second server, which has the Authority Tree
 * on (#1728). A run without that server leaves it out and says so; a run of it
 * alone (`--project authority-tree`) then fails, as no project has that name.
 */
export default defineConfig({
  root: projectRoot,
  test: {
    environment: 'node',
    watch: false,
    // Vitest 5 clears every mock before each test by default. Kept off so a
    // call recorded in beforeAll or at module scope still counts, as in v4.
    clearMocks: false,
    // Every request crosses a real network and every sign-in hashes a
    // password with Argon2id.
    testTimeout: 30_000,
    hookTimeout: 30_000,
    // Several files sign the run's one account in at once. The failure ladder
    // counts an attempt of an account until its password proves right, and
    // makes the next one wait from the fifth on (ADR-017 Decision 7). Four
    // workers keep the suite below that on a host with any number of cores.
    maxWorkers: 4,
    projects: [
      {
        extends: true,
        test: {
          name: 'wire',
          include: ['src/suites/**/*.wire.test.ts'],
          exclude: ['src/suites/rate-limit/**', 'src/suites/authority-tree/**'],
          globalSetup: ['./src/global-setup.ts'],
        },
      },
      {
        extends: true,
        test: {
          name: 'wire-budget',
          include: ['src/suites/rate-limit/**/*.wire.test.ts'],
          globalSetup: ['./src/global-setup.ts'],
          sequence: { groupOrder: 1 },
        },
      },
      ...(authorityTree
        ? [
            {
              extends: true as const,
              test: {
                name: 'authority-tree',
                include: ['src/suites/authority-tree/**/*.wire.test.ts'],
                globalSetup: ['./src/authority-tree-setup.ts'],
              },
            },
          ]
        : []),
    ],
  },
});
