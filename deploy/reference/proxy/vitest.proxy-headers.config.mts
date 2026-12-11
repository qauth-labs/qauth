import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitest/config';

const projectRoot = dirname(fileURLToPath(import.meta.url));

/**
 * The proxy-headers suite (#575): the reference proxy in front of the
 * ceremony-app image, with a hostile stub app and stacks with one rule taken
 * out. `reference-proxy:proxy-headers` runs it, and CI's `proxy-headers` job,
 * which builds the image first.
 *
 * Standalone rather than merged with the root `vitest.config.mts`, which
 * excludes `*.proxy-headers.test.ts` from the fast suite. One file, its
 * containers started once in `beforeAll`; building the image there, when
 * `QAUTH_CEREMONY_APP_IMAGE` names none, takes minutes.
 */
export default defineConfig({
  root: projectRoot,
  test: {
    environment: 'node',
    watch: false,
    // Vitest 5 clears every mock before each test by default. Kept off, as in
    // the root config.
    clearMocks: false,
    include: ['test/**/*.proxy-headers.test.ts'],
    testTimeout: 60_000,
    hookTimeout: 1_200_000,
  },
});
