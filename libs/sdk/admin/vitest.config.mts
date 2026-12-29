import { fileURLToPath } from 'node:url';

import { defineConfig, mergeConfig } from 'vitest/config';

import baseConfig from '../../../vitest.config.mts';

/**
 * The CI example (`examples/ci-realm-import`) imports this package by its npm
 * name, as a project of its own does; inside the workspace the name resolves
 * to the source. Its own test runs under Node's test runner against the packed
 * SDK (`scripts/sdk-release/smoke.mjs`), not this one:
 * `src/example.test.ts` runs the example here.
 */
const source = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export default mergeConfig(
  baseConfig,
  defineConfig({
    test: {
      exclude: ['examples/**'],
    },
    resolve: {
      alias: [
        { find: /^@qauth-labs\/admin$/, replacement: source('./src/index.ts') },
      ],
    },
  })
);
