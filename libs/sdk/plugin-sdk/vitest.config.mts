import { fileURLToPath } from 'node:url';

import { defineConfig, mergeConfig } from 'vitest/config';

import baseConfig from '../../../vitest.config.mts';

/**
 * The examples (`examples/*`) import this package by its npm name, as a plugin in
 * its own repository does; inside the workspace each entry point resolves to its
 * source. Their own tests run under Node's test runner, not this one:
 * `src/example-plugin.test.ts` and `src/example-credential-adapter.test.ts` run
 * the same checks here.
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
        {
          find: /^@qauth-labs\/plugin-sdk$/,
          replacement: source('./src/index.ts'),
        },
        {
          find: /^@qauth-labs\/plugin-sdk\/host$/,
          replacement: source('./src/host.ts'),
        },
        {
          find: /^@qauth-labs\/plugin-sdk\/testing$/,
          replacement: source('./src/testing/index.ts'),
        },
        {
          find: /^@qauth-labs\/plugin-sdk\/credential-adapter$/,
          replacement: source('./src/credential-adapter/index.ts'),
        },
        {
          find: /^@qauth-labs\/plugin-sdk\/testing\/credential-adapter$/,
          replacement: source('./src/testing/credential-adapter/index.ts'),
        },
      ],
    },
  })
);
