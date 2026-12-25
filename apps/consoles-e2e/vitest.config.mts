import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig, mergeConfig } from 'vitest/config';

import baseConfig from '../../vitest.config.mts';

const projectRoot = dirname(fileURLToPath(import.meta.url));

// The project's own unit tests, without Docker: the reader of the docs page's
// commands, on the page itself, and the script that makes the consoles'
// clients. The suite (`*.consoles.test.ts`) is excluded by the root config and
// runs only through `vitest.consoles.config.mts`, the `test-integration` target.
export default mergeConfig(
  baseConfig,
  defineConfig({
    root: projectRoot,
    test: {
      include: ['src/**/*.test.ts'],
    },
  })
);
