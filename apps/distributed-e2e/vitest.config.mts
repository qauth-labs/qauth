import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig, mergeConfig } from 'vitest/config';

import baseConfig from '../../vitest.config.mts';

const projectRoot = dirname(fileURLToPath(import.meta.url));

// The project's OWN unit tests: its configuration, its HTTP, browser and JWS
// helpers. They run with the rest of the fast suite and need no Docker. The
// suites (`*.distributed.test.ts`) are excluded by the root config and run
// only through `vitest.distributed.config.mts`, the `test-integration` target.
export default mergeConfig(
  baseConfig,
  defineConfig({
    root: projectRoot,
    test: {
      include: ['src/**/*.test.ts'],
    },
  })
);
