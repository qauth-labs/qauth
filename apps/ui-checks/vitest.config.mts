import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig, mergeConfig } from 'vitest/config';

import baseConfig from '../../vitest.config.mts';

const projectRoot = dirname(fileURLToPath(import.meta.url));

// The unit tests of the UI checks (#557): pages.json, the allowlist and the baselines on disk.
// The browser checks themselves are Playwright suites (e2e/*.e2e.ts), which this does not run.
export default mergeConfig(
  baseConfig,
  defineConfig({
    root: projectRoot,
    test: {
      include: ['src/**/*.test.ts', 'effect-stub/**/*.test.ts'],
    },
  })
);
