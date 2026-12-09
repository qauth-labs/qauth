import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig, mergeConfig } from 'vitest/config';

import baseConfig from '../../vitest.config.mts';

const projectRoot = dirname(fileURLToPath(import.meta.url));

// The spike's unit tests: the inline-code parser, the proxy's header rules and
// the contract names. Its browser checks are Playwright's (`*.e2e.ts`, the
// `e2e` target), which no vitest run collects.
export default mergeConfig(
  baseConfig,
  defineConfig({
    root: projectRoot,
    test: {
      include: ['{src,harness}/**/*.test.ts'],
    },
  })
);
