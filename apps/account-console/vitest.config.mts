import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig, mergeConfig } from 'vitest/config';

import baseConfig from '../../vitest.config.mts';

const projectRoot = dirname(fileURLToPath(import.meta.url));

// The account console's unit tests. Independent of vite.config.mts, like the
// ceremony app's: the tests render the routes through the router's own server
// renderer behind the app's request handler (src/testing/render.ts), with no
// Start plugin. The browser checks are apps/ui-checks' (the `ui-checks`
// target), and the built image's are CI's `console-smoke` job.
export default mergeConfig(
  baseConfig,
  defineConfig({
    root: projectRoot,
    test: {
      include: ['src/**/*.test.{ts,tsx}'],
    },
  })
);
