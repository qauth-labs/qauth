import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig, mergeConfig } from 'vitest/config';

import baseConfig from '../../vitest.config.mts';

const projectRoot = dirname(fileURLToPath(import.meta.url));

// The ceremony app's unit tests. Like the developer portal's, this config is
// independent of vite.config.mts: the tests render the routes through the
// router's own server renderer (src/testing/render.ts), with no Start plugin.
// The browser checks are apps/ui-checks' (the `ui-checks` target), and the
// built image's are CI's `ceremony-smoke` job.
export default mergeConfig(
  baseConfig,
  defineConfig({
    root: projectRoot,
    resolve: {
      // Vitest reads a CSS import as an empty string; the pages link the
      // stylesheet by its URL, so the tests give them one.
      alias: [
        {
          find: /^\.\/app\.css\?url$/,
          replacement: resolve(projectRoot, 'src/testing/stylesheet-url.ts'),
        },
      ],
    },
    test: {
      include: ['{src,checks}/**/*.test.{ts,tsx}'],
    },
  })
);
