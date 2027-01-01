import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import tailwindcss from '@tailwindcss/vite';
import { defineConfig, mergeConfig } from 'vitest/config';

import { browserProject } from '../../vitest.browser.mts';
import baseConfig from '../../vitest.config.mts';

const projectRoot = dirname(fileURLToPath(import.meta.url));

// The ceremony app's unit tests. Like the developer portal's, this config is
// independent of vite.config.mts: the tests render the routes through the
// router's own server renderer (src/testing/render.ts), with no Start plugin.
// The page scripts' and the screens' tests (`*.browser.test.*`) run in Chromium,
// with the app's stylesheet.
// The browser checks of the pages are apps/ui-checks' (the `ui-checks`
// target), and the built image's are CI's `ceremony-smoke` job.
export default mergeConfig(
  baseConfig,
  defineConfig({
    root: projectRoot,
    test: {
      projects: [
        {
          extends: true,
          test: { name: 'node', include: ['src/**/*.test.{ts,tsx}'] },
        },
        browserProject({
          root: projectRoot,
          plugins: [tailwindcss()],
          stylesheet: 'src/styles/app.css',
        }),
      ],
    },
  })
);
