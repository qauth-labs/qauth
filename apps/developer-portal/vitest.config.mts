import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import tailwindcss from '@tailwindcss/vite';
import { defineConfig, mergeConfig } from 'vitest/config';

import { browserProject } from '../../vitest.browser.mts';
import baseConfig from '../../vitest.config.mts';

const projectRoot = dirname(fileURLToPath(import.meta.url));

// #285: see apps/auth-server/vitest.config.mts. This file was the same verbatim
// re-export of the root config, so `root` fell back to the launching cwd and
// project-scoped runs collected the whole monorepo. Note this config is
// deliberately independent of vite.config.mts — the portal's component tests
// rely on esbuild's built-in JSX transform, not on the TanStack Start / React
// plugin pipeline used for building the app. The components' tests
// (`*.browser.test.tsx`) run in Chromium with the app's stylesheet.
export default mergeConfig(
  baseConfig,
  defineConfig({
    root: projectRoot,
    test: {
      projects: [
        {
          extends: true,
          test: {
            name: 'node',
            include: ['src/**/*.{test,spec}.?(c|m)[jt]s?(x)'],
          },
        },
        browserProject({
          root: projectRoot,
          plugins: [tailwindcss()],
          stylesheet: 'src/routes/root.css',
          // The scan follows a test's imports into the server actions it mocks, and TanStack
          // Start cannot be bundled outside its own Vite plugin. No test loads it.
          optimizeDeps: { exclude: ['@tanstack/react-start'] },
        }),
      ],
    },
  })
);
