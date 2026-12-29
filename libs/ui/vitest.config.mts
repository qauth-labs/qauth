import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import tailwindcss from '@tailwindcss/vite';
import { defineConfig, mergeConfig } from 'vitest/config';

import { browserProject } from '../../vitest.browser.mts';
import baseConfig from '../../vitest.config.mts';

const projectRoot = dirname(fileURLToPath(import.meta.url));

// Two projects: `node` runs the unit tests in Node, `browser` the component
// tests (`*.browser.test.*`, the gallery's included) in Chromium.
export default mergeConfig(
  baseConfig,
  defineConfig({
    root: projectRoot,
    test: {
      projects: [
        { extends: true, test: { name: 'node' } },
        browserProject({
          root: projectRoot,
          plugins: [tailwindcss()],
          stylesheet: 'src/testing/browser.css',
        }),
      ],
    },
  })
);
