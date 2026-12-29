import { defineConfig, mergeConfig } from 'vitest/config';

import baseConfig from './vitest.config.mts';

/**
 * The projects with tests in two environments, Node and Chromium (vitest.browser.mts). Each one's
 * own config says which file runs where.
 */
const UI_PROJECTS = [
  'libs/ui',
  'apps/account-console',
  'apps/admin-console',
  'apps/ceremony-app',
  'apps/developer-portal',
];

/**
 * Every unit test of the repository in one run: CI's `coverage` job, with the thresholds of the
 * root config. The UI projects bring their Node and browser projects; the `node` project here runs
 * the rest.
 *
 * It is a config of its own because `vitest.config.mts` is the base each project's config merges,
 * and one that named projects would hand them to all of those.
 */
export default mergeConfig(
  baseConfig,
  defineConfig({
    test: {
      projects: [
        {
          extends: true,
          test: {
            name: 'node',
            exclude: UI_PROJECTS.map((project) => `${project}/**`),
          },
        },
        ...UI_PROJECTS.map((project) => `./${project}/vitest.config.mts`),
      ],
    },
  })
);
