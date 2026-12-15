import { defineConfig } from 'vitest/config';

/**
 * The examples' unit tests, which need no server (`nx run examples:test`).
 * The end-to-end suite, `*.e2e.ts`, runs against the Docker Compose stack
 * through vitest.examples.config.mts (`nx run examples:test-integration`).
 */
export default defineConfig({
  test: {
    name: 'examples',
    environment: 'node',
    watch: false,
    include: ['**/*.test.ts'],
    exclude: ['**/node_modules/**'],
  },
});
