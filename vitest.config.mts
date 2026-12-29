import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    watch: false,
    // Vitest 5 clears every mock before each test by default. Kept off so a
    // call recorded in beforeAll or at module scope still counts, as in v4.
    clearMocks: false,
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
      '**/coverage/**',
      '**/.{idea,git,cache,output,temp,nx}/**',
      '**/{karma,rollup,webpack,vite,vitest,jest,ava,babel,nyc,cypress,tsup,build,eslint,prettier}.config.*',
      // Git worktrees are created under `.claude/worktrees/<id>/`, i.e. INSIDE
      // the repo, so each one is a second full copy of the tree. Without this
      // the root project globs every worktree's tests in alongside its own and
      // registers duplicate Fastify routes ("Method 'POST' already declared for
      // route '/register'"), failing a run that has nothing wrong with it.
      '**/.claude/**',
      // The gitignored scratch directory. The upgrade test (#475) unpacks the
      // baseline release's whole tree into `tmp/upgrade-test/baseline-src/`,
      // tests included, which this run would otherwise glob in after a local
      // `scripts/upgrade-test/upgrade-test.sh` run, against packages the
      // workspace no longer has.
      'tmp/**',
      // The browser tests (#1556) run in Chromium, not here: each UI project's
      // own config runs them (`browserProject`, vitest.browser.mts), and
      // `vitest.unit.config.mts` runs them beside every other unit test.
      '**/*.browser.test.{ts,tsx}',
      // Docker-backed repository integration suite (#167). Kept out of the
      // fast unit run so CI needs no Postgres/Redis; run it via the dedicated
      // `test-integration` target instead.
      '**/*.integration.test.ts',
      // The black-box wire suite (#450) talks to a RUNNING server over HTTP,
      // so it cannot run here. `apps/wire-suite/vitest.wire.config.mts` runs it,
      // through the `wire-suite:run` target and the `wire-suite` CI job.
      '**/*.wire.test.ts',
      // The upgrade test (#475) talks to a RUNNING baseline release and then to
      // the new build. `apps/upgrade-test/vitest.upgrade.config.mts` runs it,
      // through the `upgrade-test:populate`, `:verify-upgrade` and `:smoke` targets and
      // the `upgrade-test` CI job.
      '**/*.upgrade.test.ts',
      // The distributed end-to-end suites (#543) start the reference
      // distributed deployment with Docker Compose.
      // `apps/distributed-e2e/vitest.distributed.config.mts` runs them, through
      // the `distributed-e2e:test-integration` target and CI's `integration` job.
      '**/*.distributed.test.ts',
      // The consoles' end-to-end suite (#1601) runs the commands of the docs page
      // operate/consoles with Docker Compose, and signs in to both consoles.
      // `apps/consoles-e2e/vitest.consoles.config.mts` runs it, through the
      // `consoles-e2e:test-integration` target and CI's `integration` job.
      '**/*.consoles.test.ts',
      // The proxy-headers suite (#575) runs the reference proxy in front of
      // the ceremony-app image in Docker.
      // `deploy/reference/proxy/vitest.proxy-headers.config.mts` runs it,
      // through the `reference-proxy:proxy-headers` target and the
      // `proxy-headers` CI job.
      '**/*.proxy-headers.test.ts',
      // The plugin SDK's example (#1009) is a plugin in a repository of its
      // own, tested with Node's test runner against the packed SDK
      // (`scripts/sdk-release/smoke.mjs`). The SDK's own suite runs the same
      // kit on it (`libs/sdk/plugin-sdk/src/example-plugin.test.ts`).
      'libs/sdk/plugin-sdk/examples/**',
      // The admin SDK's CI example (#669) likewise: a project of its own,
      // tested with Node's runner against the packed SDK; the SDK's suite
      // runs it on the sources (`libs/sdk/admin/src/example.test.ts`).
      'libs/sdk/admin/examples/**',
    ],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'lcov', 'html'],
      exclude: [
        '**/node_modules/**',
        '**/dist/**',
        '**/coverage/**',
        '**/*.config.{js,ts}',
        '**/*.d.ts',
        '**/*.e2e.test.{js,ts}',
        '**/*.integration.test.ts',
        '**/__tests__/**',
        '**/test/**',
        // Data, not code. The browser loads it as a module, which v8 lists.
        '**/*.json',
      ],
      // Modest global gate: comfortably below today's numbers (statements
      // ~80%, branches ~66%) so it passes now and fails CI on a real
      // regression. Ratchet up as the testcontainers suite (#167) lands.
      thresholds: {
        statements: 70,
        branches: 55,
        functions: 65,
        lines: 70,
      },
    },
  },
});
