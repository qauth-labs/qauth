import { defineConfig } from 'vitest/config';

/**
 * The examples' end-to-end suite (`nx run examples:test-integration`): each
 * example runs against the Docker Compose stack, which e2e/global-setup.ts
 * builds from this checkout and starts once for the run.
 *
 * CI's integration job runs every affected `test-integration` target on each
 * of its legs, with QAUTH_INTEGRATION_SHARD=<leg>/<legs>. The suite shares one
 * stack, so it runs whole on the last leg and the other legs run nothing.
 */
function runsOnThisLeg(): boolean {
  const shard = process.env['QAUTH_INTEGRATION_SHARD'];
  if (shard === undefined || shard === '') return true;
  const match = /^(\d+)\/(\d+)$/.exec(shard);
  if (match === null)
    throw new Error(
      `QAUTH_INTEGRATION_SHARD must be <leg>/<legs>, not "${shard}"`
    );
  return match[1] === match[2];
}

const here = runsOnThisLeg();

export default defineConfig({
  test: {
    name: 'examples',
    environment: 'node',
    include: here ? ['e2e/**/*.e2e.ts'] : [],
    globalSetup: here ? ['e2e/global-setup.ts'] : [],
    passWithNoTests: !here,
    // One stack, one user store: the files run one after another.
    fileParallelism: false,
    testTimeout: 120_000,
    // Building the images and starting the stack takes minutes on a cold runner.
    hookTimeout: 900_000,
  },
});
