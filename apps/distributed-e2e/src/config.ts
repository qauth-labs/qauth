/**
 * What a run of the distributed end-to-end suite takes from its environment.
 *
 * - `QAUTH_INTEGRATION_SHARD` (`<index>/<count>`): CI's `integration` job
 *   runs every `test-integration` target on several runners at once, each
 *   with its shard (#1044). Each suite here starts a deployment of its own,
 *   so a shard takes whole suites: suite k runs on shard (k mod count) + 1.
 *   Unset, the run takes every suite, one after the other.
 * - `QAUTH_E2E_AUTH_SERVER_IMAGE`, `QAUTH_E2E_CEREMONY_APP_IMAGE` and
 *   `QAUTH_E2E_MIGRATION_RUNNER_IMAGE`: the images to run, all or none. None:
 *   the global setup builds them from the checkout, as CI's docker-smoke and
 *   ceremony-smoke jobs do.
 * - `QAUTH_E2E_KEEP=1`: leave each deployment running after its suite.
 */

/** The suites, each with a deployment of its own, in the order a full run takes them. */
export const SUITES = ['deployment', 'rotation', 'sign-in'] as const;

export type Suite = (typeof SUITES)[number];

/** The file of a suite. */
export function suiteFile(suite: Suite): string {
  return `src/suites/${suite}.distributed.test.ts`;
}

/**
 * The suites of a shard: suite k of {@link SUITES} runs on shard
 * (k mod count) + 1, so with as many shards as suites each runs on its own
 * runner, and a shard past the last suite takes none.
 *
 * @param shard - `<index>/<count>`, or undefined for every suite
 * @throws when `shard` is set and does not read `<index>/<count>` with
 *   1 <= index <= count, as the integration config refuses it
 */
export function suitesOfShard(shard: string | undefined): Suite[] {
  if (shard === undefined || shard === '') return [...SUITES];
  const match = /^([1-9][0-9]*)\/([1-9][0-9]*)$/.exec(shard);
  const index = Number(match?.[1]);
  const count = Number(match?.[2]);
  if (match === null || index > count) {
    throw new Error(
      `QAUTH_INTEGRATION_SHARD must read <index>/<count>, with 1 <= index <= count; got ${shard}`
    );
  }
  return SUITES.filter((_, k) => (k % count) + 1 === index);
}

/** The images a run uses. */
export interface E2eImages {
  readonly authServer: string;
  readonly ceremonyApp: string;
  readonly migrationRunner: string;
  /** Whether the global setup builds them from the checkout. */
  readonly build: boolean;
}

/** The tags the global setup builds the images under. */
export const LOCAL_IMAGES = {
  authServer: 'qauth-distributed-e2e/auth-server:local',
  ceremonyApp: 'qauth-distributed-e2e/ceremony-app:local',
  migrationRunner: 'qauth-distributed-e2e/migration-runner:local',
} as const;

/**
 * The images from the environment, or the local tags to build.
 *
 * @throws when some of the three variables are set and not all
 */
export function imagesFromEnv(
  env: Readonly<Record<string, string | undefined>>
): E2eImages {
  const authServer = env['QAUTH_E2E_AUTH_SERVER_IMAGE']?.trim() || undefined;
  const ceremonyApp = env['QAUTH_E2E_CEREMONY_APP_IMAGE']?.trim() || undefined;
  const migrationRunner =
    env['QAUTH_E2E_MIGRATION_RUNNER_IMAGE']?.trim() || undefined;
  if (
    authServer === undefined &&
    ceremonyApp === undefined &&
    migrationRunner === undefined
  ) {
    return { ...LOCAL_IMAGES, build: true };
  }
  if (
    authServer === undefined ||
    ceremonyApp === undefined ||
    migrationRunner === undefined
  ) {
    throw new Error(
      'Set QAUTH_E2E_AUTH_SERVER_IMAGE, QAUTH_E2E_CEREMONY_APP_IMAGE and QAUTH_E2E_MIGRATION_RUNNER_IMAGE together, or none to build them from the checkout'
    );
  }
  return { authServer, ceremonyApp, migrationRunner, build: false };
}

/** True on a CI runner: `CI` set, and not to `0` or `false`, as the integration config reads it. */
export function onCi(
  env: Readonly<Record<string, string | undefined>>
): boolean {
  const ci = env['CI'];
  return (
    ci !== undefined && ci !== '' && ci !== '0' && ci.toLowerCase() !== 'false'
  );
}

/** What the global setup hands every suite. */
export interface E2eContext {
  readonly images: Omit<E2eImages, 'build'>;
  /** Why the suites skip, when they do: no Docker on a machine that is not CI. */
  readonly skip: string | null;
}

declare module 'vitest' {
  export interface ProvidedContext {
    distributedE2e: E2eContext;
  }
}
