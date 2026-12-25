import { fileURLToPath } from 'node:url';

/**
 * What the suite reads of its environment, and where the repository is.
 *
 * - `QAUTH_INTEGRATION_SHARD` (`<index>/<count>`): CI's `integration` job runs
 *   every `test-integration` target on several runners at once, each with its
 *   shard (#1044). This project has one suite, which the first shard takes.
 * - `CI`: a run without Docker fails there, and skips elsewhere.
 * - `QAUTH_E2E_KEEP=1`: leave the stack and its directory after the run.
 */

/** The repository's root. */
export const WORKSPACE_ROOT = fileURLToPath(new URL('../../../', import.meta.url));

/** The docs page whose commands the suite runs, from the repository's root. */
export const CONSOLES_PAGE = 'apps/docs-site/src/content/docs/operate/consoles.md';

/** The heading of the page's walkthrough. */
export const WALKTHROUGH = 'Set both up on one machine';

/**
 * Whether a shard takes the suite: the first one does, or a run with no shard.
 *
 * @param shard - `<index>/<count>`, or undefined
 * @throws when `shard` is set and does not read `<index>/<count>` with
 *   1 <= index <= count, as the integration config refuses it
 */
export function takesSuite(shard: string | undefined): boolean {
  if (shard === undefined || shard === '') return true;
  const match = /^([1-9][0-9]*)\/([1-9][0-9]*)$/.exec(shard);
  const index = Number(match?.[1]);
  if (match === null || index > Number(match[2])) {
    throw new Error(
      `QAUTH_INTEGRATION_SHARD must read <index>/<count>, with 1 <= index <= count; got ${shard}`
    );
  }
  return index === 1;
}

/** True on a CI runner: `CI` set, and not to `0` or `false`, as the integration config reads it. */
export function onCi(env: Readonly<Record<string, string | undefined>>): boolean {
  const ci = env['CI'];
  return ci !== undefined && ci !== '' && ci !== '0' && ci.toLowerCase() !== 'false';
}
