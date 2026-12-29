import { readFileSync } from 'node:fs';
import path from 'node:path';

/**
 * Absolute path to the root `docker-compose.yml`, resolved from
 * `process.cwd()` as `QAUTH_MIGRATIONS_FOLDER` is: every integration entry
 * point runs vitest from the workspace root.
 */
export const QAUTH_COMPOSE_FILE = path.resolve(
  process.cwd(),
  'docker-compose.yml'
);

/**
 * The image a service of `docker-compose.yml` runs, digest included.
 *
 * The container-backed suites start Postgres and Redis from it, so they test
 * the image a deployment runs. Dependabot moves the digest in the Compose
 * file (#1547), and the suites follow it with no second copy to keep.
 */
export function composeImage(
  service: 'postgres' | 'redis',
  composeFile: string = QAUTH_COMPOSE_FILE
): string {
  let inService = false;
  for (const line of readFileSync(composeFile, 'utf8').split(/\r?\n/)) {
    // A service is a key at two spaces, and its own keys stand at four.
    if (/^ {2}[^\s#]/.test(line)) inService = line === `  ${service}:`;
    const image = inService ? /^ {4}image: (\S+)$/.exec(line)?.[1] : undefined;
    if (image !== undefined) return image;
  }
  throw new Error(`${composeFile} names no image for the service ${service}`);
}
