import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const WORKSPACE_ROOT = join(import.meta.dirname, '..', '..', '..', '..');

/** The one group of `pattern` in a file of this checkout. */
function imageIn(file: string, pattern: RegExp): string {
  const image = pattern.exec(
    readFileSync(join(WORKSPACE_ROOT, file), 'utf8')
  )?.[1];
  if (image === undefined)
    throw new Error(`${file} names no image where ${pattern} looks for it`);
  return image;
}

/**
 * nginx as the `proxy` service of docker-compose.yml runs it, digest included,
 * so a digest moved there is tested against the reference rules before it is
 * merged (#1547).
 */
export const NGINX_IMAGE = imageIn(
  'docker-compose.yml',
  /^ {2}proxy:\n(?: {4}.*\n)*? {4}image: (\S+)$/m
);

/**
 * Node for the stubs: the base the ceremony-app image is built on. The one it
 * runs on is distroless, whose entrypoint is node already.
 */
export const NODE_IMAGE = imageIn(
  'apps/ceremony-app/Dockerfile',
  /^FROM (\S+) AS builder$/m
);
