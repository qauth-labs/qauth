/**
 * What no image is built from (#1862): the files that hold a secret. A build
 * stage copies `apps/` and `libs/` whole, less what the ignore file leaves out,
 * so a secret beside a package would stay in the layer cache of the build.
 *
 * BuildKit reads an image's own ignore file in place of the root's, not with
 * it, so each one has to carry the whole list.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..');

/** The patterns every ignore file has. A new kind of secret file is added here. */
const SECRETS = [
  // A registry's token.
  '**/.npmrc',
  // Environment files, except the example.
  '**/.env',
  '**/.env.*',
  '!**/.env.example',
  // The KEK, under the names operate/keys gives it.
  '**/qauth-kek',
  '**/qauth-kek-previous',
  // Private keys.
  '**/*.pem',
  '**/*.key',
  // What the scripts of the distributed deployment write.
  'deploy/reference/distributed/secrets',
  'deploy/reference/distributed/certs',
];

const IGNORE_FILES = execFileSync('git', ['ls-files', '*.dockerignore'], {
  cwd: ROOT,
  encoding: 'utf8',
})
  .split('\n')
  .filter((path) => path !== '');

const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');

/** The patterns of the list that an ignore file lacks, each with the file's name. */
function lacking(path: string, text: string): string[] {
  const lines = new Set(text.split(/\r?\n/).map((line) => line.trim()));
  return SECRETS.filter((pattern) => !lines.has(pattern)).map(
    (pattern) => `${path} lacks ${pattern}`
  );
}

describe('the ignore files of the images', () => {
  it('are the root one and those of the images with their own', () => {
    expect(IGNORE_FILES).toEqual(
      expect.arrayContaining([
        '.dockerignore',
        'apps/account-console/Dockerfile.dockerignore',
        'apps/admin-console/Dockerfile.dockerignore',
        'apps/ceremony-app/Dockerfile.dockerignore',
        'apps/developer-portal/Dockerfile.dockerignore',
      ])
    );
  });

  it.each(IGNORE_FILES)('%s leaves out every secret', (path) => {
    expect(lacking(path, read(path))).toEqual([]);
  });

  it.each(SECRETS)(
    'are found without %s, by the name of the file',
    (pattern) => {
      const path = 'apps/developer-portal/Dockerfile.dockerignore';
      const text = read(path)
        .split('\n')
        .filter((line) => line !== pattern)
        .join('\n');
      expect(lacking(path, text)).toEqual([`${path} lacks ${pattern}`]);
    }
  );
});
