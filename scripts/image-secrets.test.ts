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

/**
 * The other lines that bring a file back. The last line that matches a file
 * counts, so one more, such as `!apps/**`, could bring a secret back with it.
 */
const READMES = ['!apps/**/README.md', '!libs/**/README.md'];

const IGNORE_FILES = execFileSync('git', ['ls-files', '*.dockerignore'], {
  cwd: ROOT,
  encoding: 'utf8',
})
  .split('\n')
  .filter((path) => path !== '');

const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');

/** What lets a secret into the builds of an ignore file, each with the file's name. */
function gaps(path: string, text: string): string[] {
  const lines = text.split(/\r?\n/).map((line) => line.trim());
  const known = [...SECRETS, ...READMES];
  return [
    ...SECRETS.filter((pattern) => !lines.includes(pattern)).map(
      (pattern) => `${path} lacks ${pattern}`
    ),
    ...lines
      .filter((line) => line.startsWith('!') && !known.includes(line))
      .map((line) => `${path} brings files back with ${line}`),
  ];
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
    expect(gaps(path, read(path))).toEqual([]);
  });

  const PORTAL = 'apps/developer-portal/Dockerfile.dockerignore';

  it.each(SECRETS)(
    'are found without %s, by the name of the file',
    (pattern) => {
      const text = read(PORTAL)
        .split('\n')
        .filter((line) => line !== pattern)
        .join('\n');
      expect(gaps(PORTAL, text)).toEqual([`${PORTAL} lacks ${pattern}`]);
    }
  );

  it('are found with a line that brings other files back', () => {
    expect(gaps(PORTAL, `${read(PORTAL)}\n!apps/**\n`)).toEqual([
      `${PORTAL} brings files back with !apps/**`,
    ]);
  });
});
