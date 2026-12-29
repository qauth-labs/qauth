/**
 * Guard for the one sign-in path (#709): every ceremony runs on the
 * Interaction API and the ceremony app draws it, so the auth server's own
 * sign-in, consent and account pages, and the parked authorization request
 * they returned to, stay gone.
 *
 * No tracked source of `apps/`, `libs/`, `scripts/` or `deploy/` may name one
 * of their modules, by import or by path: an import would not build, and a
 * comment or a script that points there points at nothing.
 *
 * `route-surfaces.test.ts` of the auth server holds the other half: the
 * assembled server registers no route under `/ui`.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';

import { describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..');
const SELF = relative(ROOT, import.meta.filename);

/** What a source may not name: the removed modules, and what only they used. */
const REMOVED = [
  'routes/ui/',
  'ui/login.ts',
  'ui/consent.ts',
  'ui/resume.ts',
  'helpers/pending-authorization',
  'helpers/return-to',
  'helpers/account-changes',
  'helpers/account-pages',
  'helpers/passkey-pages',
  'helpers/recovery-code-pages',
  'helpers/totp-pages',
  'schemas/consent',
  'redirectToLoginWithPendingAuthorization',
  'session:pending-authz',
] as const;

/**
 * The one name one file may hold: the integration suite of the interactions
 * `/oauth/authorize` starts reads the keys of a real Redis and asserts that
 * none is a parked authorization request, so it must name the key.
 */
const ASSERTED_ABSENT = {
  file: 'apps/auth-server/src/app/authorize-interaction.integration.test.ts',
  name: 'session:pending-authz',
} as const;

/** Whether a found line is {@link ASSERTED_ABSENT}, and names nothing else that was removed. */
function isAssertedAbsent(line: string): boolean {
  return (
    line.startsWith(`${ASSERTED_ABSENT.file}:`) &&
    REMOVED.every(
      (name) => line.includes(name) === (name === ASSERTED_ABSENT.name)
    )
  );
}

/**
 * `git grep` for the removed names, as `file:line:text`: text files only, as
 * they are on disk. It exits with 0 when it finds one and 1 when it finds
 * none; anything else means it did not search.
 */
function namesFound(cwd: string, ...args: string[]): string[] {
  const { status, stdout, stderr } = spawnSync(
    'git',
    ['grep', '-nIF', ...REMOVED.flatMap((name) => ['-e', name]), ...args],
    { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }
  );
  expect([0, 1], stderr).toContain(status);
  return stdout.split('\n').filter((line) => line !== '');
}

describe('the removed server-rendered sign-in pages (#709)', () => {
  it(
    'are named by no tracked source of apps/, libs/, scripts/ or deploy/',
    { timeout: 60_000 },
    () => {
      // The changelog says what was removed, by name.
      const exclude = [`:!${SELF}`, ':!*CHANGELOG.md'];
      const found = namesFound(
        ROOT,
        '--',
        'apps',
        'libs',
        'scripts',
        'deploy',
        ...exclude
      );
      expect(found.filter((line) => !isAssertedAbsent(line))).toEqual([]);
    }
  );

  it('would be found by an import, a path or a key', () => {
    const dir = mkdtempSync(join(tmpdir(), 'removed-pages-'));
    try {
      writeFileSync(
        join(dir, 'a.ts'),
        "import { x } from '../helpers/return-to';\n\n// see routes/ui/login.ts\nconst key = 'session:pending-authz:1';\n"
      );
      expect(namesFound(dir, '--no-index', '--', 'a.ts')).toEqual([
        "a.ts:1:import { x } from '../helpers/return-to';",
        'a.ts:3:// see routes/ui/login.ts',
        "a.ts:4:const key = 'session:pending-authz:1';",
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
