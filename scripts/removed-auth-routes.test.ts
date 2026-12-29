/**
 * Guard for the removed password routes (#711, ADR-017 Decision 12): a person
 * signs in through `/oauth/authorize`, signs up on the hosted page and proves
 * an address with an emailed code, so the auth server's `/auth/login`,
 * `/auth/logout`, `/auth/register`, `/auth/verify` and
 * `/auth/resend-verification` stay gone.
 *
 * No tracked source of `apps/`, `libs/`, `scripts/`, `deploy/`, `examples/` or
 * `tools/` may name one, by path, by module or by what only they used: a call
 * to one answers 404, and a comment that points there points at nothing.
 *
 * `/auth/login` and `/auth/logout` are also routes of the developer portal and
 * of the consoles, which sign in as clients of the auth server. Those apps are
 * searched for the other three only.
 *
 * `removed-auth-routes.integration.test.ts` of the auth server holds the other
 * half: each removed route answers 404.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';

import { describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..');
const SELF = relative(ROOT, import.meta.filename);

/** The routes the auth server alone had, and the modules and names only the removed routes used. */
const REMOVED = [
  String.raw`/auth/(register|verify|resend-verification)\b`,
  String.raw`helpers/(auth-events|credential-auth|decoy-hash|email-verification|failed-login|verify-email-page)\b`,
  String.raw`\b(sendVerificationEmail|sendAccountExistsEmail|emailVerificationTokenUtils)\b`,
  String.raw`\bqauth_login_attempts_total\b`,
  String.raw`\b(set|read|clear)LoginCsrfCookie\b`,
].join('|');

/** The two paths the portal and the consoles have as well, as routes of their own. */
const SHARED = String.raw`/auth/(login|logout)\b`;

const SEARCHED = ['apps', 'libs', 'scripts', 'deploy', 'examples', 'tools'];

/**
 * What may name them: released migrations and changelogs, the docs pages
 * (whose upgrade guide maps each route to its replacement), the refusal of the
 * removed configuration keys, the upgrade test (which drives the previous
 * release too), and what keeps the token of a link mailed before the upgrade
 * out of the logs or asks a removed route for its 404.
 */
const NAMES_THEM_AS_GONE = [
  SELF,
  '*CHANGELOG.md',
  'libs/infra/db/drizzle',
  'apps/docs-site/src/content',
  'libs/server/config/src/lib/registry/removed.ts',
  'libs/server/config/src/lib/registry/removed.test.ts',
  'apps/auth-server/src/app/removed-auth-routes.integration.test.ts',
  'apps/auth-server/src/app/service-roles.integration.test.ts',
  'apps/auth-server/src/app/service-roles-routes.test.ts',
  'apps/auth-server/src/app/helpers/request-bounds.test.ts',
  'apps/auth-server/src/config/logger.ts',
  'apps/auth-server/src/config/logger.test.ts',
  'apps/upgrade-test',
  'scripts/upgrade-test',
];

/**
 * The apps that sign in as clients of the auth server, with sign-in routes of
 * their own, the suite that runs the portal's, and the release's check that
 * one image of each serves two realm hosts (#1513), which calls theirs; and
 * the suite that signs in to both consoles (#1601).
 */
const OWN_SIGN_IN_ROUTES = [
  'apps/account-console',
  'apps/admin-console',
  'apps/auth-server/src/app/developer-portal-sign-in.integration.test.ts',
  'apps/consoles-e2e',
  'apps/developer-portal',
  'apps/ui-checks',
  'libs/ui',
  'scripts/release-images',
];

/**
 * `git grep` for `pattern`, as `file:line:text`: text files only, as they are
 * on disk. It exits with 0 when it finds one and 1 when it finds none;
 * anything else means it did not search.
 */
function found(cwd: string, pattern: string, ...args: string[]): string[] {
  const { status, stdout, stderr } = spawnSync(
    'git',
    ['grep', '-nIP', '-e', pattern, ...args],
    {
      cwd,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    }
  );
  expect([0, 1], stderr).toContain(status);
  return stdout.split('\n').filter((line) => line !== '');
}

const without = (paths: readonly string[]) => paths.map((path) => `:!${path}`);

describe('the removed password routes (#711)', () => {
  it('are named by no tracked source', { timeout: 60_000 }, () => {
    expect(
      found(ROOT, REMOVED, '--', ...SEARCHED, ...without(NAMES_THEM_AS_GONE))
    ).toEqual([]);
  });

  it(
    'leave /auth/login and /auth/logout to the portal and the consoles',
    { timeout: 60_000 },
    () => {
      expect(
        found(
          ROOT,
          SHARED,
          '--',
          ...SEARCHED,
          ...without([...NAMES_THEM_AS_GONE, ...OWN_SIGN_IN_ROUTES])
        )
      ).toEqual([]);
    }
  );

  it('would be found by a call, a comment or an import', () => {
    const dir = mkdtempSync(join(tmpdir(), 'removed-auth-routes-'));
    try {
      writeFileSync(
        join(dir, 'a.ts'),
        "await fetch(`${issuer}/auth/register`);\n// as `POST /auth/verify` does\nimport { x } from '../helpers/failed-login';\nconst url = '/auth/login';\nconst kept = '/auth/pass';\n"
      );
      expect(found(dir, REMOVED, '--no-index', '--', 'a.ts')).toEqual([
        'a.ts:1:await fetch(`${issuer}/auth/register`);',
        'a.ts:2:// as `POST /auth/verify` does',
        "a.ts:3:import { x } from '../helpers/failed-login';",
      ]);
      expect(found(dir, SHARED, '--no-index', '--', 'a.ts')).toEqual([
        "a.ts:4:const url = '/auth/login';",
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
