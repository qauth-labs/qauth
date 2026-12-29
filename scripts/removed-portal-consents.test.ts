/**
 * Guard for the developer portal's removed consents page (#1512, ADR-020 §1):
 * a person's connected apps belong to their own account, so the account
 * console lists and disconnects them (#691). The portal's `/consents` page and
 * the developer API's consents stay gone.
 *
 * No tracked file of `apps/developer-portal` may name either, by path, by
 * module or by what only they used, and no source of `apps/`, `libs/`,
 * `scripts/`, `deploy/`, `examples/` or `tools/`, nor a file at the root, may
 * name the developer API's consents. Nor may a page of the portal say a feature is "coming soon": the
 * dashboard said so of the API keys long after they shipped.
 *
 * `account-developer-apis.integration.test.ts` of the auth server holds the
 * API's half, that the retired routes answer 404, and
 * `apps/ui-checks/e2e/csp.e2e.ts` the page's.
 */
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';

import { describe, expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '..');
const SELF = relative(ROOT, import.meta.filename);
const PORTAL = 'apps/developer-portal';

/** The page, its modules, and the names only they used. */
const PAGE = [
  String.raw`/consents\b`,
  String.raw`\bconsent-client\b`,
  String.raw`\b(list|revoke)Consents?(Fn|Handler)?\b`,
  String.raw`\bConsentClient\w*`,
  String.raw`\bconsents page\b`,
].join('|');

/** The developer API's consents, by path at any version, by operation or by module. */
const DEVELOPER_CONSENTS = [
  String.raw`/developer/v[\w.-]+/consents\b`,
  String.raw`\bdeveloper\.consents\b`,
  String.raw`routes/developer/consents\b`,
  String.raw`\bregisterDeveloperConsentRoutes\b`,
].join('|');

const SEARCHED = [
  'apps',
  'libs',
  'scripts',
  'deploy',
  'examples',
  'tools',
  // The files at the root: Compose, the example environment.
  ':(glob)*',
];

/**
 * What may name the developer API's consents as gone: the changelogs, the docs
 * pages (whose upgrade guide maps each route to its replacement), and the test
 * that asks a retired route for its 404.
 */
const NAMES_THEM_AS_GONE = [
  SELF,
  '*CHANGELOG.md',
  'apps/docs-site/src/content',
  'apps/auth-server/src/app/account-developer-apis.integration.test.ts',
];

/** `git grep` for `pattern`, as `file:line:text`. 0 is found and 1 is none; anything else did not search. */
function found(cwd: string, pattern: string, ...args: string[]): string[] {
  const { status, stdout, stderr } = spawnSync(
    'git',
    ['grep', '-nIiP', '-e', pattern, ...args],
    {
      cwd,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    }
  );
  expect([0, 1], stderr).toContain(status);
  return stdout.split('\n').filter((line) => line !== '');
}

describe('the removed consents page of the developer portal (#1512)', () => {
  it('is named by no tracked file of the portal', { timeout: 60_000 }, () => {
    expect(found(ROOT, PAGE, '--', PORTAL)).toEqual([]);
  });

  it(
    'leaves no use of the retired consents of the developer API',
    { timeout: 60_000 },
    () => {
      const exclude = NAMES_THEM_AS_GONE.map((path) => `:!${path}`);
      expect(
        found(ROOT, DEVELOPER_CONSENTS, '--', ...SEARCHED, ...exclude)
      ).toEqual([]);
    }
  );

  it('would be found by a link, an import, a call or a comment', () => {
    const dir = mkdtempSync(join(tmpdir(), 'removed-portal-consents-'));
    try {
      writeFileSync(
        join(dir, 'a.tsx'),
        "<Link to=\"/consents\">Authorized apps</Link>;\nimport { x } from '../components/consent-client';\nawait revokeConsentFn({ data: { id } });\n// (e.g. the consents page)\nconst hint = 'approve the consent screen';\n"
      );
      expect(
        found(dir, PAGE, '--no-index', '--', 'a.tsx').map(
          (line) => line.split(':')[1]
        )
      ).toEqual(['1', '2', '3', '4']);
      writeFileSync(
        join(dir, 'b.ts'),
        "fetch('/developer/v1-rc.1/consents');\nconst id = 'developer.consents.list';\nconst kept = '/account/v1-rc.1/consents';\n"
      );
      expect(
        found(dir, DEVELOPER_CONSENTS, '--no-index', '--', 'b.ts').map(
          (line) => line.split(':')[1]
        )
      ).toEqual(['1', '2']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('the pages of the developer portal (#1512)', () => {
  it('call no feature "coming soon"', { timeout: 60_000 }, () => {
    expect(
      found(ROOT, String.raw`coming\s+soon`, '--', `${PORTAL}/src`)
    ).toEqual([]);
  });
});
