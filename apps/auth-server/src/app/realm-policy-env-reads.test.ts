import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

import { CONFIG_KEY_REGISTRY } from '@qauth-labs/server-config';
import { defined } from '@qauth-labs/shared-testing/defined';
import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

import {
  POLICIES_READ_FROM_REALM_ROW,
  POLICIES_WITHOUT_EFFECT,
  SEED_KEYS_READ_FROM_ENVIRONMENT,
} from './helpers/realm-policy-readers';

/**
 * No code of the auth server reads an environment key whose policy it reads
 * from the realm row (ADR-019 Decision 10, #516, #528, #534). Such a key only seeds
 * a new realm's policies (`defaultsFromEnv` and the boot step, which take the
 * whole environment and name no key); a flow that read it again would let the
 * environment overrule a realm, and every realm would get one value.
 *
 * The keys are the registry's: every `realm-seed` key whose policy path is in
 * `POLICIES_READ_FROM_REALM_ROW`, or in `POLICIES_WITHOUT_EFFECT` (#711),
 * under its current name and its old ones. A
 * read is `x.KEY` or `x?.KEY`, `x['KEY']` or ``x[`KEY`]``, or a destructured
 * `{ KEY }` in a declaration or a parameter, in any source file under
 * `apps/auth-server/src` but tests and test support. A key named in a comment,
 * a message or an object literal that sets it (the OpenAPI export's
 * environment) is not a read.
 */

/** The TypeScript compiler, a process of its own: it parses the sources below. */
const compiler = new API();
afterAll(() => compiler.close());

const SOURCE_ROOT = resolve(__dirname, '..');

/**
 * Reads that stay, by key, with the files that make them, relative to
 * `apps/auth-server/src`.
 */
const ALLOWED_READS: Readonly<Record<string, readonly string[]>> = {
  // The JWT plugin's lifespans, which app.ts registers it with: what a realm
  // with no policies yet (counter 0, created by a node of the previous
  // release during a rolling upgrade) runs on until its fill lands
  // (`tokenLifetimesOf`, #527). A realm that has its policies never reads
  // them.
  ACCESS_TOKEN_LIFESPAN: ['app/app.ts'],
  REFRESH_TOKEN_LIFESPAN: ['app/app.ts'],
  // The event retention (#536): what app.ts hands the database plugin as the
  // seed of a new realm's row, and the retention job as the retention of the
  // events whose realm is gone, which no row holds any more. A realm that
  // exists keeps its events as its own row says.
  EVENT_RETENTION_USER_DAYS: ['app/app.ts'],
  EVENT_RETENTION_ADMIN_DAYS: ['app/app.ts'],
};

/**
 * The keys that seed a realm policy and are in none of the places that say who
 * reads it, or in more than one: the boot would tell the operator the wrong
 * thing about such a key, or two things. A secret seeds the realm's secret
 * store (#529), and the boot step says nothing about it.
 *
 * @param readFromRealmRow - the policies the server reads from the realm row
 */
function misplacedSeedKeys(readFromRealmRow: ReadonlySet<string>): string[] {
  return CONFIG_KEY_REGISTRY.flatMap(({ name, seeds, secret }) => {
    if (seeds === undefined) return [];
    const places = [
      readFromRealmRow.has(seeds),
      POLICIES_WITHOUT_EFFECT.has(seeds),
      secret,
      SEED_KEYS_READ_FROM_ENVIRONMENT.get(name) === seeds,
    ].filter(Boolean).length;
    return places === 1 ? [] : [name];
  });
}

/** The environment keys, current and old names, that seed a policy read from the realm row or by nothing. */
function keysReadFromRealmRow(): ReadonlyMap<string, string> {
  const keys = new Map<string, string>();
  for (const key of CONFIG_KEY_REGISTRY) {
    if (key.seeds === undefined) continue;
    if (
      !POLICIES_READ_FROM_REALM_ROW.has(key.seeds) &&
      !POLICIES_WITHOUT_EFFECT.has(key.seeds)
    ) {
      continue;
    }
    keys.set(key.name, key.seeds);
    for (const alias of key.aliases) keys.set(alias.name, key.seeds);
  }
  return keys;
}

/** The names of `keys` that `source` reads, with the line of each read. */
function readsIn(
  source: string,
  keys: ReadonlySet<string>,
  fileName = 'sample.ts'
) {
  const reads: { key: string; line: number }[] = [];
  // A file that names no key cannot read one: parse only the others, which
  // keeps the walk of the whole source tree to a few files.
  if (![...keys].some((key) => source.includes(key))) return reads;
  const file = compiler.createSourceFile(fileName, source).sourceFile;
  const found = (key: string, node: ts.Node) => {
    if (keys.has(key)) {
      reads.push({
        key,
        line: file.getLineAndCharacterOfPosition(node.getStart()).line + 1,
      });
    }
  };
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node)) {
      found(node.name.text, node.name);
    } else if (
      ts.isElementAccessExpression(node) &&
      ts.isStringLiteralLikeNode(node.argumentExpression)
    ) {
      found(node.argumentExpression.text, node.argumentExpression);
    } else if (
      ts.isBindingElement(node) &&
      ts.isObjectBindingPattern(node.parent)
    ) {
      const name = node.propertyName ?? node.name;
      if (
        name !== undefined &&
        (ts.isIdentifier(name) || ts.isStringLiteralLikeNode(name))
      ) {
        found(name.text, name);
      }
    }
    node.forEachChild(visit);
  };
  visit(file);
  return reads;
}

/** Every source file under `dir`, but tests and the test support of `src/testing`. */
function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      return path === join(SOURCE_ROOT, 'testing') ? [] : sourceFiles(path);
    }
    return entry.name.endsWith('.ts') && !/\.(test|spec)\.ts$/.test(entry.name)
      ? [path]
      : [];
  });
}

describe('environment keys of policies read from the realm row (#528, #534)', () => {
  const keys = keysReadFromRealmRow();

  it("covers the verified-account, password and brute-force keys (#528) and those of the verification mail (#711), the old name of the gate's key included", () => {
    for (const [key, path] of [
      ['REQUIRE_VERIFIED_ACCOUNT', 'accounts.requireVerifiedAccount'],
      ['REQUIRE_EMAIL_VERIFIED', 'accounts.requireVerifiedAccount'],
      ['PASSWORD_MIN_SCORE', 'password.minScore'],
      ['FAILED_LOGIN_MAX_ATTEMPTS', 'bruteForce.maxAttempts'],
      ['FAILED_LOGIN_LOCKOUT_DURATION', 'bruteForce.lockoutSeconds'],
      [
        'EMAIL_VERIFICATION_TOKEN_EXPIRY',
        'mail.verificationTokenExpirySeconds',
      ],
      [
        'EMAIL_VERIFICATION_INVALIDATE_EXISTING_ON_RESEND',
        'mail.invalidateExistingTokensOnResend',
      ],
    ]) {
      expect(keys.get(defined(key)), key).toBe(path);
    }
  });

  it('covers the client registration keys (#534), and not the CIMD fetch tuning, which stays a deployment setting', () => {
    for (const [key, path] of [
      [
        'DEFAULT_DYNAMIC_REGISTRATION_SCOPES',
        'registration.dynamicRegistrationAllowedScopes',
      ],
      ['CIMD_ENABLED', 'registration.cimd.enabled'],
      ['CIMD_TRUST_POLICY', 'registration.cimd.trustPolicy'],
      ['CIMD_TRUSTED_DOMAINS', 'registration.cimd.trustedDomains'],
    ]) {
      expect(keys.get(defined(key)), key).toBe(path);
    }
    for (const key of [
      'CIMD_CACHE_DEFAULT_TTL',
      'CIMD_CACHE_MAX_TTL',
      'CIMD_MAX_DOCUMENT_BYTES',
      'CIMD_FETCH_TIMEOUT_MS',
    ]) {
      expect(keys.has(key), key).toBe(false);
    }
  });

  it('covers the sign-up switch, the breach list and the event retention (#1864)', () => {
    for (const [key, path] of [
      ['ALLOW_SIGN_UP', 'accounts.allowSignUp'],
      ['PASSWORD_BREACH_LIST_SOURCE', 'password.breachListSource'],
      ['EVENT_RETENTION_USER_DAYS', 'retention.userEventDays'],
      ['EVENT_RETENTION_ADMIN_DAYS', 'retention.adminEventDays'],
    ]) {
      expect(keys.get(defined(key)), key).toBe(path);
    }
  });

  it('finds a read in each form it looks for, and nothing in a comment, a message or a write', () => {
    const watched = new Set([
      'PASSWORD_MIN_SCORE',
      'FAILED_LOGIN_MAX_ATTEMPTS',
    ]);

    expect(
      readsIn(
        [
          'const a = env.PASSWORD_MIN_SCORE;',
          "const b = env['FAILED_LOGIN_MAX_ATTEMPTS'];",
          'const { PASSWORD_MIN_SCORE } = env;',
          'const { FAILED_LOGIN_MAX_ATTEMPTS: attempts } = process.env;',
          'const c = process.env.PASSWORD_MIN_SCORE;',
          'const d = env?.FAILED_LOGIN_MAX_ATTEMPTS;',
          'const e = env[`PASSWORD_MIN_SCORE`];',
          'function f({ FAILED_LOGIN_MAX_ATTEMPTS }: Env) {}',
        ].join('\n'),
        watched
      ).map((read) => read.line)
    ).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(
      readsIn(
        [
          '// env.PASSWORD_MIN_SCORE only seeds new realms',
          "const message = 'PASSWORD_MIN_SCORE is ignored';",
          'const environment = { PASSWORD_MIN_SCORE: "2" };',
          'const other = env.PASSWORD_MAX_SCORE;',
        ].join('\n'),
        watched
      )
    ).toEqual([]);
  });

  it('is read nowhere in apps/auth-server/src but where a read is allowed', () => {
    const files = sourceFiles(SOURCE_ROOT);
    // The walk found the server's code, the handlers included.
    expect(files).toContain(join(SOURCE_ROOT, 'app/routes/oauth/token.ts'));
    expect(files).toContain(
      join(SOURCE_ROOT, 'app/helpers/account-policies.ts')
    );
    expect(files).toContain(join(SOURCE_ROOT, 'app/routes/oauth/register.ts'));
    expect(files).toContain(join(SOURCE_ROOT, 'app/helpers/cimd.ts'));

    const unexpected: string[] = [];
    for (const file of files) {
      const path = relative(SOURCE_ROOT, file);
      for (const { key, line } of readsIn(
        readFileSync(file, 'utf8'),
        new Set(keys.keys()),
        file
      )) {
        if (!(ALLOWED_READS[key] ?? []).includes(path))
          unexpected.push(`${path}:${line} ${key}`);
      }
    }

    expect(unexpected).toEqual([]);
  }, 30_000);

  it('allows only reads that still happen, of keys it watches', () => {
    for (const [key, paths] of Object.entries(ALLOWED_READS)) {
      expect(keys.has(key), key).toBe(true);
      for (const path of paths) {
        const reads = readsIn(
          readFileSync(join(SOURCE_ROOT, path), 'utf8'),
          new Set([key]),
          path
        );
        expect(reads.length, `${path} ${key}`).toBeGreaterThan(0);
      }
    }
  });
});

/**
 * Every key that seeds a realm policy says who reads that policy (#1864): the
 * boot step takes a policy in no list for one the server still reads from the
 * environment, and tells the operator so. A new policy fails here until its
 * path is where it belongs.
 */
describe('who reads the policy of each seed key of the registry (#1864)', () => {
  it('has each key in exactly one place', () => {
    expect(misplacedSeedKeys(POLICIES_READ_FROM_REALM_ROW)).toEqual([]);
  });

  it.each([
    ['accounts.allowSignUp', 'ALLOW_SIGN_UP'],
    ['password.breachListSource', 'PASSWORD_BREACH_LIST_SOURCE'],
    ['retention.userEventDays', 'EVENT_RETENTION_USER_DAYS'],
    ['retention.adminEventDays', 'EVENT_RETENTION_ADMIN_DAYS'],
  ])(
    'names the key of %s when the path leaves POLICIES_READ_FROM_REALM_ROW',
    (path, key) => {
      const without = new Set(POLICIES_READ_FROM_REALM_ROW);
      expect(without.delete(path)).toBe(true);

      expect(misplacedSeedKeys(without)).toEqual([key]);
    }
  );

  it('lists as read from the environment only keys the server still reads', () => {
    const listed = new Set(SEED_KEYS_READ_FROM_ENVIRONMENT.keys());
    const read = new Set(
      sourceFiles(SOURCE_ROOT).flatMap((file) =>
        readsIn(readFileSync(file, 'utf8'), listed, file).map(({ key }) => key)
      )
    );

    expect([...read].sort()).toEqual([...listed].sort());
  }, 30_000);
});
