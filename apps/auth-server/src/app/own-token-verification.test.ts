import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * NO PRODUCTION CODE CHECKS ONE OF THE SERVER'S OWN TOKENS WITH THE CLASSICAL
 * CHECK (ADR-005, issue #1187).
 *
 * With hybrid signing on, a token protects only where its ML-DSA-65 half is
 * checked. `jwtUtils.verifyAccessToken` checks the Ed25519 half alone, so an
 * attacker who can forge Ed25519 passes it whatever the switch says. Every
 * place where the server checks a token it issued calls
 * `jwtUtils.verifyOwnAccessToken`, which requires the ML-DSA-65 half while
 * hybrid signing is on; `requireJwt` and `verifyRequestAccessToken` make the
 * same check inside the JWT plugin.
 *
 * `jwtUtils.verifyHybridAccessToken` is not the own-token check either: it
 * takes the detached signature from its caller, and with `requirePqc: false`
 * it accepts a token with no post-quantum header on Ed25519 alone.
 *
 * Every source file of `apps/` and `libs/` that is not a test is parsed
 * (syntax only), test helpers under `testing/` included, since some of them
 * are wired into the app. Every mention of either name is listed: an
 * identifier (a call, a property read, a destructured binding, an import, a
 * method of a seam), or a string with that value
 * (`jwtUtils['verifyAccessToken']`). Only the classical verifier's own library
 * and the JWT plugin, which builds the own-token check on them, may mention
 * them. A route that reaches for either check, however it spells the call,
 * fails here.
 *
 * The scan reads the whole workspace, while this project's Nx `test` target
 * hashes only its own inputs; CI's coverage job runs every unit test on each
 * pull request without the Nx cache, so a change elsewhere is still checked.
 */

/** The TypeScript compiler, a process of its own: it parses the sources below. */
const compiler = new API();
afterAll(() => compiler.close());

const WORKSPACE_ROOT = resolve(__dirname, '../../../..');

/**
 * The checks that can accept one of the server's own tokens on Ed25519 alone:
 * the classical check, and the hybrid check whose caller supplies the
 * signature and the policy.
 */
const CLASSICAL_CHECKS = ['verifyAccessToken', 'verifyHybridAccessToken'];

/**
 * Where those checks may be named: the classical verifier's own library, and
 * the JWT plugin that defines both and builds `verifyOwnAccessToken` on them.
 */
const CLASSICAL_HOMES = [
  'libs/server/jwt/src/',
  'libs/fastify/plugins/jwt/src/',
];

/**
 * The places that check a token the server issued, each of which must make
 * the own-token check (#1187): introspection, revocation, token
 * exchange (`subject_token` and `actor_token`) and the admin authority check.
 */
const OWN_TOKEN_CHECKS: Readonly<Record<string, number>> = {
  'apps/auth-server/src/app/routes/oauth/introspect.ts': 1,
  'apps/auth-server/src/app/routes/oauth/revoke.ts': 1,
  'apps/auth-server/src/app/routes/oauth/token.ts': 2,
  'apps/auth-server/src/app/helpers/admin-authority.ts': 1,
};

const SKIPPED_DIRS = new Set([
  'node_modules',
  'dist',
  'out-tsc',
  'coverage',
  'tmp',
]);

function productionSources(dir: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || SKIPPED_DIRS.has(entry.name)) continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...productionSources(path));
    } else if (
      /\.(c|m)?tsx?$/.test(entry.name) &&
      !/\.d\.(c|m)?ts$/.test(entry.name) &&
      !/\.(test|spec)\.(c|m)?tsx?$/.test(entry.name)
    ) {
      found.push(path);
    }
  }
  return found;
}

/** `file:line` of every mention of `name` in a source, as an identifier or a string. */
function mentionsIn(
  source: ts.SourceFile,
  file: string,
  name: string
): string[] {
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    const named =
      ((ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) &&
        node.text === name) ||
      ((ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
        node.text === name);
    if (named) {
      const { line } = source.getLineAndCharacterOfPosition(
        node.getStart(source)
      );
      found.push(`${file}:${line + 1}`);
    }
    node.forEachChild(visit);
  };
  visit(source);
  return found;
}

function mentionsOf(path: string, name: string): string[] {
  const text = readFileSync(path, 'utf8');
  // Only a file whose text holds the name can mention it: the rest are not
  // parsed, which keeps the scan of the workspace fast.
  if (!text.includes(name)) return [];
  const source = compiler.createSourceFile(path, text).sourceFile;
  return mentionsIn(source, relative(WORKSPACE_ROOT, path), name);
}

/** Calls of `….jwtUtils.verifyOwnAccessToken(…)` in a source. */
function ownCheckCalls(path: string): number {
  const text = readFileSync(path, 'utf8');
  const source = compiler.createSourceFile(path, text).sourceFile;
  let calls = 0;
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'verifyOwnAccessToken' &&
      ts.isPropertyAccessExpression(node.expression.expression) &&
      node.expression.expression.name.text === 'jwtUtils'
    ) {
      calls += 1;
    }
    node.forEachChild(visit);
  };
  visit(source);
  return calls;
}

describe('the server checks its own tokens with the own-token check only (#1187)', () => {
  const sources = [
    ...productionSources(join(WORKSPACE_ROOT, 'apps')),
    ...productionSources(join(WORKSPACE_ROOT, 'libs')),
  ];

  it('finds the sources it scans', () => {
    // A scan that read nothing would pass for the wrong reason.
    expect(sources.length).toBeGreaterThan(100);
    expect(sources.map((path) => relative(WORKSPACE_ROOT, path))).toEqual(
      expect.arrayContaining(Object.keys(OWN_TOKEN_CHECKS))
    );
  });

  it(
    'names the classical checks nowhere in production code outside their library and the JWT plugin',
    { timeout: 60_000 },
    () => {
      const outside = sources
        .filter((path) => {
          const file = relative(WORKSPACE_ROOT, path);
          return !CLASSICAL_HOMES.some((home) => file.startsWith(home));
        })
        .flatMap((path) =>
          CLASSICAL_CHECKS.flatMap((name) => mentionsOf(path, name))
        );
      expect(outside).toEqual([]);
    }
  );

  it('makes the own-token check at every place that checks a token the server issued', () => {
    const calls = Object.fromEntries(
      Object.keys(OWN_TOKEN_CHECKS).map((file) => [
        file,
        ownCheckCalls(join(WORKSPACE_ROOT, file)),
      ])
    );
    expect(calls).toEqual(OWN_TOKEN_CHECKS);
  });

  it('finds a classical call however it is spelled (the scan itself)', () => {
    const probe = compiler.createSourceFile(
      'probe.ts',
      [
        'await fastify.jwtUtils.verifyAccessToken(realm, token);',
        "await fastify.jwtUtils['verifyAccessToken'](realm, token);",
        'const { verifyAccessToken } = fastify.jwtUtils;',
        'await fastify.jwtUtils.verifyHybridAccessToken(realm, hybrid, { requirePqc: false });',
      ].join('\n')
    ).sourceFile;
    expect(
      CLASSICAL_CHECKS.flatMap((name) => mentionsIn(probe, 'probe.ts', name))
    ).toEqual(['probe.ts:1', 'probe.ts:2', 'probe.ts:3', 'probe.ts:4']);
  });
});
