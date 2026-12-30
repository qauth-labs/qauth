import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

import { isReservedClaim } from '@qauth-labs/shared-claim-mappers';
import { SERVER_SET_CLAIMS } from '@qauth-labs/shared-user-profile';
import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * NO MAPPER OUTPUT IS AN ACCOUNT IDENTIFIER (ADR-020 fork E, issue #703).
 *
 * A token mapper turns an account's data into claims; nothing may turn a
 * mapped claim back into the account, a session or a client that a lookup
 * finds. Two rules keep it so, and this file holds both:
 *
 * 1. Where the mapper output goes. Every production source file of `apps/`
 *    and `libs/` is parsed (syntax only), and the mapper language's apply
 *    functions and the claim step are imported only by the files that add
 *    mapped claims to a token or a userinfo response. In those files, the
 *    claim step's result is read only as the claims of a token
 *    (`additionalClaims: mapped.accessToken`), of the userinfo response
 *    (`addMappedClaims(…, mapped.userinfo)`) and as the audiences added to
 *    `aud` (`withMappedAudiences(…, mapped, …)`); never anywhere a lookup
 *    could read it.
 *    The identity-provider mappers (#713) go the other way, from an upstream
 *    provider's claim to an attribute of the account it already found. Their
 *    apply functions are imported only by the helper that runs them at the
 *    upstream sign-in, what turns their output into attribute rows only by
 *    that sign-in and the link it finishes, and the rows are written only by
 *    the attribute repository's upsert.
 * 2. What a token's reader takes. Every claim QAuth reads back from a token
 *    to find an account, a session or a client is reserved, so no mapper
 *    writes one: the token builders and the userinfo response add a mapped
 *    claim only under a name the server does not set. The access token's
 *    claim schema is held to the same rule in `@qauth-labs/server-jwt`.
 *
 * The scan reads the whole workspace, while this project's Nx `test` target
 * hashes only its own inputs; CI's coverage job runs every unit test on each
 * pull request without the Nx cache, so a change elsewhere is still checked.
 */

/** The TypeScript compiler, a process of its own: it parses the sources below. */
const compiler = new API();
afterAll(() => compiler.close());

const WORKSPACE_ROOT = resolve(__dirname, '../../../..');

/** The functions of the mapper language that produce or add mapped claims. */
const APPLYING = new Set([
  'applyTokenMappers',
  'addMappedClaims',
  'applyUpstreamClaimMapper',
  'mapUpstreamClaims',
  'mappedUpstreamAttributes',
  'stillAcceptedAttributes',
  'mappedAttributeRows',
  'storeMappedAttributes',
  'resolveMappedClaims',
  'resolveClientRoleClaims',
  'withMappedAudiences',
  'mappedAudiencesFor',
  'consentAudienceOf',
]);

/** The files that may import each one, outside the mapper library itself. */
const ALLOWED_IMPORTERS: Readonly<Record<string, readonly string[]>> = {
  applyTokenMappers: [
    'apps/auth-server/src/app/helpers/mapped-audiences.ts',
    'apps/auth-server/src/app/helpers/token-claims.ts',
  ],
  addMappedClaims: [
    'apps/auth-server/src/app/routes/oauth/userinfo.ts',
    'libs/server/jwt/src/lib/jwt-service.ts',
  ],
  // One mapper alone, which only `mapUpstreamClaims` runs.
  applyUpstreamClaimMapper: [],
  // The identity-provider mappers (#713), and what turns their output into rows.
  mapUpstreamClaims: ['apps/auth-server/src/app/helpers/upstream-mappers.ts'],
  mappedUpstreamAttributes: [
    'apps/auth-server/src/app/helpers/upstream-sign-in.ts',
  ],
  // Used only where they are defined, by `storeMappedAttributes`.
  stillAcceptedAttributes: [],
  mappedAttributeRows: [],
  storeMappedAttributes: [
    'apps/auth-server/src/app/helpers/upstream-links.ts',
    'apps/auth-server/src/app/helpers/upstream-sign-in.ts',
  ],
  resolveMappedClaims: [
    'apps/auth-server/src/app/routes/oauth/token.ts',
    'apps/auth-server/src/app/routes/oauth/userinfo.ts',
  ],
  resolveClientRoleClaims: ['apps/auth-server/src/app/routes/oauth/token.ts'],
  withMappedAudiences: ['apps/auth-server/src/app/routes/oauth/token.ts'],
  // The audience mappers' resources, which only the consent step shows.
  mappedAudiencesFor: [],
  consentAudienceOf: [
    'apps/auth-server/src/app/helpers/authorization-interaction.ts',
    'apps/auth-server/src/app/helpers/device-entry.ts',
  ],
};

/** The claim step's result, as a token builder or the userinfo response may read it. */
const MAPPED_MEMBERS = new Set(['accessToken', 'idToken', 'userinfo']);

/** The claim steps, whose results are followed: a person's token, and a client's own (#1511). */
const CLAIM_STEPS = new Set(['resolveMappedClaims', 'resolveClientRoleClaims']);

/** Whether `node` is a call of a claim step, awaited or in one branch of a condition. */
function callsClaimStep(node: ts.Expression): boolean {
  if (ts.isAwaitExpression(node)) return callsClaimStep(node.expression);
  if (ts.isConditionalExpression(node)) {
    return callsClaimStep(node.whenTrue) || callsClaimStep(node.whenFalse);
  }
  return (
    ts.isCallExpression(node) &&
    ts.isIdentifier(node.expression) &&
    CLAIM_STEPS.has(node.expression.text)
  );
}

function productionFiles(dir: string, found: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (
      entry.name === 'node_modules' ||
      entry.name === 'dist' ||
      entry.name.startsWith('.')
    ) {
      continue;
    }
    const path = join(dir, entry.name);
    if (entry.isDirectory()) productionFiles(path, found);
    else if (
      /\.(ts|tsx|mts)$/.test(entry.name) &&
      !/\.(test|spec|integration\.test|e2e\.test)\.(ts|tsx|mts)$/.test(
        entry.name
      ) &&
      !entry.name.endsWith('.d.ts') &&
      !path.includes(`${join('src', 'testing')}`)
    ) {
      found.push(path);
    }
  }
  return found;
}

interface Scan {
  /** `name -> files` that import one of {@link APPLYING}. */
  readonly importers: Map<string, string[]>;
  /** Each read of a claim step's result that is none of the allowed ones. */
  readonly strayReads: { file: string; text: string }[];
  /** The files that bind a claim step's result, with how many they bind. */
  readonly bindings: { file: string; name: string }[];
  /** Each call of `mappedAttributeRows`, and whether an attribute upsert takes it. */
  readonly rows: { file: string; upserted: boolean }[];
}

/** Whether `node` is inside the arguments of a `….userAttributes.upsertMany(…)` call. */
function isUpserted(node: ts.Node): boolean {
  for (let at = node; at.parent !== undefined; at = at.parent) {
    const call = at.parent;
    if (
      ts.isCallExpression(call) &&
      call.arguments.some((argument) => argument === at) &&
      ts.isPropertyAccessExpression(call.expression) &&
      call.expression.name.text === 'upsertMany' &&
      ts.isPropertyAccessExpression(call.expression.expression) &&
      call.expression.expression.name.text === 'userAttributes'
    ) {
      return true;
    }
    if (ts.isFunctionLike(call)) return false;
  }
  return false;
}

/** Whether `node` is read as one of the allowed uses of a claim step's result. */
function isAllowedRead(node: ts.Identifier): boolean {
  const parent = node.parent;
  // `withMappedAudiences(aud, clientId, mapped, grant)`
  if (ts.isCallExpression(parent) && parent.arguments.indexOf(node) === 2) {
    return (
      ts.isIdentifier(parent.expression) &&
      parent.expression.text === 'withMappedAudiences'
    );
  }
  if (
    !ts.isPropertyAccessExpression(parent) ||
    parent.expression !== node ||
    !MAPPED_MEMBERS.has(parent.name.text)
  ) {
    return false;
  }
  const use = parent.parent;
  // `additionalClaims: mapped.accessToken` in a token's payload
  if (ts.isPropertyAssignment(use) && use.initializer === parent) {
    return ts.isIdentifier(use.name) && use.name.text === 'additionalClaims';
  }
  // `addMappedClaims(responseBody, mapped.userinfo)`
  if (ts.isCallExpression(use) && use.arguments.indexOf(parent) === 1) {
    return (
      ts.isIdentifier(use.expression) &&
      use.expression.text === 'addMappedClaims'
    );
  }
  return false;
}

function scanSource(file: string, text: string, scan: Scan): void {
  const source = compiler.createSourceFile(file, text).sourceFile;
  const bound = new Set<string>();

  const visitImports = (node: ts.Node) => {
    if (
      ts.isImportDeclaration(node) &&
      node.importClause?.namedBindings &&
      ts.isNamedImports(node.importClause.namedBindings)
    ) {
      for (const element of node.importClause.namedBindings.elements) {
        const name = (element.propertyName ?? element.name).text;
        if (APPLYING.has(name)) {
          scan.importers.set(name, [...(scan.importers.get(name) ?? []), file]);
        }
      }
    }
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'mappedAttributeRows'
    ) {
      scan.rows.push({ file, upserted: isUpserted(node) });
    }
    // `const mapped = await resolveMappedClaims(…)`
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer !== undefined &&
      callsClaimStep(node.initializer)
    ) {
      bound.add(node.name.text);
      scan.bindings.push({ file, name: node.name.text });
    }
    node.forEachChild(visitImports);
  };
  visitImports(source);
  if (bound.size === 0) return;

  const visitReads = (node: ts.Node) => {
    if (
      ts.isIdentifier(node) &&
      bound.has(node.text) &&
      !(ts.isVariableDeclaration(node.parent) && node.parent.name === node) &&
      !(
        ts.isPropertyAccessExpression(node.parent) && node.parent.name === node
      ) &&
      !(ts.isPropertyAssignment(node.parent) && node.parent.name === node) &&
      !isAllowedRead(node)
    ) {
      scan.strayReads.push({ file, text: node.parent.getText(source) });
    }
    node.forEachChild(visitReads);
  };
  visitReads(source);
}

function scanWorkspace(): Scan {
  const scan: Scan = {
    importers: new Map(),
    strayReads: [],
    bindings: [],
    rows: [],
  };
  for (const root of ['apps', 'libs']) {
    for (const path of productionFiles(join(WORKSPACE_ROOT, root))) {
      const file = relative(WORKSPACE_ROOT, path).split('\\').join('/');
      // The mapper language itself defines and composes them.
      if (file.startsWith('libs/shared/claim-mappers/')) continue;
      scanSource(file, readFileSync(path, 'utf8'), scan);
    }
  }
  return scan;
}

describe('no mapper output is an account identifier (#703)', () => {
  const scan = scanWorkspace();

  it('is produced and added only where a token, a userinfo response or an attribute row is built', () => {
    for (const name of APPLYING) {
      expect([...new Set(scan.importers.get(name) ?? [])].sort(), name).toEqual(
        [...(ALLOWED_IMPORTERS[name] ?? [])].sort()
      );
    }
  });

  it('is read only as claims of a token or a userinfo response, and as audiences', () => {
    expect(scan.bindings.map((binding) => binding.file).sort()).toEqual([
      // The code, device code, client credentials, refresh, token exchange and
      // JWT bearer grants.
      'apps/auth-server/src/app/routes/oauth/token.ts',
      'apps/auth-server/src/app/routes/oauth/token.ts',
      'apps/auth-server/src/app/routes/oauth/token.ts',
      'apps/auth-server/src/app/routes/oauth/token.ts',
      'apps/auth-server/src/app/routes/oauth/token.ts',
      'apps/auth-server/src/app/routes/oauth/token.ts',
      'apps/auth-server/src/app/routes/oauth/userinfo.ts',
    ]);
    expect(scan.strayReads).toEqual([]);
  });

  it('is written to the attributes of an account only by their upsert, from an upstream claim (#713)', () => {
    // One write, of an existing account's rows and of a new account's.
    expect(scan.rows).toEqual([
      {
        file: 'apps/auth-server/src/app/helpers/upstream-mapped-attributes.ts',
        upserted: true,
      },
    ]);
    const sample: Scan = {
      importers: new Map(),
      strayReads: [],
      bindings: [],
      rows: [],
    };
    scanSource(
      'sample.ts',
      `
        const ok = async () => repositories.userAttributes.upsertMany(id, [...mappedAttributeRows(app, type, mapped)], tx);
        const stray = async () => repositories.users.findBy(mappedAttributeRows(app, type, mapped)[0]);
        const late = async () => {
          const rows = mappedAttributeRows(app, type, mapped);
        };
      `,
      sample
    );
    expect(sample.rows.map((row) => row.upserted)).toEqual([
      true,
      false,
      false,
    ]);
  });

  it('never takes a claim a reader of the token uses to find an account, a session or a client', () => {
    // The identifiers: the account (`sub`), its address (`email`), the
    // session (`sid`), the Authority Tree (`tree_id`), the client
    // (`client_id`, `azp`), the actor chain (`act`), the token itself
    // (`jti`), and the upstream provider a sign-in went through.
    for (const claim of [
      'sub',
      'email',
      'email_verified',
      'sid',
      'tree_id',
      'client_id',
      'azp',
      'act',
      'may_act',
      'jti',
      'qauth_upstream',
      'aud',
      'iss',
    ]) {
      expect(isReservedClaim(claim), claim).toBe(true);
    }
  });

  it('never takes a claim the user profile keeps from its fields', () => {
    for (const claim of SERVER_SET_CLAIMS) {
      expect(isReservedClaim(claim), claim).toBe(true);
    }
  });

  it('finds a stray read of the claim step’s result', () => {
    const sample: Scan = {
      importers: new Map(),
      strayReads: [],
      bindings: [],
      rows: [],
    };
    scanSource(
      'sample.ts',
      `
        async function ok(app) {
          const mapped = await resolveMappedClaims(app, {});
          const aud = withMappedAudiences('a', 'c', mapped, undefined);
          await sign({ aud, additionalClaims: mapped.accessToken });
          addMappedClaims(body, mapped.userinfo);
        }
        async function stray(app) {
          const found = await resolveMappedClaims(app, {});
          await app.repositories.users.findById(realm, found.accessToken.sub);
          lookup(found);
          const { userinfo } = found;
        }
        async function machine(app) {
          const own = held ? await resolveClientRoleClaims(app, {}) : undefined;
          lookup(own.accessToken);
        }
      `,
      sample
    );
    expect(sample.bindings.map((binding) => binding.name)).toEqual([
      'mapped',
      'found',
      'own',
    ]);
    expect(sample.strayReads.map((read) => read.text)).toEqual([
      'found.accessToken',
      'lookup(found)',
      '{ userinfo } = found',
      'own.accessToken',
    ]);
  });
});
