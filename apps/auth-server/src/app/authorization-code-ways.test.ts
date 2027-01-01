import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * EVERY WAY TO AN AUTHORIZATION CODE SAYS HOW IT TREATS AN AGENT (ADR-014 §11,
 * ADR-015 Decision 11, #1692).
 *
 * An agent's Authority Tree starts at a code whose consent screen the person
 * allowed. A new way to a code could go round that screen, so each is listed
 * here with what it does for an agent, and one that is not fails this test.
 * `authority-tree-consent.integration.test.ts` takes each way as an agent type.
 *
 * Every source file of `apps/` and `libs/` that is not a test is parsed (syntax
 * only), for three things:
 *
 * - a mention of `mintAuthorizationCode`, whether or not it is a call;
 * - a use of the codes' repository, read as `authorizationCodes` or made by
 *   `createAuthorizationCodesRepository`, that is not at once a call of another
 *   method than `create`: that call, or the repository given a name or handed
 *   on, past which this test does not follow it;
 * - an insert into the table, by Drizzle or in SQL.
 *
 * An import that gives one of these another name counts as a use of it.
 *
 * The scan reads the whole workspace, while this project's Nx `test` target
 * hashes only its own inputs; CI's coverage job runs every unit test on each
 * pull request without the Nx cache, so a change elsewhere is still checked.
 */

/** The TypeScript compiler, a process of its own: it parses the sources below. */
const compiler = new API();
afterAll(() => compiler.close());

const WORKSPACE_ROOT = resolve(__dirname, '../../../..');
const HELPERS = 'apps/auth-server/src/app/helpers';

/** Who mints a code, by file and function, and how each treats an agent. */
const MINTS: Readonly<Record<string, string>> = {
  [`${HELPERS}/authorization-request.ts decideAuthorization`]:
    'Never mints for an agent: the code is for a request that skips the consent screen, and canSkipConsent refuses every agent, before the mint and again in its transaction.',
  [`${HELPERS}/authorization-interaction.ts finishConsent`]:
    'The one way that starts a tree: the person allowed the consent step, which named the client an agent. A client that has become one since gets a new step and no code.',
  [`${HELPERS}/authorization-challenge-round.ts mintChallengeCode`]:
    'Never mints for an agent: the first-party gate refuses it on every round. Its codes rest on the administrative consent, which starts no tree.',
};

/** Who may write a code past the mint, by file and function, and how each treats an agent. */
const PAST_THE_MINT: Readonly<Record<string, string>> = {
  [`${HELPERS}/authorization-code.ts mintIn`]: 'The mint itself.',
  [`${HELPERS}/device-entry.ts finishDeviceInteraction`]:
    'Writes the approval of a device, always after the consent step. Only the device grant redeems it, which starts no tree and which an agent type may not use.',
  [`${HELPERS}/interaction-engines.ts createInteractionEngines`]:
    'Hands the repository to the password reset, which spends the codes of an account and has no way to write one.',
  'libs/fastify/plugins/db/src/lib/fastify-plugin-db.ts <module>':
    'Makes the repository that everyone above reads, and writes no code.',
};

/** The file of each insert into the table: the one of `create`. */
const INSERTS = [
  'libs/infra/db/src/lib/repositories/authorization-codes.repository.ts',
];

/** What makes the repository of the codes. */
const MAKER = 'createAuthorizationCodesRepository';

const SKIPPED_DIRS = new Set([
  'node_modules',
  'dist',
  'out-tsc',
  'coverage',
  'tmp',
]);

function productionSources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name.startsWith('.') || SKIPPED_DIRS.has(entry.name)) return [];
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return productionSources(path);
    return /\.[cm]?tsx?$/.test(entry.name) &&
      !/\.(?:d|test|spec)\.[cm]?tsx?$/.test(entry.name)
      ? [path]
      : [];
  });
}

/** The nearest named function around a node. */
function enclosingName(node: ts.Node): string {
  for (
    let at: ts.Node | undefined = node.parent;
    at !== undefined;
    at = at.parent
  ) {
    if (
      (ts.isFunctionDeclaration(at) ||
        ts.isMethodDeclaration(at) ||
        ts.isFunctionExpression(at)) &&
      at.name !== undefined
    )
      return at.name.getText();
  }
  return '<module>';
}

/** Whether a node is `name`, as an identifier or a string. */
function isNamed(node: ts.Node | undefined, name: string): boolean {
  return (
    node !== undefined &&
    (ts.isIdentifier(node) ||
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node)) &&
    node.text === name
  );
}

/** Whether an import or export gives `name` another name. */
function renames(node: ts.Node, name: string): boolean {
  return (
    (ts.isImportSpecifier(node) || ts.isExportSpecifier(node)) &&
    isNamed(node.propertyName, name)
  );
}

/** Whether a node mentions the mint other than to declare it, or to import or export it by its name. */
function mentionsMint(node: ts.Node): boolean {
  return (
    renames(node, 'mintAuthorizationCode') ||
    (isNamed(node, 'mintAuthorizationCode') &&
      !ts.isFunctionDeclaration(node.parent) &&
      !ts.isImportSpecifier(node.parent) &&
      !ts.isExportSpecifier(node.parent))
  );
}

/** The member a property or element access reads. */
function memberOf(node: ts.Node): ts.Node | undefined {
  if (ts.isPropertyAccessExpression(node)) return node.name;
  if (ts.isElementAccessExpression(node)) return node.argumentExpression;
  return undefined;
}

/**
 * Whether a node reads or makes the repository of the codes other than to call
 * at once a method of it that is not `create`.
 */
function mayWritePastMint(node: ts.Node): boolean {
  if (renames(node, 'authorizationCodes') || renames(node, MAKER)) return true;
  if (ts.isBindingElement(node))
    return isNamed(node.propertyName ?? node.name, 'authorizationCodes');
  const made = ts.isCallExpression(node) && isNamed(node.expression, MAKER);
  if (!made && !isNamed(memberOf(node), 'authorizationCodes')) return false;
  return !(
    ts.isPropertyAccessExpression(node.parent) &&
    node.parent.name.text !== 'create' &&
    ts.isCallExpression(node.parent.parent) &&
    node.parent.parent.expression === node.parent
  );
}

/** The function around each node of a source that `matches`, with its file. */
function sitesIn(
  file: string,
  text: string,
  matches: (node: ts.Node) => boolean
): string[] {
  const found: string[] = [];
  const visit = (node: ts.Node): void => {
    if (matches(node)) found.push(`${file} ${enclosingName(node)}`);
    node.forEachChild(visit);
  };
  visit(compiler.createSourceFile(file, text).sourceFile);
  return found;
}

const INSERT =
  /\.insert\(\s*authorizationCodes\b|\binsert\s+into\s+(?:"?\w+"?\.)?(?:"?authorization_codes\b|\$\{\s*authorizationCodes\b)/gi;

describe('the ways to an authorization code (#1692)', () => {
  // Only a file whose text holds one of the names is parsed, which keeps the
  // scan of the workspace fast.
  const sources = ['apps', 'libs']
    .flatMap((dir) => productionSources(join(WORKSPACE_ROOT, dir)))
    .map((path) => ({
      file: relative(WORKSPACE_ROOT, path),
      text: readFileSync(path, 'utf8'),
    }))
    .filter(({ text }) =>
      /mintAuthorizationCode|authorization_?codes/i.test(text)
    );

  const sites = (matches: (node: ts.Node) => boolean) =>
    sources.flatMap(({ file, text }) => sitesIn(file, text, matches)).sort();

  it('lists everyone who mints one, with how it treats an agent', () => {
    expect(sites(mentionsMint)).toEqual(Object.keys(MINTS).sort());
  });

  it('lists everyone who could write one past the mint, with how it treats an agent', () => {
    expect(sites(mayWritePastMint)).toEqual(Object.keys(PAST_THE_MINT).sort());
    expect(
      sources.flatMap(({ file, text }) =>
        [...text.matchAll(INSERT)].map(() => file)
      )
    ).toEqual(INSERTS);
  });

  it('finds one however it is spelled (the scan itself)', () => {
    const found = (
      lines: readonly string[],
      matches: (node: ts.Node) => boolean
    ) => lines.filter((line) => sitesIn('probe.ts', line, matches).length > 0);

    const minting = [
      'await mintAuthorizationCode(fastify, grant, tx);',
      'const mint = mintAuthorizationCode;',
      "await codes['mintAuthorizationCode'](fastify, grant);",
      "import { mintAuthorizationCode as mint } from './authorization-code';",
      "export { mintAuthorizationCode as mint } from './authorization-code';",
    ];
    expect(found(minting, mentionsMint)).toEqual(minting);
    expect(
      found(
        ["import { mintAuthorizationCode } from './authorization-code';"],
        mentionsMint
      )
    ).toEqual([]);

    const writing = [
      'await repositories.authorizationCodes.create(row);',
      "await repositories.authorizationCodes['create'](row);",
      "await repositories['authorizationCodes'].create(row);",
      'const create = repositories.authorizationCodes.markUsed;',
      'const codes = repositories.authorizationCodes;',
      'const { authorizationCodes } = repositories;',
      'const { authorizationCodes: codes } = repositories;',
      'start({ codes: repositories.authorizationCodes });',
      'await createAuthorizationCodesRepository(db).create(row);',
      'const codes = createAuthorizationCodesRepository(db);',
      "import { createAuthorizationCodesRepository as make } from './repositories';",
      "import { authorizationCodes as table } from '../schema/tokens';",
      'await tx.insert(schema.authorizationCodes).values(row);',
    ];
    expect(found(writing, mayWritePastMint)).toEqual(writing);
    expect(
      found(
        [
          'await repositories.authorizationCodes.markUsed(id, tx);',
          'await createAuthorizationCodesRepository(db).invalidateForUser(id);',
          "import { createAuthorizationCodesRepository } from './repositories';",
        ],
        mayWritePastMint
      )
    ).toEqual([]);

    for (const line of [
      'await tx.insert(authorizationCodes).values(row);',
      '`INSERT INTO authorization_codes (code) VALUES ($1)`',
      '`insert into public."authorization_codes" (code) values ($1)`',
      'sql`insert into ${authorizationCodes} (code) values (${code})`',
    ])
      expect(line.match(INSERT)).toHaveLength(1);
  });
});
