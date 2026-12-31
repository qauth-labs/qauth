import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

import {
  ADMIN_API_URL_VARIABLE,
  CLIENT_ID_VARIABLE,
  CLIENT_KEY_FILE_VARIABLE,
  HSTS_ENABLED_VARIABLE,
  HSTS_MAX_AGE_VARIABLE,
  ISSUER_VARIABLE,
  PUBLIC_URL_VARIABLE,
  REALM_ID_VARIABLE,
  SESSION_SECRET_VARIABLE,
  TRUST_PROXY_VARIABLE,
} from './server/settings';

/**
 * What the admin console reads from its environment (#573, #677): no signing
 * key, no key of a realm, and two secrets of its own: its session secret and
 * the file of its client key (ADR-019 Decision 5, ADR-020 §1). The console is
 * a replaceable client of public APIs. The client key is the one any
 * confidential client holds to authenticate to the token endpoint
 * (`private_key_jwt`): the admin audience goes to no other kind of client
 * (#522). The environment names its file, never the key itself.
 *
 * Every read of `process.env` and `import.meta.env` in the app's code is found
 * in its syntax tree, so a read the test does not know fails it, whatever its
 * spelling. Vite's own `import.meta.env` flags (`SSR`, `DEV`, …) are not
 * variables of the environment; a `VITE_` variable would be built into the
 * browser's code, and there must be none.
 */

/** The TypeScript compiler, a process of its own: it parses the sources below. */
const compiler = new API();
afterAll(() => compiler.close());

const SOURCE_ROOT = import.meta.dirname;

/** What the server reads, by name: `node-entry.ts` and nothing else. */
const EXPECTED = [
  SESSION_SECRET_VARIABLE,
  TRUST_PROXY_VARIABLE,
  ISSUER_VARIABLE,
  CLIENT_ID_VARIABLE,
  CLIENT_KEY_FILE_VARIABLE,
  REALM_ID_VARIABLE,
  PUBLIC_URL_VARIABLE,
  ADMIN_API_URL_VARIABLE,
  HSTS_ENABLED_VARIABLE,
  HSTS_MAX_AGE_VARIABLE,
].sort();

/** Vite's own flags, set at build time from nothing of the environment. */
const VITE_FLAGS = new Set(['SSR', 'DEV', 'PROD', 'MODE', 'BASE_URL']);

/** A name that would hold a key: signing, encryption, private, or a certificate's. */
const KEY_NAME = /KEY|KEK|JWK|PEM|PRIVATE|SIGN|CERT|DPOP/i;

/** A name that would hold a secret of any kind. */
const SECRET_NAME =
  /SECRET|PASSWORD|PASSPHRASE|TOKEN|CREDENTIAL|KEY|KEK|JWK|PEM|PRIVATE/i;

interface EnvRead {
  readonly file: string;
  /** The variable's name, or `*` for a read the test cannot name (the whole object). */
  readonly name: string;
  readonly via: 'process.env' | 'import.meta.env';
}

/** The app's own code: every `.ts` and `.tsx` under `src/` but tests, test helpers and the generated route tree. */
function sourceFiles(dir = SOURCE_ROOT): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory())
      return entry.name === 'testing' ? [] : sourceFiles(path);
    if (!/\.tsx?$/.test(entry.name) || /\.(test|spec)\.tsx?$/.test(entry.name))
      return [];
    return entry.name === 'routeTree.gen.ts' ? [] : [path];
  });
}

/** `process`, or `globalThis.process` and `global.process`, which name the same object. */
const isProcess = (node: ts.Node): boolean =>
  (ts.isIdentifier(node) && node.text === 'process') ||
  ((ts.isPropertyAccessExpression(node) ||
    ts.isElementAccessExpression(node)) &&
    ts.isIdentifier(node.expression) &&
    ['globalThis', 'global'].includes(node.expression.text) &&
    memberName(node) === 'process');

/** The name a member access reads, when the code names it. */
function memberName(node: ts.Node): string | undefined {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (
    ts.isElementAccessExpression(node) &&
    ts.isStringLiteralLikeNode(node.argumentExpression)
  ) {
    return node.argumentExpression.text;
  }
  return undefined;
}

const isProcessEnv = (node: ts.Node): boolean =>
  (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) &&
  memberName(node) === 'env' &&
  isProcess(node.expression);

const isImportMetaEnv = (node: ts.Node): boolean =>
  ts.isPropertyAccessExpression(node) &&
  node.name.text === 'env' &&
  ts.isMetaProperty(node.expression) &&
  node.expression.keywordToken === ts.SyntaxKind.ImportKeyword;

/**
 * Every use of Node's `process` in `text` that is not a read of
 * `process.env`, as `<what>`: `process.exit`, an import of `node:process`,
 * or `process` handed on whole. The reads of `process.env` are
 * {@link envReads}'; any other use could read the environment unseen
 * (`import { env } from 'node:process'`, `process.loadEnvFile()`).
 */
export function processUses(file: string, text: string): string[] {
  const source = compiler.createSourceFile(file, text).sourceFile;
  const uses: string[] = [];
  const visit = (node: ts.Node): void => {
    if (
      (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
      node.moduleSpecifier !== undefined &&
      ts.isStringLiteralLikeNode(node.moduleSpecifier) &&
      /^(node:)?process$/.test(node.moduleSpecifier.text)
    ) {
      uses.push(`import ${node.moduleSpecifier.text}`);
    } else if (
      ts.isCallExpression(node) &&
      node.arguments.some(
        (argument) =>
          ts.isStringLiteralLikeNode(argument) &&
          /^(node:)?process$/.test(argument.text)
      )
    ) {
      uses.push('a call with "process"');
    } else if (
      isProcess(node) &&
      !(ts.isIdentifier(node) && isProcess(node.parent))
    ) {
      const parent = node.parent;
      const read =
        (ts.isPropertyAccessExpression(parent) ||
          ts.isElementAccessExpression(parent)) &&
        parent.expression === node
          ? memberName(parent)
          : undefined;
      if (read !== 'env')
        uses.push(read === undefined ? 'process' : `process.${read}`);
    }
    node.forEachChild(visit);
  };
  visit(source);
  return uses;
}

/** Every read of the environment in `text`, a file named `file`. */
export function envReads(file: string, text: string): EnvRead[] {
  const source = compiler.createSourceFile(file, text).sourceFile;
  const reads: EnvRead[] = [];
  const visit = (node: ts.Node): void => {
    const via = isProcessEnv(node)
      ? 'process.env'
      : isImportMetaEnv(node)
        ? 'import.meta.env'
        : null;
    if (via !== null) {
      const parent = node.parent;
      let name = '*';
      if (ts.isPropertyAccessExpression(parent) && parent.expression === node) {
        name = parent.name.text;
      } else if (
        ts.isElementAccessExpression(parent) &&
        parent.expression === node &&
        ts.isStringLiteralLikeNode(parent.argumentExpression)
      ) {
        name = parent.argumentExpression.text;
      }
      reads.push({ file, name, via });
    }
    node.forEachChild(visit);
  };
  visit(source);
  return reads;
}

const SOURCES = sourceFiles().map((path) => ({
  file: relative(SOURCE_ROOT, path),
  text: readFileSync(path, 'utf8'),
}));

const READS = SOURCES.flatMap(({ file, text }) => envReads(file, text));

describe('what the admin console reads from its environment', () => {
  it('is its settings, read by name in the server entry alone', () => {
    const processReads = READS.filter((read) => read.via === 'process.env');
    expect(processReads.map((read) => read.name).sort()).toEqual(EXPECTED);
    expect(new Set(processReads.map((read) => read.file))).toEqual(
      new Set(['node-entry.ts'])
    );
  });

  it('reaches the environment no other way: process serves to exit and to write the log', () => {
    const uses = SOURCES.flatMap(({ file, text }) =>
      processUses(file, text).map((use) => `${file}: ${use}`)
    );
    expect(uses).toEqual([
      'node-entry.ts: process.exit',
      'server/log.ts: process.stderr',
    ]);
  });

  it('builds no variable of the environment into the browser’s code', () => {
    const viteReads = READS.filter((read) => read.via === 'import.meta.env');
    expect(viteReads.filter((read) => !VITE_FLAGS.has(read.name))).toEqual([]);
  });

  it('names one key, its own client key’s file, and its secrets are that file and its session secret', () => {
    expect(EXPECTED.filter((name) => KEY_NAME.test(name))).toEqual([
      CLIENT_KEY_FILE_VARIABLE,
    ]);
    expect(EXPECTED.filter((name) => SECRET_NAME.test(name)).sort()).toEqual(
      [CLIENT_KEY_FILE_VARIABLE, SESSION_SECRET_VARIABLE].sort()
    );
    expect(SESSION_SECRET_VARIABLE).toBe('ADMIN_CONSOLE_SESSION_SECRET');
    expect(CLIENT_KEY_FILE_VARIABLE).toBe('ADMIN_CONSOLE_CLIENT_KEY_FILE');
  });
});

describe('the reader of environment reads', () => {
  it('finds every spelling, and a read it cannot name', () => {
    const text = [
      "const a = process.env['A_SECRET'];",
      'const b = process.env.B_VALUE;',
      'const c = process.env["C"];',
      'const { D } = process.env;',
      'const e = process.env[name];',
      'const f = import.meta.env.VITE_F;',
      'const g = import.meta.env.SSR;',
      "const h = process['env'].H;",
      'const i = globalThis.process.env.I;',
      "const j = globalThis['process']['env']['J'];",
    ].join('\n');
    expect(
      envReads('sample.ts', text).map((read) => `${read.via}:${read.name}`)
    ).toEqual([
      'process.env:A_SECRET',
      'process.env:B_VALUE',
      'process.env:C',
      'process.env:*',
      'process.env:*',
      'import.meta.env:VITE_F',
      'import.meta.env:SSR',
      'process.env:H',
      'process.env:I',
      'process.env:J',
    ]);
  });

  it('finds every other way to Node’s process', () => {
    const text = [
      "import { env } from 'node:process';",
      "import proc from 'process';",
      "export { argv } from 'node:process';",
      "const p = await import('node:process');",
      'process.loadEnvFile();',
      'const q = process;',
      'const r = globalThis.process;',
      "const s = process['env'].S;",
      'process.exit(1);',
    ].join('\n');
    expect(processUses('sample.ts', text)).toEqual([
      'import node:process',
      'import process',
      'import node:process',
      'a call with "process"',
      'process.loadEnvFile',
      'process',
      'process',
      'process.exit',
    ]);
  });

  it('reads the app’s own code, the server entry among it', () => {
    const files = sourceFiles().map((path) => relative(SOURCE_ROOT, path));
    expect(files).toContain('node-entry.ts');
    expect(files).toContain('router.tsx');
    expect(files).not.toContain('environment.test.ts');
  });
});
