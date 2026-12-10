import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

import * as ts from 'typescript';
import { describe, expect, it } from 'vitest';

import { SESSION_SECRET_VARIABLE, TRUST_PROXY_VARIABLE } from './server/settings';

/**
 * What the account console reads from its environment (#573): no signing key,
 * no key of any kind, and one secret, its own session secret (ADR-019
 * Decision 5, ADR-020 §1). The console is a replaceable client of public APIs
 * and holds no private key.
 *
 * Every read of `process.env` and `import.meta.env` in the app's code is found
 * in its syntax tree, so a read the test does not know fails it, whatever its
 * spelling. Vite's own `import.meta.env` flags (`SSR`, `DEV`, …) are not
 * variables of the environment; a `VITE_` variable would be built into the
 * browser's code, and there must be none.
 */

const SOURCE_ROOT = import.meta.dirname;

/** What the server reads, by name: `node-entry.ts` and nothing else. */
const EXPECTED = [SESSION_SECRET_VARIABLE, TRUST_PROXY_VARIABLE].sort();

/** Vite's own flags, set at build time from nothing of the environment. */
const VITE_FLAGS = new Set(['SSR', 'DEV', 'PROD', 'MODE', 'BASE_URL']);

/** A name that would hold a key: signing, encryption, private, or a certificate's. */
const KEY_NAME = /KEY|KEK|JWK|PEM|PRIVATE|SIGN|CERT|DPOP/i;

/** A name that would hold a secret of any kind. */
const SECRET_NAME = /SECRET|PASSWORD|PASSPHRASE|TOKEN|CREDENTIAL|KEY|KEK|JWK|PEM|PRIVATE/i;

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
    if (entry.isDirectory()) return entry.name === 'testing' ? [] : sourceFiles(path);
    if (!/\.tsx?$/.test(entry.name) || /\.(test|spec)\.tsx?$/.test(entry.name)) return [];
    return entry.name === 'routeTree.gen.ts' ? [] : [path];
  });
}

const isProcessEnv = (node: ts.Node): boolean =>
  ts.isPropertyAccessExpression(node) &&
  node.name.text === 'env' &&
  ts.isIdentifier(node.expression) &&
  node.expression.text === 'process';

const isImportMetaEnv = (node: ts.Node): boolean =>
  ts.isPropertyAccessExpression(node) &&
  node.name.text === 'env' &&
  ts.isMetaProperty(node.expression) &&
  node.expression.keywordToken === ts.SyntaxKind.ImportKeyword;

/** Every read of the environment in `text`, a file named `file`. */
export function envReads(file: string, text: string): EnvRead[] {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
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
        ts.isStringLiteralLike(parent.argumentExpression)
      ) {
        name = parent.argumentExpression.text;
      }
      reads.push({ file, name, via });
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return reads;
}

const READS = sourceFiles().flatMap((path) =>
  envReads(relative(SOURCE_ROOT, path), readFileSync(path, 'utf8'))
);

describe('what the account console reads from its environment', () => {
  it('is its session secret and its proxy list, read by name in the server entry alone', () => {
    const processReads = READS.filter((read) => read.via === 'process.env');
    expect(processReads.map((read) => read.name).sort()).toEqual(EXPECTED);
    expect(new Set(processReads.map((read) => read.file))).toEqual(new Set(['node-entry.ts']));
  });

  it('builds no variable of the environment into the browser’s code', () => {
    const viteReads = READS.filter((read) => read.via === 'import.meta.env');
    expect(viteReads.filter((read) => !VITE_FLAGS.has(read.name))).toEqual([]);
  });

  it('holds no variable that names a key, and its one secret is its own session secret', () => {
    expect(EXPECTED.filter((name) => KEY_NAME.test(name))).toEqual([]);
    expect(EXPECTED.filter((name) => SECRET_NAME.test(name))).toEqual([SESSION_SECRET_VARIABLE]);
    expect(SESSION_SECRET_VARIABLE).toBe('ACCOUNT_CONSOLE_SESSION_SECRET');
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
    ].join('\n');
    expect(envReads('sample.ts', text).map((read) => `${read.via}:${read.name}`)).toEqual([
      'process.env:A_SECRET',
      'process.env:B_VALUE',
      'process.env:C',
      'process.env:*',
      'process.env:*',
      'import.meta.env:VITE_F',
      'import.meta.env:SSR',
    ]);
  });

  it('reads the app’s own code, the server entry among it', () => {
    const files = sourceFiles().map((path) => relative(SOURCE_ROOT, path));
    expect(files).toContain('node-entry.ts');
    expect(files).toContain('router.tsx');
    expect(files).not.toContain('environment.test.ts');
  });
});
