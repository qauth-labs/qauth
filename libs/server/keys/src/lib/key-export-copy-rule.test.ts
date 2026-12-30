import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * No copy of a private key's export in `libs/server/keys` (#1112).
 *
 * `KeyObject#export` hands out a buffer of the key's bytes. `Buffer.from` of
 * that buffer copies it, and the cleanup that zeroes the copy leaves the
 * export holding the key until the garbage collector reuses its memory. The
 * export's own buffer is the material, so the `fill(0)` that releases it
 * clears the only copy.
 *
 * This test reads every source file of the library (its tests aside) and
 * refuses a copying call (`Buffer.from`, `Buffer.copyBytesFrom`,
 * `Uint8Array.from`, `new Uint8Array`) of an `.export(...)` call, written in
 * place or through a variable that holds one. A public key's SPKI export is
 * no secret and passes. WebCrypto's `exportKey` is not
 * refused: it answers an `ArrayBuffer`, and `Buffer.from` of an `ArrayBuffer`
 * is a view of it, not a copy (`key-generation.test.ts` checks that zeroing
 * the view clears the export).
 */

/** The TypeScript compiler, a process of its own: it parses the sources below. */
const compiler = new API();
afterAll(() => compiler.close());

const LIBRARY_SOURCE = resolve(__dirname, '..');
const WORKSPACE_ROOT = resolve(__dirname, '../../../../..');

/** The calls that copy the bytes of their first argument. */
const COPYING_CALLS = new Set([
  'Buffer.from',
  'Buffer.copyBytesFrom',
  'Uint8Array.from',
]);

interface Scan {
  /** How many `.export(...)` calls the source holds. */
  readonly exports: number;
  /** The 1-based lines of the copies of an export. */
  readonly copies: readonly number[];
}

/** `node` without the parentheses, `await`, casts and `!` around it. */
function unwrap(node: ts.Expression): ts.Expression {
  let current = node;
  while (
    ts.isParenthesizedExpression(current) ||
    ts.isAwaitExpression(current) ||
    ts.isAsExpression(current) ||
    ts.isSatisfiesExpression(current) ||
    ts.isTypeAssertion(current) ||
    ts.isNonNullExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

/**
 * Whether `node` is a key's `.export(...)`. An export whose options name the
 * SPKI encoding is a public key's and does not count; any other export, with
 * options this check cannot read among them, counts as a private key's.
 */
function isExportCall(node: ts.Expression): boolean {
  const call = unwrap(node);
  if (
    !ts.isCallExpression(call) ||
    !ts.isPropertyAccessExpression(call.expression) ||
    call.expression.name.text !== 'export'
  ) {
    return false;
  }
  const [options] = call.arguments;
  const publicKey =
    options !== undefined &&
    ts.isObjectLiteralExpression(options) &&
    options.properties.some(
      (property) =>
        ts.isPropertyAssignment(property) &&
        ts.isIdentifier(property.name) &&
        property.name.text === 'type' &&
        ts.isStringLiteralLikeNode(property.initializer) &&
        property.initializer.text === 'spki'
    );
  return !publicKey;
}

/** The argument whose bytes `node` copies, when `node` is a copying call. */
function copiedArgument(node: ts.Node): ts.Expression | undefined {
  if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    ts.isIdentifier(node.expression.expression) &&
    COPYING_CALLS.has(
      `${node.expression.expression.text}.${node.expression.name.text}`
    )
  ) {
    return node.arguments[0];
  }
  if (
    ts.isNewExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === 'Uint8Array'
  ) {
    return node.arguments?.[0];
  }
  return undefined;
}

/** Every node of `source`, depth first. */
function nodesOf(source: ts.SourceFile): ts.Node[] {
  const nodes: ts.Node[] = [];
  const visit = (node: ts.Node) => {
    nodes.push(node);
    node.forEachChild(visit);
  };
  visit(source);
  return nodes;
}

/** The key exports in `text` and the lines that copy one. */
function scanForExportCopies(fileName: string, text: string): Scan {
  const source = compiler.createSourceFile(fileName, text).sourceFile;
  const nodes = nodesOf(source);
  // A variable that holds an export, by name: declared or assigned with one.
  const holders = new Set<string>();
  for (const node of nodes) {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer !== undefined &&
      isExportCall(node.initializer)
    ) {
      holders.add(node.name.text);
    }
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(node.left) &&
      isExportCall(node.right)
    ) {
      holders.add(node.left.text);
    }
  }
  const copies: number[] = [];
  let exports = 0;
  for (const node of nodes) {
    if (ts.isCallExpression(node) && isExportCall(node)) exports += 1;
    const argument = copiedArgument(node);
    if (argument === undefined) continue;
    const copied = unwrap(argument);
    if (
      isExportCall(copied) ||
      (ts.isIdentifier(copied) && holders.has(copied.text))
    ) {
      copies.push(
        source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1
      );
    }
  }
  return { exports, copies };
}

function librarySources(): string[] {
  return readdirSync(LIBRARY_SOURCE, { recursive: true, withFileTypes: true })
    .filter(
      (entry) =>
        entry.isFile() &&
        entry.name.endsWith('.ts') &&
        !entry.name.endsWith('.test.ts')
    )
    .map((entry) => join(entry.parentPath, entry.name))
    .sort();
}

describe('the check for a copied key export', () => {
  const lines = (text: string) => scanForExportCopies('sample.ts', text).copies;

  it.each([
    [
      'a copy in place',
      "const m = Buffer.from(privateKey.export({ type: 'pkcs8', format: 'der' }));",
    ],
    [
      'a copy through a variable',
      "const der = key.export({ format: 'der' });\nconst m = Buffer.from(der);",
    ],
    [
      'a copy through an assignment',
      'let der;\nder = key.export();\nconst m = Buffer.from(der);',
    ],
    [
      'a copy of a cast export',
      'const m = Buffer.from(key.export() as Buffer);',
    ],
    ['Buffer.copyBytesFrom', 'const m = Buffer.copyBytesFrom(key.export());'],
    ['Uint8Array.from', 'const m = Uint8Array.from(key.export());'],
    ['new Uint8Array', 'const m = new Uint8Array(key.export());'],
  ])('finds %s', (_case, text) => {
    expect(lines(text)).toEqual([text.split('\n').length]);
  });

  it.each([
    [
      'the export itself',
      "const m = privateKey.export({ type: 'pkcs8', format: 'der' });",
    ],
    [
      'a view of a WebCrypto export',
      "const m = Buffer.from(await crypto.subtle.exportKey('pkcs8', key));",
    ],
    ['a decoded string', "const m = Buffer.from(seed, 'base64url');"],
    [
      "a public key's SPKI export",
      "const m = Buffer.from(key.export({ type: 'spki', format: 'der' }));",
    ],
    [
      'a copy of something else',
      'const der = key.export();\nconst m = Buffer.from(other);',
    ],
  ])('passes %s', (_case, text) => {
    expect(lines(text)).toEqual([]);
  });
});

describe('libs/server/keys', () => {
  it("copies no private key's export", () => {
    const files = librarySources();
    const scans = files.map((file) => ({
      file: relative(WORKSPACE_ROOT, file),
      ...scanForExportCopies(file, readFileSync(file, 'utf8')),
    }));

    // The scan reads the files that export keys, so it is not vacuous.
    const exporting = scans
      .filter((scan) => scan.exports > 0)
      .map((scan) => scan.file);
    expect(exporting).toEqual(
      expect.arrayContaining([
        'libs/server/keys/src/lib/environment-keys.ts',
        'libs/server/keys/src/lib/key-factory.ts',
      ])
    );
    expect(
      scans.flatMap((scan) => scan.copies.map((line) => `${scan.file}:${line}`))
    ).toEqual([]);
  });
});
