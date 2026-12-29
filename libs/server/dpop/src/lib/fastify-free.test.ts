import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * The verifier is a plain library (issue #479): the auth server, the admin
 * API, `resource-guard` and the Authority Tree all import it, and none of them
 * should get Fastify, a Redis client or another workspace package with it.
 *
 * Every module reachable from the package entry point, through its relative
 * imports, imports nothing but `jose` and Node's `node:crypto`, and the
 * package's runtime dependencies are `jose` and `tslib` alone.
 */

/** The TypeScript compiler, a process of its own: it parses the sources below. */
const compiler = new API();
afterAll(() => compiler.close());

const LIBRARY_ROOT = resolve(__dirname, '../..');
const ENTRY = join(LIBRARY_ROOT, 'src/index.ts');

/** What the library's own code may import from outside itself. */
const ALLOWED_IMPORTS: ReadonlySet<string> = new Set(['jose', 'node:crypto']);

/** Every module `text` names: imports, re-exports, `import()`, types, `declare module` and `require()`. */
function importedModules(file: string, text: string): string[] {
  const { sourceFile } = compiler.createSourceFile(file, text);
  const named = new Set<string>();
  const addStrings = (node: ts.Node): void => {
    if (ts.isStringLiteralLikeNode(node)) named.add(node.text);
    node.forEachChild(addStrings);
  };
  // `imports` leaves out `require()`, and a name behind a cast or parentheses,
  // as in `import('x' as string)`: every string of the argument counts.
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const { expression } = node;
      const callee = ts.isPropertyAccessExpression(expression)
        ? expression.name
        : expression;
      const loads =
        callee.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(callee) && callee.text === 'require');
      if (loads) node.arguments.slice(0, 1).forEach(addStrings);
    }
    node.forEachChild(visit);
  };
  [...sourceFile.imports, ...sourceFile.moduleAugmentations].forEach(
    addStrings
  );
  visit(sourceFile);
  return [...named];
}

/** Every bare import of the modules reachable from `entry`, with the file that makes it. */
function bareImports(
  entry: string
): Array<{ file: string; specifier: string }> {
  const found: Array<{ file: string; specifier: string }> = [];
  const seen = new Set<string>();
  const queue = [entry];
  while (queue.length > 0) {
    const file = queue.shift() as string;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const specifier of importedModules(file, readFileSync(file, 'utf8'))) {
      if (!specifier.startsWith('.')) {
        found.push({ file: relative(LIBRARY_ROOT, file), specifier });
        continue;
      }
      const base = resolve(dirname(file), specifier);
      const next = [`${base}.ts`, join(base, 'index.ts')].find((candidate) =>
        existsSync(candidate)
      );
      if (next === undefined)
        throw new Error(`${file} imports ${specifier}, which is not a file`);
      queue.push(next);
    }
  }
  return found;
}

describe('the DPoP verifier library', () => {
  it('imports no Fastify, no Redis client and no workspace package', () => {
    const imports = bareImports(ENTRY);

    expect(imports.length).toBeGreaterThan(0);
    expect(
      imports.filter(({ specifier }) => !ALLOWED_IMPORTS.has(specifier))
    ).toEqual([]);
  });

  it('depends at run time on jose and tslib alone', () => {
    const manifest = JSON.parse(
      readFileSync(join(LIBRARY_ROOT, 'package.json'), 'utf8')
    ) as {
      dependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
    };

    expect(Object.keys(manifest.dependencies ?? {}).sort()).toEqual([
      'jose',
      'tslib',
    ]);
    expect(manifest.peerDependencies).toBeUndefined();
  });

  it('would notice an import of Fastify', () => {
    const text = [
      "import fp from 'fastify-plugin';",
      "import type { FastifyRequest } from 'fastify';",
      "require('ioredis');",
      "await import('pg' as string);",
    ].join('\n');
    expect(importedModules('sample.ts', text)).toEqual([
      'fastify-plugin',
      'fastify',
      'ioredis',
      'pg',
    ]);
  });
});
