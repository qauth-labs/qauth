import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it, vi } from 'vitest';

/**
 * The package imports with only `jose` installed (#598): the root entry
 * reaches `jose` and nothing else, and the framework adapters import only
 * their framework's types, so every entry loads without Fastify or Express.
 */

/** The TypeScript compiler, a process of its own: it parses the sources below. */
const compiler = new API();
afterAll(() => compiler.close());

const LIBRARY_ROOT = fileURLToPath(new URL('..', import.meta.url));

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
      // The sources import `./x.js` for Node's ESM resolution; the file is `x.ts`.
      const base = resolve(dirname(file), specifier.replace(/\.js$/, ''));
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

/** The source files reachable from `entry`, `entry` included, from the package's root. */
function sourcesOf(entry: string): string[] {
  const seen = new Set<string>();
  const queue = [join(LIBRARY_ROOT, entry)];
  while (queue.length > 0) {
    const file = queue.shift() as string;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const specifier of importedModules(file, readFileSync(file, 'utf8'))) {
      if (specifier.startsWith('.')) {
        queue.push(resolve(dirname(file), specifier.replace(/\.js$/, '.ts')));
      }
    }
  }
  return [...seen].map((file) => relative(LIBRARY_ROOT, file)).sort();
}

/** The distinct bare specifiers `entry` reaches. */
const specifiersOf = (entry: string) =>
  [
    ...new Set(
      bareImports(join(LIBRARY_ROOT, entry)).map(({ specifier }) => specifier)
    ),
  ].sort();

/** The lines of `entry` that import `specifier`. */
const importLines = (entry: string, specifier: string) =>
  readFileSync(join(LIBRARY_ROOT, entry), 'utf8')
    .split('\n')
    .filter(
      (line) => line.startsWith('import') && line.includes(`'${specifier}'`)
    );

describe('the entry points', () => {
  it('root: reaches jose and nothing else', () => {
    expect(specifiersOf('src/index.ts')).toEqual(['jose']);
  });

  it('/fastify: reaches jose and the types of fastify', () => {
    expect(specifiersOf('src/fastify.ts')).toEqual(['fastify', 'jose']);
    expect(importLines('src/fastify.ts', 'fastify')).toEqual([
      expect.stringMatching(/^import type /),
    ]);
  });

  it('/express: reaches jose and the types of node:http, nothing of Express', () => {
    expect(specifiersOf('src/express.ts')).toEqual(['jose', 'node:http']);
    expect(importLines('src/express.ts', 'node:http')).toEqual([
      expect.stringMatching(/^import type /),
    ]);
  });

  it('/first-party: reaches jose and nothing else', () => {
    expect(specifiersOf('src/first-party.ts')).toEqual(['jose']);
  });

  // The subpath is experimental and outside the stability promise (ADR-018
  // §4), so the entries inside it must not bring any of it with them.
  it.each(['src/index.ts', 'src/fastify.ts', 'src/express.ts'])(
    '%s does not import the experimental first-party subpath',
    (entry) => {
      expect(
        sourcesOf(entry).filter((file) => file.includes('first-party'))
      ).toEqual([]);
      expect(sourcesOf('src/first-party.ts')).toContain(
        'src/lib/first-party/client.ts'
      );
    }
  );

  it('each loads while fastify and express cannot be', async () => {
    vi.doMock('fastify', () => {
      throw new Error('an entry loaded fastify');
    });
    vi.doMock('express', () => {
      throw new Error('an entry loaded express');
    });
    try {
      const root = await import('./index');
      const fastify = await import('./fastify');
      const express = await import('./express');
      const firstParty = await import('./first-party');
      expect(typeof firstParty.createFirstPartyClient).toBe('function');
      expect(typeof root.createClient).toBe('function');
      expect(typeof fastify.qauthLogin).toBe('function');
      expect(typeof express.qauthLogin).toBe('function');
    } finally {
      vi.doUnmock('fastify');
      vi.doUnmock('express');
    }
  });
});

describe('the package manifest', () => {
  const manifest = JSON.parse(
    readFileSync(join(LIBRARY_ROOT, 'package.json'), 'utf8')
  ) as {
    exports?: Record<string, string>;
    dependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
    peerDependenciesMeta?: Record<string, { optional?: boolean }>;
  };

  it('depends on jose alone', () => {
    expect(Object.keys(manifest.dependencies ?? {})).toEqual(['jose']);
  });

  it('makes fastify an optional peer dependency, and nothing else', () => {
    expect(Object.keys(manifest.peerDependencies ?? {})).toEqual(['fastify']);
    expect(manifest.peerDependenciesMeta?.['fastify']?.optional).toBe(true);
  });

  it('has the root, /fastify, /express and /first-party entry points', () => {
    expect(Object.keys(manifest.exports ?? {})).toEqual([
      '.',
      './fastify',
      './express',
      './first-party',
      './package.json',
    ]);
  });
});
