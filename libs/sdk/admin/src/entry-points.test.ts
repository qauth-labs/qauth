import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * The package imports with only `jose` installed (#669): the entry reaches
 * `jose` and nothing else, so a CI job needs no other dependency, and the
 * client runs wherever `fetch` and WebCrypto do.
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

/** The modules reachable from `entry`, and every bare import they make. */
function reachable(entry: string): { files: string[]; bare: string[] } {
  const bare = new Set<string>();
  const seen = new Set<string>();
  const queue = [entry];
  while (queue.length > 0) {
    const file = queue.shift() as string;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const specifier of importedModules(file, readFileSync(file, 'utf8'))) {
      if (!specifier.startsWith('.')) {
        bare.add(specifier);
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
  return {
    files: [...seen].map((file) => relative(LIBRARY_ROOT, file)),
    bare: [...bare].sort(),
  };
}

describe('the entry point', () => {
  it('reaches jose and nothing else', () => {
    expect(reachable(join(LIBRARY_ROOT, 'src/index.ts')).bare).toEqual([
      'jose',
    ]);
  });

  it('ships neither the test support nor the generator', () => {
    const { files } = reachable(join(LIBRARY_ROOT, 'src/index.ts'));
    expect(files).toContain('src/generated/admin-api.ts');
    expect(
      files.filter((file) => /testing|codegen|\.test\.ts$/.test(file))
    ).toEqual([]);
  });
});

describe('the package manifest', () => {
  const manifest = JSON.parse(
    readFileSync(join(LIBRARY_ROOT, 'package.json'), 'utf8')
  ) as {
    exports?: Record<string, string>;
    dependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
  };

  it('depends on jose alone', () => {
    expect(Object.keys(manifest.dependencies ?? {})).toEqual(['jose']);
    expect(manifest.peerDependencies).toBeUndefined();
  });

  it('has the root entry point alone', () => {
    expect(Object.keys(manifest.exports ?? {})).toEqual([
      '.',
      './package.json',
    ]);
  });
});
