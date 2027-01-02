import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * The package's entry points (#1009, #1657). The main one, `/host` and
 * `/credential-adapter` are what the server runs, so none reaches a test kit,
 * which replaces the global `fetch` while it runs; `/testing` and
 * `/testing/credential-adapter` are where the kits live. None imports another
 * QAuth package: a plugin installs this one alone, beside the Zod its server
 * runs (a peer dependency).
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

/** Every import of the modules reachable from `entry`, with the file that makes it. */
function reachable(entry: string): {
  files: string[];
  bare: { file: string; specifier: string }[];
} {
  const bare: { file: string; specifier: string }[] = [];
  const seen = new Set<string>();
  const queue = [entry];
  while (queue.length > 0) {
    const file = queue.shift() as string;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const specifier of importedModules(file, readFileSync(file, 'utf8'))) {
      if (!specifier.startsWith('.')) {
        bare.push({ file: relative(LIBRARY_ROOT, file), specifier });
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
    files: [...seen].map((file) => relative(LIBRARY_ROOT, file)).sort(),
    bare,
  };
}

const ENTRIES = {
  main: join(LIBRARY_ROOT, 'src/index.ts'),
  host: join(LIBRARY_ROOT, 'src/host.ts'),
  testing: join(LIBRARY_ROOT, 'src/testing/index.ts'),
  credentialAdapter: join(LIBRARY_ROOT, 'src/credential-adapter/index.ts'),
  testingCredentialAdapter: join(
    LIBRARY_ROOT,
    'src/testing/credential-adapter/index.ts'
  ),
};

describe('the entry points', () => {
  it.each([
    ['main', ENTRIES.main],
    ['/host', ENTRIES.host],
    ['/credential-adapter', ENTRIES.credentialAdapter],
  ])('%s reaches no module of a test kit', (_name, entry) => {
    const { files } = reachable(entry);

    expect(files.length).toBeGreaterThan(1);
    expect(files.filter((file) => file.startsWith('src/testing/'))).toEqual([]);
  });

  it('/testing holds the kit and its fetch guard', () => {
    expect(reachable(ENTRIES.testing).files).toEqual(
      expect.arrayContaining([
        'src/testing/contract-kit.ts',
        'src/testing/fetch-guard.ts',
      ])
    );
  });

  it('/testing/credential-adapter holds its kit and its network guard', () => {
    expect(reachable(ENTRIES.testingCredentialAdapter).files).toEqual(
      expect.arrayContaining([
        'src/testing/credential-adapter/kit.ts',
        'src/testing/credential-adapter/network-guard.ts',
      ])
    );
  });

  it.each(Object.entries(ENTRIES))(
    '%s imports only Node built-ins and Zod, never another QAuth package',
    (_name, entry) => {
      const outside = reachable(entry).bare.filter(
        ({ specifier }) => !specifier.startsWith('node:') && specifier !== 'zod'
      );

      expect(outside).toEqual([]);
    }
  );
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

  it('has the entry points of both contracts', () => {
    expect(Object.keys(manifest.exports ?? {}).sort()).toEqual(
      [
        '.',
        './credential-adapter',
        './host',
        './package.json',
        './testing',
        './testing/credential-adapter',
      ].sort()
    );
  });

  it("makes Zod a required peer dependency, the server's own copy, and depends on nothing else", () => {
    expect(manifest.peerDependencies).toEqual({ zod: expect.any(String) });
    expect(manifest.peerDependenciesMeta?.['zod']?.optional).not.toBe(true);
    expect(manifest.dependencies ?? {}).toEqual({});
  });
});
