import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';

import * as ts from 'typescript/ast';
import {
  API,
  ModuleKind,
  ModuleResolutionKind,
  ScriptTarget,
} from 'typescript/sync';
import { afterAll, describe, expect, it } from 'vitest';

/**
 * The webhook route holds no secret (Standard Webhooks, issue #538; ADR-019
 * Decisions 8 and 9): the delivery role runs it, and the signer role signs
 * every message through the role's signer handle with the subscription's
 * secrets, which never leave it. No module the library imports, directly or
 * through another, loads a key or a secret: every module reachable from its
 * source is the library itself, the delivery role's library, the egress
 * client, a `libs/shared` library or an external package other than a key
 * library. Key-loading code is named in the failure.
 */

/** The TypeScript compiler, a process of its own: it parses the sources and resolves their imports. */
const compiler = new API();
afterAll(() => compiler.close());

const WORKSPACE_ROOT = resolve(__dirname, '../../../../..');
const LIBRARY_ROOT = resolve(__dirname, '../..');

/** Workspace projects that load, read or hold private keys or the KEK. */
const KEY_LOADING_PROJECTS: Readonly<Record<string, string>> = {
  'libs/server/keys':
    'the key custody library (KEK provider, envelope, signer)',
  'libs/fastify/plugins/signer': "the signer's wiring",
  'libs/server/config': 'the config library, which reads the key variables',
  'libs/core/crypto': 'core-crypto, which imports and generates keys',
  'libs/core/crypto-native': 'the native crypto backend',
  'libs/server/jwt': 'server-jwt, which signs with a loaded key',
  'libs/fastify/plugins/jwt': "server-jwt's plugin",
  'apps/auth-server':
    'the auth server, whose env module reads the key variables',
  'libs/infra/db': 'infra-db, which reads the key and secret tables',
};

/** The server libraries the route may reach: neither holds or loads a key. */
const ALLOWED_PROJECTS: ReadonlySet<string> = new Set([
  'libs/server/event-delivery',
  'libs/server/egress',
]);

/** External packages that import or use private keys. */
const KEY_LIBRARIES: ReadonlySet<string> = new Set(['jose']);

const resolver = compiler.createModuleResolver({
  module: ModuleKind.ESNext,
  moduleResolution: ModuleResolutionKind.Bundler,
  target: ScriptTarget.ES2022,
  resolveJsonModule: true,
});

/** Every workspace package, by name: its directory and package.json. */
function workspacePackages(): Map<
  string,
  { dir: string; manifest: Record<string, unknown> }
> {
  const packages = new Map<
    string,
    { dir: string; manifest: Record<string, unknown> }
  >();
  const visit = (dir: string, depth: number): void => {
    const manifestPath = join(dir, 'package.json');
    if (existsSync(manifestPath) && dir !== WORKSPACE_ROOT) {
      const manifest = JSON.parse(readFileSync(manifestPath, 'utf8')) as Record<
        string,
        unknown
      >;
      if (typeof manifest['name'] === 'string')
        packages.set(manifest['name'], { dir, manifest });
      return;
    }
    if (depth === 0) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (
        entry.isDirectory() &&
        entry.name !== 'node_modules' &&
        !entry.name.startsWith('.')
      ) {
        visit(join(dir, entry.name), depth - 1);
      }
    }
  };
  visit(join(WORKSPACE_ROOT, 'libs'), 4);
  visit(join(WORKSPACE_ROOT, 'apps'), 1);
  return packages;
}

const PACKAGES = workspacePackages();

/** The source file a workspace import names, through `typesVersions`, `exports` or `main`. */
function resolveWorkspaceImport(specifier: string): string | undefined {
  const match = /^(@qauth-labs\/[^/]+)(?:\/(.+))?$/.exec(specifier);
  if (!match) return undefined;
  const found = PACKAGES.get(match[1] ?? '');
  if (!found) return undefined;
  const subpath = match[2];
  const { dir, manifest } = found;
  if (subpath === undefined) {
    const main =
      typeof manifest['main'] === 'string' ? manifest['main'] : 'src/index.ts';
    return join(dir, main);
  }
  const typesVersions = manifest['typesVersions'] as
    | Record<string, Record<string, string[]>>
    | undefined;
  const mapped = typesVersions?.['*']?.[subpath]?.[0];
  if (mapped) return join(dir, mapped);
  const exported = (
    manifest['exports'] as Record<string, unknown> | undefined
  )?.[`./${subpath}`];
  if (typeof exported === 'string') return join(dir, exported);
  // A deep path past the entry point: the file itself, if it is there.
  for (const candidate of [
    `${subpath}.ts`,
    join(subpath, 'index.ts'),
    subpath,
  ]) {
    if (existsSync(join(dir, candidate))) return join(dir, candidate);
  }
  return undefined;
}

/** The workspace project a file belongs to, as a root-relative directory. */
function projectOf(file: string): string | undefined {
  let best: string | undefined;
  for (const { dir } of PACKAGES.values()) {
    if (
      (file === dir || file.startsWith(dir + sep)) &&
      (!best || dir.length > best.length)
    )
      best = dir;
  }
  return best === undefined
    ? undefined
    : relative(WORKSPACE_ROOT, best).split(sep).join('/');
}

/** The package an external module belongs to: the path after its last `node_modules`. */
function externalPackageOf(file: string): string {
  const parts = file.split(`${sep}node_modules${sep}`).pop()?.split(sep) ?? [];
  return parts[0]?.startsWith('@')
    ? `${parts[0]}/${parts[1]}`
    : (parts[0] ?? file);
}

interface Violation {
  /** The import chain, from the start to the offending module. */
  readonly chain: readonly string[];
  readonly reason: string;
}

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

/**
 * Walk the imports reachable from `entries`, each a file name and its text,
 * and return what reaches key-loading code or leaves the allowed layers.
 */
function violations(
  entries: ReadonlyArray<{ file: string; text: string }>
): Violation[] {
  const found: Violation[] = [];
  const seen = new Set<string>();
  const queue: Array<{ file: string; text?: string; chain: string[] }> =
    entries.map((entry) => ({
      file: entry.file,
      text: entry.text,
      chain: [relative(WORKSPACE_ROOT, entry.file)],
    }));

  while (queue.length > 0) {
    const { file, text, chain } = queue.shift() as {
      file: string;
      text?: string;
      chain: string[];
    };
    if (seen.has(file)) continue;
    seen.add(file);
    const source = text ?? readFileSync(file, 'utf8');
    for (const specifier of importedModules(file, source)) {
      const link = [...chain, specifier];
      if (/^(node:|[a-z_]+$)/.test(specifier) && !specifier.startsWith('@')) {
        // A Node built-in, or an external package without a scope.
        if (KEY_LIBRARIES.has(specifier)) {
          found.push({ chain: link, reason: `${specifier} is a key library` });
        }
        if (specifier.startsWith('node:')) continue;
      }
      const target =
        resolveWorkspaceImport(specifier) ??
        resolver.resolveModuleName(specifier, dirname(file)).resolvedModule
          ?.resolvedFileName;
      if (target === undefined) {
        found.push({
          chain: link,
          reason: 'the import does not resolve, so the walk cannot follow it',
        });
        continue;
      }
      if (target.includes(`${sep}node_modules${sep}`)) {
        const name = externalPackageOf(target);
        if (KEY_LIBRARIES.has(name))
          found.push({ chain: link, reason: `${name} is a key library` });
        continue;
      }
      const project = projectOf(target);
      if (project !== undefined && project in KEY_LOADING_PROJECTS) {
        found.push({
          chain: link,
          reason: `${project} is ${KEY_LOADING_PROJECTS[project]}`,
        });
        continue;
      }
      const allowed =
        project ===
          relative(WORKSPACE_ROOT, LIBRARY_ROOT).split(sep).join('/') ||
        (project !== undefined && ALLOWED_PROJECTS.has(project)) ||
        project?.startsWith('libs/shared/') === true;
      if (!allowed) {
        found.push({
          chain: link,
          reason: `${project ?? target} is outside the route's layers`,
        });
        continue;
      }
      queue.push({ file: target, chain: link });
    }
  }
  return found;
}

/** Every shipped source file of the library: what a consumer of it can load. */
function shippedSources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory())
      return entry.name === 'testing' ? [] : shippedSources(path);
    return entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')
      ? [path]
      : [];
  });
}

const DELIBERATE = join(LIBRARY_ROOT, 'src/lib/deliberate.ts');

describe('the webhook route has no import path to key-loading code (#538)', () => {
  it('reaches only itself, the delivery role, the egress client, the shared layer and external packages that hold no key', () => {
    const sources = shippedSources(join(LIBRARY_ROOT, 'src'));
    expect(sources).toContain(join(LIBRARY_ROOT, 'src/index.ts'));
    expect(
      violations(
        sources.map((file) => ({ file, text: readFileSync(file, 'utf8') }))
      )
    ).toEqual([]);
  });

  it.each([
    [
      'the KEK provider and envelope',
      "import { loadKekProvider } from '@qauth-labs/server-keys/custody';\n",
      'libs/server/keys',
    ],
    [
      'the signer interface package',
      "import type { Signer } from '@qauth-labs/server-keys';\n",
      'libs/server/keys',
    ],
    [
      'a deep path into key custody',
      "import { openKeyMaterial } from '@qauth-labs/server-keys/src/lib/envelope';\n",
      'libs/server/keys',
    ],
    [
      'the config library',
      "import { resolveVerifierSigningKeyPem } from '@qauth-labs/server-config';\n",
      'libs/server/config',
    ],
    [
      'core-crypto',
      "import * as crypto from '@qauth-labs/core-crypto';\n",
      'libs/core/crypto',
    ],
    [
      'the database, where the secrets are stored sealed',
      "import { createRealmKeysRepository } from '@qauth-labs/infra-db';\n",
      'libs/infra/db',
    ],
    [
      'the signer plugin',
      "export const signer = import('@qauth-labs/fastify-plugin-signer');\n",
      'libs/fastify/plugins/signer',
    ],
    [
      'jose, through require',
      "const jose = require('jose');\nexport { jose };\n",
      'jose',
    ],
    [
      'jose, behind a cast',
      "export const jose = import('jose' as string);\n",
      'jose',
    ],
  ])('fails for a deliberate import of %s', (_label, text, culprit) => {
    const found = violations([{ file: DELIBERATE, text }]);
    expect(found.length).toBeGreaterThan(0);
    expect(found[0]?.reason).toContain(culprit);
    expect(found[0]?.chain[0]).toBe(
      'libs/server/webhooks/src/lib/deliberate.ts'
    );
  });

  it('fails for a path that reaches key-loading code through another workspace library', () => {
    // fastify-plugin-db reaches infra-db, which is outside the role's layers.
    const found = violations([
      {
        file: DELIBERATE,
        text: "import { databasePlugin } from '@qauth-labs/fastify-plugin-db';\n",
      },
    ]);
    expect(found.map((violation) => violation.reason)).toEqual([
      "libs/fastify/plugins/db is outside the route's layers",
    ]);
  });
});
