import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

/**
 * THE SERVER NAMES NO PROVIDER (#671, ADR-018 §3). Every provider plugin
 * (Google, Microsoft, Apple, GitHub, My Number) lives in its own repository
 * and depends only on the published plugin SDK; the server builds a preset
 * plugin's method from how it was built, never from its name. So no source
 * file of `apps/` or `libs/` outside tests and docs holds such a provider's
 * id, type or display name as a string, or the npm name of its plugin.
 *
 * Platform names that are no sign-in provider stay: the Apple app-site
 * association a passkey needs, a font stack, a crawler's name. They are
 * never one of these whole strings. Files that read another product's own
 * words are listed one by one ({@link FOREIGN_FORMATS}).
 */

/** The workspace root, from `apps/auth-server/src/app`. */
const WORKSPACE_ROOT = resolve(__dirname, '../../../..');

/** A provider's id, type or display name, as a whole string literal. */
const PROVIDER_LITERAL =
  /(['"`])(google|microsoft|apple|github|my[-_ ]?number)\1/i;

/** The npm name of a provider plugin. */
const PROVIDER_PACKAGE =
  /@qauth-labs\/plugin-(google|microsoft|apple|github|my-?number)\b/i;

const SOURCE_EXTENSION = /\.(?:[cm]?[jt]s|tsx|jsx)$/;

/** Tests, test support and fixtures: they may name what they like. */
const TEST_FILE = /\.(?:test|spec|fixture)\.[cm]?[jt]sx?$/;

/**
 * Files outside the server that read what another product wrote, where a
 * provider's id is that product's word for a kind of provider. ADR-018 §3 keeps
 * the names out of the server's code, and nothing of the server loads these.
 * They may still name no plugin package.
 */
const FOREIGN_FORMATS: ReadonlySet<string> = new Set([
  // The offline converter of an export: of whose people does it hold the `sub` (#1343), and who
  // has a plugin (#1339)?
  join(
    'apps',
    'cli',
    'src',
    'commands',
    'migrate',
    'keycloak',
    'upstream-links.ts'
  ),
]);

/** Directories that are no source: builds, caches, dependencies, test support. */
const SKIPPED_DIRECTORIES: ReadonlySet<string> = new Set([
  'node_modules',
  'dist',
  'out-tsc',
  'coverage',
  'tmp',
  'testing',
  '.astro',
  '.vite',
  '.nx',
]);

/** The docs pages: they name the provider repositories as examples. */
const DOCS_CONTENT = join('apps', 'docs-site', 'src', 'content');

function sourceFiles(directory: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (SKIPPED_DIRECTORIES.has(entry.name)) continue;
      if (relative(WORKSPACE_ROOT, path) === DOCS_CONTENT) continue;
      files.push(...sourceFiles(path));
    } else if (
      entry.isFile() &&
      SOURCE_EXTENSION.test(entry.name) &&
      !TEST_FILE.test(entry.name)
    ) {
      files.push(path);
    }
  }
  return files;
}

describe('the server names no provider (#671)', () => {
  it('holds no provider id, type, display name or plugin package name in the source of apps/ and libs/', () => {
    const files = ['apps', 'libs'].flatMap((top) =>
      sourceFiles(join(WORKSPACE_ROOT, top))
    );
    // The walk reached the code it guards.
    expect(files.map((file) => relative(WORKSPACE_ROOT, file))).toEqual(
      expect.arrayContaining([
        'libs/server/federation/src/claims/attribute-trust.ts',
        'apps/auth-server/src/app/helpers/auth-method-plugins.ts',
      ])
    );

    const hits: string[] = [];
    const foreign = new Set<string>();
    for (const file of files) {
      const path = relative(WORKSPACE_ROOT, file);
      const lines = readFileSync(file, 'utf8').split('\n');
      lines.forEach((line, index) => {
        const named = PROVIDER_LITERAL.test(line);
        const allowed = named && FOREIGN_FORMATS.has(path);
        if (allowed) foreign.add(path);
        if ((named && !allowed) || PROVIDER_PACKAGE.test(line)) {
          hits.push(`${path}:${index + 1}: ${line.trim()}`);
        }
      });
    }
    expect(hits).toEqual([]);
    // A file that names none any more leaves the list.
    expect([...foreign].sort()).toEqual([...FOREIGN_FORMATS].sort());
  });

  it('would find one', () => {
    expect(PROVIDER_LITERAL.test("type: 'google',")).toBe(true);
    expect(PROVIDER_LITERAL.test('display: { name: "Apple" }')).toBe(true);
    expect(PROVIDER_PACKAGE.test("'@qauth-labs/plugin-microsoft'")).toBe(true);
    expect(PROVIDER_LITERAL.test("'apple-app-site-association'")).toBe(false);
    expect(PROVIDER_LITERAL.test("'oidc_google'")).toBe(false);
  });
});
