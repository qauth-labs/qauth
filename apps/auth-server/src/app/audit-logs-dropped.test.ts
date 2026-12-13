/**
 * QAuth 1.0 drops the audit table of the releases before 0.2 (#1224,
 * migration 0102). Nothing had written it since #458: the auth server records
 * what a person or a client did as an event (`emitUserEvent` in
 * `helpers/user-events.ts`), and migration 0031 copied the table's rows into
 * the event store.
 *
 * With the table gone, no code may read it, write it or name it, its
 * repository included: a reader would fail at run time on every database past
 * 0102. This search refuses the table's name, and its repository's, anywhere
 * in `apps/` and `libs/`, test files included, but in the migration history:
 * the tests of the migrations that touched the table (0031's among them), and
 * the map of old event names migration 0031 copied the rows with, which its
 * test reads.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

const REPO_ROOT = resolve(__dirname, '..', '..', '..', '..');

/** A migration's own test, seed-then-migrate or static. */
const MIGRATION_TEST =
  /^libs\/infra\/db\/src\/lib\/schema\/migration-\d{4}(?:\.integration)?\.test\.ts$/;

/** Migration 0031's map of the old event names, which its test reads. */
const ALLOWED = new Set(['libs/shared/events/src/lib/legacy.ts']);

/** Spelled from parts, so this file does not match its own search. */
const TABLE = ['audit', 'logs'].join('_');
const NAMES: readonly RegExp[] = [
  new RegExp(TABLE),
  new RegExp(['audit', 'Logs'].join('')),
  new RegExp(['Audit', 'Logs'].join('')),
  new RegExp(['audit', 'logs'].join('-')),
];

const SKIPPED_DIRS = new Set(['node_modules', 'dist', 'coverage', '.nx', '.astro']);

/** Every JavaScript or TypeScript source file under `dir`, build output skipped. */
function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (SKIPPED_DIRS.has(entry.name)) return [];
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    return /\.(?:[cm]?[jt]sx?)$/.test(entry.name) ? [path] : [];
  });
}

/**
 * The files under `dir`, relative to the repository root, that name the
 * dropped table or its repository, leaving out the migration history.
 */
function namesIn(dir: string): string[] {
  return sourceFiles(join(REPO_ROOT, dir))
    .map((file) => relative(REPO_ROOT, file))
    .filter((file) => !MIGRATION_TEST.test(file) && !ALLOWED.has(file))
    .filter((file) => {
      const source = readFileSync(join(REPO_ROOT, file), 'utf8');
      return NAMES.some((pattern) => pattern.test(source));
    });
}

/**
 * The two searches read every source file of a tree synchronously: well under
 * a second alone, but more than Vitest's 5 s default while every project's
 * suite runs at once (`nx run-many -t test --all`).
 */
const TREE_SEARCH_TIMEOUT_MS = 30_000;

describe('the audit table of the releases before 0.2 is gone (#1224)', () => {
  it(
    'is named nowhere in apps/, test files included',
    () => {
      expect(namesIn('apps')).toEqual([]);
    },
    TREE_SEARCH_TIMEOUT_MS
  );

  it(
    'is named nowhere in libs/ but the migration history',
    () => {
      expect(namesIn('libs')).toEqual([]);
    },
    TREE_SEARCH_TIMEOUT_MS
  );

  it('would find one', () => {
    // A guard on the search itself, so a change to the patterns cannot pass
    // the two tests above vacuously.
    const samples = [
      `SELECT count(*) FROM ${TABLE}`,
      `await fastify.repositories.${['audit', 'Logs'].join('')}.findByRealmId(realmId);`,
      `import { create${['Audit', 'Logs'].join('')}Repository } from '@qauth-labs/infra-db';`,
      `export * from './${['audit', 'logs'].join('-')}.repository';`,
    ];
    for (const sample of samples) {
      expect(
        NAMES.some((pattern) => pattern.test(sample)),
        sample
      ).toBe(true);
    }
    expect(
      MIGRATION_TEST.test('libs/infra/db/src/lib/schema/migration-0031.integration.test.ts')
    ).toBe(true);
    expect(MIGRATION_TEST.test('libs/infra/db/src/lib/repositories/events.repository.ts')).toBe(
      false
    );
  });
});
