import { readFileSync } from 'node:fs';
import * as path from 'node:path';

import journal from '../../../drizzle/meta/_journal.json';

/**
 * The migration list a build of QAuth carries (issue #474): drizzle-kit's
 * journal, `drizzle/meta/_journal.json`, read the way drizzle's own migrator
 * reads it.
 */

/** One generated migration, as the journal lists it. */
export interface MigrationEntry {
  /** The file name without `.sql`, such as `0035_event_deliveries`. */
  readonly tag: string;
  /**
   * When drizzle-kit generated it, in epoch milliseconds. Drizzle stores this
   * as `created_at` when it applies the migration and compares it to decide
   * what is pending.
   */
  readonly when: number;
}

/**
 * The generated migrations folder of this source tree.
 *
 * Resolved from this file, so it holds only where the library's sources run:
 * the workspace. The bundled migration runner has its own copy beside its
 * program and passes that folder instead. The auth server applies no
 * migration and reads {@link QAUTH_MIGRATIONS}.
 */
export const QAUTH_MIGRATIONS_FOLDER = path.resolve(
  __dirname,
  '../../../drizzle'
);

/** A migrations folder whose journal cannot be read. */
export class MigrationJournalError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'MigrationJournalError';
  }
}

/**
 * Read the migrations a folder holds, oldest first.
 *
 * @throws MigrationJournalError when the journal is missing or malformed.
 *   Drizzle's migrator would refuse the same folder.
 */
export function readMigrationJournal(
  migrationsFolder: string = QAUTH_MIGRATIONS_FOLDER
): MigrationEntry[] {
  const journalPath = path.join(migrationsFolder, 'meta', '_journal.json');
  let read: unknown;
  try {
    read = JSON.parse(readFileSync(journalPath, 'utf8'));
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new MigrationJournalError(
      `Cannot read the migration journal ${journalPath}: ${reason}`,
      {
        cause: error,
      }
    );
  }
  return journalEntries(read, journalPath);
}

/** The entries of a parsed journal; `journalPath` names it in an error. */
function journalEntries(read: unknown, journalPath: string): MigrationEntry[] {
  const entries = (read as { entries?: unknown } | null)?.entries;
  if (!Array.isArray(entries)) {
    throw new MigrationJournalError(
      `The migration journal ${journalPath} has no entries list`
    );
  }
  return entries.map((entry: unknown, index) => {
    const { tag, when } = (entry ?? {}) as { tag?: unknown; when?: unknown };
    if (typeof tag !== 'string' || tag === '' || typeof when !== 'number') {
      throw new MigrationJournalError(
        `Entry ${index} of the migration journal ${journalPath} has no tag or time`
      );
    }
    return { tag, when };
  });
}

/**
 * The migrations of this release, oldest first: the journal of
 * {@link QAUTH_MIGRATIONS_FOLDER}, compiled into every bundle of this library,
 * so the auth server's boot check needs no folder beside it.
 */
export const QAUTH_MIGRATIONS: readonly MigrationEntry[] = journalEntries(
  journal,
  'drizzle/meta/_journal.json'
);
