import { type ImportRecord, parseImportRecord, type RecordRefusal } from './import-users-record';

/**
 * THE USER IMPORT'S RUN (`db:import-users`, issue #648; ADR-017 Decision 12):
 * reads the records line by line, decides what each one is, and writes them in
 * batches, each batch in one transaction. The report's lines of a batch are
 * written once its transaction has committed.
 *
 * What an account is known by:
 *
 * - **An address an account holds is never imported over,** and the report
 *   names that account's `sub` only when an earlier import made it from the
 *   same source subject. Anyone may have registered the address here first: an
 *   app that took such a `sub` for the source's person would hand their data
 *   to someone else.
 * - **A source subject imported before is never imported again,** also when
 *   its account now has another address or was deleted since: a rerun makes no
 *   second account and brings no deleted one back. That holds while the
 *   realm's `user.imported` events are kept, and only for a record that has a
 *   source subject: without one, a record is known by its address alone.
 * - **A rerun changes no account.** One whose record now says otherwise about
 *   the identity's proof is reported, not passed off as imported: its address
 *   stays verified, or unverified, as it was imported.
 *
 * The database is behind {@link ImportStore}, so the run is tested without one.
 */

/** One account to create. */
export type ImportAccount = ImportRecord;

/** What an earlier import recorded of an account it created. */
export interface ImportedAccount {
  /** `null` when its record gave none. */
  readonly sourceSubject: string | null;
  readonly identityProved: boolean;
}

/** What the run asks of the database, in one realm. */
export interface ImportStore {
  /** The accounts earlier imports created in the realm, by `sub`, as their events recorded them. */
  importedAccounts(): Promise<ReadonlyMap<string, ImportedAccount>>;
  /** The `sub` of the account that holds each address; one nobody holds is absent. */
  holdersOf(addresses: readonly string[]): Promise<ReadonlyMap<string, string>>;
  /**
   * Create the accounts and their events in one transaction. The answer has
   * one entry per account: its new `sub`, or `undefined` when another account
   * took the address first.
   */
  create(accounts: readonly ImportAccount[]): Promise<readonly (string | undefined)[]>;
}

/** Why a record that could be imported was not. */
export type SkipReason =
  /** An account holds the address, and no import made it from this source subject. */
  | 'address_exists'
  /**
   * The source subject was imported before, and its account does not hold the
   * address: it changed, the account is gone, or the subject is another
   * source's.
   */
  | 'source_subject_exists'
  /**
   * An earlier run made the account from this record, which then said the
   * opposite about the identity's proof. Nothing was changed.
   */
  | 'identity_proof_differs';

/** Why a record was refused: its own content, or an earlier line's. */
export type RefusalReason = RecordRefusal | 'duplicate_address' | 'duplicate_source_subject';

/** One line of the report. `line` is the record's line in the file, from 1. */
export type ReportEntry =
  | {
      readonly line: number;
      /** `already_imported`: an earlier run made the account from this record. */
      readonly status: 'imported' | 'already_imported';
      readonly source_subject?: string;
      readonly sub: string;
    }
  | {
      readonly line: number;
      /** A dry run's: the record would be imported, under a `sub` nobody knows yet. */
      readonly status: 'would_import';
      readonly source_subject?: string;
    }
  | {
      readonly line: number;
      readonly status: 'skipped';
      readonly reason: Exclude<SkipReason, 'identity_proof_differs'>;
      readonly source_subject?: string;
      readonly email: string;
    }
  | {
      readonly line: number;
      readonly status: 'skipped';
      readonly reason: 'identity_proof_differs';
      readonly source_subject?: string;
      /** The account is this record's, so the report maps it all the same. */
      readonly sub: string;
      readonly email: string;
    }
  | {
      readonly line: number;
      readonly status: 'refused';
      readonly reason: RefusalReason;
      readonly members?: readonly string[];
      readonly source_subject?: string;
      readonly email?: string;
    };

/** How many records ended in each status, and in each reason. */
export interface ImportCounts {
  imported: number;
  would_import: number;
  already_imported: number;
  skipped: number;
  refused: number;
  readonly reasons: Map<SkipReason | RefusalReason, number>;
}

/** Records per batch: one transaction holds the realm's event-chain lock for its last few of them. */
export const IMPORT_BATCH_SIZE = 100;

export interface ImportRun {
  readonly lines: AsyncIterable<string> | Iterable<string>;
  readonly store: ImportStore;
  /** Writes the entries of one batch, after its transaction has committed. */
  readonly report: (entries: readonly ReportEntry[]) => Promise<void>;
  readonly dryRun: boolean;
  readonly batchSize?: number;
  /** Called with the counts so far when a batch is done, so a run that stops can say them. */
  readonly progress?: (counts: ImportCounts) => void;
}

/** A line that waits for its batch: decided already, or to be decided with the database. */
type Pending =
  | { readonly line: number; readonly record: ImportRecord }
  | { readonly line: number; readonly entry: ReportEntry };

const subjectOf = ({ sourceSubject }: { readonly sourceSubject?: string }) =>
  sourceSubject === undefined ? {} : { source_subject: sourceSubject };

/** Import every record of `lines`; resolves to the counts of the whole run. */
export async function importUsers(run: ImportRun): Promise<ImportCounts> {
  const { store, dryRun, batchSize = IMPORT_BATCH_SIZE } = run;
  const counts: ImportCounts = {
    imported: 0,
    would_import: 0,
    already_imported: 0,
    skipped: 0,
    refused: 0,
    reasons: new Map(),
  };
  const imported = await store.importedAccounts();
  const importedSubjects = new Set(
    [...imported.values()].map(({ sourceSubject }) => sourceSubject)
  );
  // Of this file: an address or a source subject may name one account only.
  const addresses = new Set<string>();
  const subjects = new Set<string>();

  /** What a record is, given who holds its address; `undefined` for a new account. */
  const settle = (
    line: number,
    record: ImportRecord,
    holder: string | undefined
  ): ReportEntry | undefined => {
    const { email, sourceSubject } = record;
    if (holder !== undefined) {
      const recorded = imported.get(holder);
      // The same source subject, or an import that had none for a record that
      // has none: the account is this record's.
      if (recorded !== undefined && recorded.sourceSubject === (sourceSubject ?? null)) {
        return recorded.identityProved === record.identityProved
          ? { line, status: 'already_imported', ...subjectOf(record), sub: holder }
          : {
              line,
              status: 'skipped',
              reason: 'identity_proof_differs',
              ...subjectOf(record),
              sub: holder,
              email,
            };
      }
      return { line, status: 'skipped', reason: 'address_exists', ...subjectOf(record), email };
    }
    if (sourceSubject !== undefined && importedSubjects.has(sourceSubject)) {
      return {
        line,
        status: 'skipped',
        reason: 'source_subject_exists',
        ...subjectOf(record),
        email,
      };
    }
    return undefined;
  };

  const finish = async (batch: readonly Pending[]): Promise<void> => {
    if (batch.length === 0) return;
    const records = batch.flatMap((item) => ('record' in item ? [item.record] : []));
    const holders =
      records.length === 0
        ? new Map<string, string>()
        : await store.holdersOf(records.map(({ email }) => email));

    const entries = new Map<number, ReportEntry>();
    const fresh: { readonly line: number; readonly record: ImportRecord }[] = [];
    for (const item of batch) {
      const entry =
        'entry' in item
          ? item.entry
          : settle(item.line, item.record, holders.get(item.record.email));
      if (entry !== undefined) entries.set(item.line, entry);
      else if ('record' in item) fresh.push(item);
    }

    if (dryRun) {
      for (const { line, record } of fresh) {
        entries.set(line, { line, status: 'would_import', ...subjectOf(record) });
      }
    } else if (fresh.length > 0) {
      const subs = await store.create(fresh.map(({ record }) => record));
      fresh.forEach(({ line, record }, index) => {
        const sub = subs[index];
        entries.set(
          line,
          sub === undefined
            ? {
                line,
                status: 'skipped',
                reason: 'address_exists',
                ...subjectOf(record),
                email: record.email,
              }
            : { line, status: 'imported', ...subjectOf(record), sub }
        );
      });
    }

    const ordered = batch.map(({ line }) => entries.get(line) as ReportEntry);
    for (const entry of ordered) {
      counts[entry.status] += 1;
      if ('reason' in entry) {
        counts.reasons.set(entry.reason, (counts.reasons.get(entry.reason) ?? 0) + 1);
      }
    }
    run.progress?.(counts);
    await run.report(ordered);
  };

  /** The line as it waits for its batch. */
  const read = (line: number, text: string): Pending => {
    const parsed = parseImportRecord(text);
    if ('refused' in parsed) {
      const { reason, members, email } = parsed.refused;
      return {
        line,
        entry: {
          line,
          status: 'refused',
          reason,
          ...(members === undefined ? {} : { members }),
          ...subjectOf(parsed.refused),
          ...(email === undefined ? {} : { email }),
        },
      };
    }
    const { record } = parsed;
    const duplicate = addresses.has(record.email)
      ? 'duplicate_address'
      : record.sourceSubject !== undefined && subjects.has(record.sourceSubject)
        ? 'duplicate_source_subject'
        : undefined;
    if (duplicate !== undefined) {
      return {
        line,
        entry: {
          line,
          status: 'refused',
          reason: duplicate,
          ...subjectOf(record),
          email: record.email,
        },
      };
    }
    addresses.add(record.email);
    if (record.sourceSubject !== undefined) subjects.add(record.sourceSubject);
    return { line, record };
  };

  let batch: Pending[] = [];
  let line = 0;
  for await (const text of run.lines) {
    line += 1;
    if (text.trim() === '') continue;
    batch.push(read(line, text));
    if (batch.length >= batchSize) {
      await finish(batch);
      batch = [];
    }
  }
  await finish(batch);
  return counts;
}
