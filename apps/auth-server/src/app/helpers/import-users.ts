import {
  identitiesOf,
  identityKey,
  type ImportRealm,
  type LeftOut,
  type LeftOutReason,
  namesRealm,
  planExtras,
  type PlannedExtras,
  type UpstreamIdentity,
} from './import-users-realm';
import {
  type ImportRecord,
  parseImportRecord,
  type RecordRefusal,
} from './import-users-record';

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
 *   stays verified, or unverified, as it was imported. So is one whose record
 *   now names another id than its `sub`.
 * - **An id is never given twice** (#1341). A record may name the id the
 *   account keeps. One that another account has, or had, is refused.
 * - **A person with no password is known by their identity at a provider**
 *   (#1343), never by the address: nothing here holds the address for them,
 *   and an account of somebody else may.
 *
 * What a record names and the realm lacks is left out of the account and
 * listed beside it (`import-users-realm.ts`).
 *
 * The database is behind {@link ImportStore}, so the run is tested without one.
 */

/** One account to create: its record, and what the names in it came to in the realm. */
export type ImportAccount = ImportRecord & {
  /** Absent for a record that names nothing of the realm. */
  readonly extras?: PlannedExtras;
};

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
   * Those of `ids` that no new account may take: an account has it, in any
   * realm, or had it in this one, or it is the `client_id` of an app here.
   */
  idsInUse(ids: readonly string[]): Promise<ReadonlySet<string>>;
  /** What the realm has now of all a record may name. */
  realm(): Promise<ImportRealm>;
  /** The `sub` of the account that holds each identity, by its key; one nobody holds is absent. */
  identityHoldersOf(
    identities: readonly UpstreamIdentity[]
  ): Promise<ReadonlyMap<string, string>>;
  /** Whether a TOTP secret can be sealed here for the realm, as the server seals its own. */
  sealsTotp(): Promise<boolean>;
  /**
   * Create the accounts and their events in one transaction. The answer has
   * one entry per account.
   */
  create(
    accounts: readonly ImportAccount[]
  ): Promise<readonly CreatedAccount[]>;
}

/** What became of an account to create: its `sub`, or what another account took first. */
export type CreatedAccount =
  | { readonly sub: string }
  | { readonly taken: 'address' | 'id' | 'identity' };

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
  | 'identity_proof_differs'
  /** An earlier run made the account from this record, under another `sub` than its `id`. */
  | 'id_differs'
  /** An account holds the identity at a provider, and no import made it from this source subject. */
  | 'upstream_identity_exists';

/** The skips whose account is the record's own. */
type OwnAccountSkip = 'identity_proof_differs' | 'id_differs';

/** Why a record was refused: its own content, an earlier line's, or an id that is not free. */
export type RefusalReason =
  | RecordRefusal
  | 'duplicate_address'
  | 'duplicate_source_subject'
  | 'duplicate_id'
  | 'duplicate_upstream_identity'
  | 'id_in_use'
  /** It has no password, and none of its identities can be linked: `left_out` says why. */
  | 'no_way_in'
  /** It has a TOTP secret, which this host cannot seal. Without it the account would lose a factor. */
  | 'totp_not_sealed';

/** One line of the report. `line` is the record's line in the file, from 1. */
export type ReportEntry =
  | {
      readonly line: number;
      /** `already_imported`: an earlier run made the account from this record. */
      readonly status: 'imported' | 'already_imported';
      readonly source_subject?: string;
      readonly sub: string;
      /** Of an account made now: what of its record it does not have. */
      readonly left_out?: readonly LeftOut[];
    }
  | {
      readonly line: number;
      /** A dry run's: the record would be imported, under a `sub` nobody knows yet. */
      readonly status: 'would_import';
      readonly source_subject?: string;
      readonly left_out?: readonly LeftOut[];
    }
  | {
      readonly line: number;
      readonly status: 'skipped';
      readonly reason: Exclude<SkipReason, OwnAccountSkip>;
      readonly source_subject?: string;
      readonly email: string;
    }
  | {
      readonly line: number;
      readonly status: 'skipped';
      readonly reason: OwnAccountSkip;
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
      readonly left_out?: readonly LeftOut[];
    };

/** How many records ended in each status, and in each reason. */
export interface ImportCounts {
  imported: number;
  would_import: number;
  already_imported: number;
  skipped: number;
  refused: number;
  readonly reasons: Map<SkipReason | RefusalReason, number>;
  /** How many accounts were made, or would be, without everything their record holds. */
  incomplete: number;
  /** What those accounts do not have, by why. */
  readonly leftOut: Map<LeftOutReason, number>;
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

/** A record that becomes an account. */
interface Fresh {
  readonly line: number;
  readonly record: ImportRecord;
  readonly extras?: PlannedExtras;
  readonly leftOut: readonly LeftOut[];
}

const leftOutOf = (leftOut: readonly LeftOut[]) =>
  leftOut.length === 0 ? {} : { left_out: leftOut };

const add = <K>(counts: Map<K, number>, key: K): void => {
  counts.set(key, (counts.get(key) ?? 0) + 1);
};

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
    incomplete: 0,
    leftOut: new Map(),
  };
  const imported = await store.importedAccounts();
  const importedSubjects = new Set(
    [...imported.values()].map(({ sourceSubject }) => sourceSubject)
  );
  // Of this file: an address, a source subject, an id or an identity at a
  // provider may name one account only.
  const addresses = new Set<string>();
  const subjects = new Set<string>();
  const ids = new Set<string>();
  const identities = new Set<string>();

  const refuse = (
    line: number,
    record: ImportRecord,
    reason: RefusalReason,
    leftOut: readonly LeftOut[] = []
  ): ReportEntry => ({
    line,
    status: 'refused',
    reason,
    ...subjectOf(record),
    email: record.email,
    ...leftOutOf(leftOut),
  });

  const skip = (
    line: number,
    record: ImportRecord,
    reason: Exclude<SkipReason, OwnAccountSkip>
  ): ReportEntry => ({
    line,
    status: 'skipped',
    reason,
    ...subjectOf(record),
    email: record.email,
  });

  /**
   * What a record is, given which account holds its address, or, of a record
   * with no password, an identity of its own, and which ids are taken;
   * `undefined` for a new account.
   */
  const settle = (
    line: number,
    record: ImportRecord,
    holder: string | undefined,
    taken: ReadonlySet<string>
  ): ReportEntry | undefined => {
    const { email, sourceSubject, id } = record;
    if (holder !== undefined) {
      const recorded = imported.get(holder);
      // The same source subject, or an import that had none for a record that
      // has none: the account is this record's.
      if (
        recorded !== undefined &&
        recorded.sourceSubject === (sourceSubject ?? null)
      ) {
        const differs =
          id !== undefined && id !== holder
            ? 'id_differs'
            : recorded.identityProved === record.identityProved
              ? undefined
              : 'identity_proof_differs';
        return differs === undefined
          ? {
              line,
              status: 'already_imported',
              ...subjectOf(record),
              sub: holder,
            }
          : {
              line,
              status: 'skipped',
              reason: differs,
              ...subjectOf(record),
              sub: holder,
              email,
            };
      }
      return skip(
        line,
        record,
        record.passwordHash === undefined
          ? 'upstream_identity_exists'
          : 'address_exists'
      );
    }
    if (sourceSubject !== undefined && importedSubjects.has(sourceSubject)) {
      return skip(line, record, 'source_subject_exists');
    }
    return id !== undefined && taken.has(id)
      ? refuse(line, record, 'id_in_use')
      : undefined;
  };

  /** What the realm has of what the batch's records name, and who holds their identities. */
  const lookUp = async (
    records: readonly ImportRecord[]
  ): Promise<{
    realm?: ImportRealm;
    holders: ReadonlyMap<string, string>;
    seals: boolean;
  }> => ({
    ...(records.some(namesRealm) ? { realm: await store.realm() } : {}),
    holders: records.some(({ upstreamLinks }) => upstreamLinks !== undefined)
      ? await store.identityHoldersOf(records.flatMap(identitiesOf))
      : new Map(),
    seals: records.some(({ totpSecret }) => totpSecret !== undefined)
      ? await store.sealsTotp()
      : false,
  });

  const finish = async (batch: readonly Pending[]): Promise<void> => {
    if (batch.length === 0) return;
    const records = batch.flatMap((item) =>
      'record' in item ? [item.record] : []
    );
    const identifiers = records.flatMap(({ email, passwordHash }) =>
      passwordHash === undefined ? [] : [email]
    );
    const holders =
      identifiers.length === 0
        ? new Map<string, string>()
        : await store.holdersOf(identifiers);
    const { realm, holders: identityHolders, seals } = await lookUp(records);
    const named = records.flatMap(({ id }) => id ?? []);
    const taken =
      named.length === 0 ? new Set<string>() : await store.idsInUse(named);

    const entries = new Map<number, ReportEntry>();
    const fresh: Fresh[] = [];
    for (const item of batch) {
      if ('entry' in item) {
        entries.set(item.line, item.entry);
        continue;
      }
      const { line, record } = item;
      const holder =
        record.passwordHash === undefined
          ? identitiesOf(record)
              .map((identity) => identityHolders.get(identityKey(identity)))
              .find((sub) => sub !== undefined)
          : holders.get(record.email);
      const entry = settle(line, record, holder, taken);
      if (entry !== undefined) {
        entries.set(line, entry);
        continue;
      }
      const { planned, leftOut } =
        realm === undefined || !namesRealm(record)
          ? { planned: undefined, leftOut: [] }
          : planExtras(realm, record, identityHolders);
      if (
        record.passwordHash === undefined &&
        (planned?.links ?? []).length === 0
      ) {
        entries.set(line, refuse(line, record, 'no_way_in', leftOut));
      } else if (record.totpSecret !== undefined && !seals) {
        entries.set(line, refuse(line, record, 'totp_not_sealed'));
      } else {
        fresh.push({
          line,
          record,
          ...(planned === undefined ? {} : { extras: planned }),
          leftOut,
        });
      }
    }

    if (dryRun) {
      for (const { line, record, leftOut } of fresh) {
        entries.set(line, {
          line,
          status: 'would_import',
          ...subjectOf(record),
          ...leftOutOf(leftOut),
        });
      }
    } else if (fresh.length > 0) {
      const created = await store.create(
        fresh.map(({ record, extras }) => ({
          ...record,
          ...(extras === undefined ? {} : { extras }),
        }))
      );
      fresh.forEach(({ line, record, leftOut }, index) => {
        const account = created[index] as CreatedAccount;
        if ('sub' in account) {
          entries.set(line, {
            line,
            status: 'imported',
            ...subjectOf(record),
            sub: account.sub,
            ...leftOutOf(leftOut),
          });
        } else if (account.taken === 'id') {
          entries.set(line, refuse(line, record, 'id_in_use'));
        } else {
          entries.set(
            line,
            skip(
              line,
              record,
              account.taken === 'identity'
                ? 'upstream_identity_exists'
                : 'address_exists'
            )
          );
        }
      });
    }

    const ordered = batch.map(({ line }) => entries.get(line) as ReportEntry);
    for (const entry of ordered) {
      counts[entry.status] += 1;
      if ('reason' in entry) add(counts.reasons, entry.reason);
      else if (entry.left_out !== undefined) {
        counts.incomplete += 1;
        for (const { reason } of entry.left_out) add(counts.leftOut, reason);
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
    const own = identitiesOf(record).map(identityKey);
    const duplicate = addresses.has(record.email)
      ? 'duplicate_address'
      : record.sourceSubject !== undefined && subjects.has(record.sourceSubject)
        ? 'duplicate_source_subject'
        : record.id !== undefined && ids.has(record.id)
          ? 'duplicate_id'
          : own.some((identity) => identities.has(identity))
            ? 'duplicate_upstream_identity'
            : undefined;
    if (duplicate !== undefined)
      return { line, entry: refuse(line, record, duplicate) };
    addresses.add(record.email);
    for (const identity of own) identities.add(identity);
    if (record.sourceSubject !== undefined) subjects.add(record.sourceSubject);
    if (record.id !== undefined) ids.add(record.id);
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
