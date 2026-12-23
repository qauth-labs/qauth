import { describe, expect, it } from 'vitest';

import {
  type ImportAccount,
  type ImportedAccount,
  type ImportRun,
  type ImportStore,
  importUsers,
  type ReportEntry,
} from './import-users';

/** The import's run (#648) over a store in memory: what becomes of each record. */

const HASH =
  '$argon2id$v=19$m=7168,t=5,p=1$BwcHBwcHBwcHBwcHBwcHBw$fa+qNNUDrXo/TV/DkEjqECMpAe2xRAMFzKBvIhZP5ns';
const BCRYPT = '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW';

const record = (email: string, members: Record<string, unknown> = {}) =>
  JSON.stringify({ email, identity_proved: true, password_hash: HASH, ...members });

/** A realm in memory; `taken` addresses are lost to another registration at the write. */
function realm(options: { readonly taken?: readonly string[] } = {}) {
  const holders = new Map<string, string>();
  const imported = new Map<string, ImportedAccount>();
  const batches: ImportAccount[][] = [];
  const store: ImportStore = {
    importedAccounts: async () => new Map(imported),
    holdersOf: async (addresses) =>
      new Map(
        addresses.flatMap((address) => {
          const holder = holders.get(address);
          return holder === undefined ? [] : [[address, holder] as const];
        })
      ),
    create: async (accounts) => {
      batches.push([...accounts]);
      return accounts.map(({ email, sourceSubject, identityProved }) => {
        if (options.taken?.includes(email)) return undefined;
        const sub = `sub-of-${email}`;
        holders.set(email, sub);
        imported.set(sub, { sourceSubject: sourceSubject ?? null, identityProved });
        return sub;
      });
    },
  };
  return { store, holders, imported, batches };
}

async function run(
  store: ImportStore,
  lines: readonly string[],
  options: Partial<ImportRun> = {}
): Promise<{ entries: ReportEntry[]; counts: Awaited<ReturnType<typeof importUsers>> }> {
  const entries: ReportEntry[] = [];
  const counts = await importUsers({
    lines,
    store,
    dryRun: false,
    report: async (batch) => {
      entries.push(...batch);
    },
    ...options,
  });
  return { entries, counts };
}

describe('importUsers (#648)', () => {
  it('maps each source subject to its new sub, and lists a bcrypt record it did not import', async () => {
    const { store, batches } = realm();
    const { entries, counts } = await run(store, [
      record('ada@example.com', { source_subject: 'src-1' }),
      record('bob@example.com', { source_subject: 'src-2', password_hash: BCRYPT }),
      record('cem@example.com', { source_subject: 'src-3' }),
      record('dea@example.com'),
    ]);

    expect(entries).toEqual([
      { line: 1, status: 'imported', source_subject: 'src-1', sub: 'sub-of-ada@example.com' },
      {
        line: 2,
        status: 'refused',
        reason: 'unsupported_hash',
        source_subject: 'src-2',
        email: 'bob@example.com',
      },
      { line: 3, status: 'imported', source_subject: 'src-3', sub: 'sub-of-cem@example.com' },
      { line: 4, status: 'imported', sub: 'sub-of-dea@example.com' },
    ]);
    expect(batches.flat().map(({ email }) => email)).not.toContain('bob@example.com');
    expect(JSON.stringify(entries)).not.toMatch(/\$argon2id|\$2b/);
    expect(counts).toMatchObject({ imported: 3, refused: 1, skipped: 0 });
    expect(counts.reasons).toEqual(new Map([['unsupported_hash', 1]]));
  });

  it('finds the accounts of an earlier run, and reports the same subs', async () => {
    const { store, batches } = realm();
    const lines = [
      record('ada@example.com', { source_subject: 'src-1' }),
      record('dea@example.com'),
    ];
    const first = await run(store, lines);
    const second = await run(store, lines);

    expect(batches).toHaveLength(1);
    expect(second.entries).toEqual(
      first.entries.map((entry) => ({ ...entry, status: 'already_imported' }))
    );
  });

  it.each([true, false])(
    'reports a record whose proof was %s and says the opposite now, and changes nothing',
    async (proved) => {
      const { store, batches } = realm();
      const subject = { source_subject: 'src-1' };
      await run(store, [record('ada@example.com', { ...subject, identity_proved: proved })]);
      const { entries, counts } = await run(store, [
        record('ada@example.com', { ...subject, identity_proved: !proved }),
      ]);

      expect(entries).toEqual([
        {
          line: 1,
          status: 'skipped',
          reason: 'identity_proof_differs',
          source_subject: 'src-1',
          sub: 'sub-of-ada@example.com',
          email: 'ada@example.com',
        },
      ]);
      expect(counts).toMatchObject({ already_imported: 0, skipped: 1 });
      expect(batches).toHaveLength(1);
    }
  );

  it('never maps a source subject to an account the import did not make from it', async () => {
    const { store, holders, imported } = realm();
    // Registered here by anyone, before the import.
    holders.set('ada@example.com', 'registered-here');
    // Imported from another source subject.
    holders.set('bob@example.com', 'imported-before');
    imported.set('imported-before', { sourceSubject: 'src-9', identityProved: true });
    // Imported from a record that named no subject.
    holders.set('cem@example.com', 'imported-unnamed');
    imported.set('imported-unnamed', { sourceSubject: null, identityProved: true });

    const { entries } = await run(store, [
      record('ada@example.com', { source_subject: 'src-1' }),
      record('bob@example.com', { source_subject: 'src-2' }),
      record('cem@example.com', { source_subject: 'src-3' }),
    ]);
    for (const entry of entries) {
      expect(entry).toMatchObject({ status: 'skipped', reason: 'address_exists' });
      expect(entry).not.toHaveProperty('sub');
    }
  });

  it('makes no second account of a source subject whose account changed its address or is gone', async () => {
    const { store, imported, batches } = realm();
    imported.set('imported-before', { sourceSubject: 'src-1', identityProved: true });
    const { entries } = await run(store, [record('ada@example.com', { source_subject: 'src-1' })]);

    expect(entries).toEqual([
      {
        line: 1,
        status: 'skipped',
        reason: 'source_subject_exists',
        source_subject: 'src-1',
        email: 'ada@example.com',
      },
    ]);
    expect(batches).toEqual([]);
  });

  it('skips a record whose address was registered while the run went on', async () => {
    const { store } = realm({ taken: ['ada@example.com'] });
    const { entries } = await run(store, [
      record('ada@example.com', { source_subject: 'src-1' }),
      record('bob@example.com', { source_subject: 'src-2' }),
    ]);
    expect(entries).toEqual([
      expect.objectContaining({ line: 1, status: 'skipped', reason: 'address_exists' }),
      expect.objectContaining({ line: 2, status: 'imported', sub: 'sub-of-bob@example.com' }),
    ]);
  });

  it('takes the first record of an address or a source subject the file names twice', async () => {
    const { store, batches } = realm();
    const { entries } = await run(
      store,
      [
        // Refused, so it takes neither its address nor its subject.
        record('ada@example.com', { source_subject: 'src-1', password_hash: BCRYPT }),
        record('Ada@example.com', { source_subject: 'src-1' }),
        record('ada@example.com', { source_subject: 'src-2' }),
        record('bob@example.com', { source_subject: 'src-1' }),
      ],
      // Also across batches.
      { batchSize: 1 }
    );
    expect(entries.map((entry) => ('reason' in entry ? entry.reason : entry.status))).toEqual([
      'unsupported_hash',
      'imported',
      'duplicate_address',
      'duplicate_source_subject',
    ]);
    expect(batches.flat()).toHaveLength(1);
  });

  it('writes nothing in a dry run, and reports what a run would do', async () => {
    const { store, holders, batches } = realm();
    holders.set('bob@example.com', 'registered-here');
    const { entries, counts } = await run(
      store,
      [
        record('ada@example.com', { source_subject: 'src-1' }),
        record('bob@example.com'),
        record('cem@example.com', { password_hash: BCRYPT }),
      ],
      { dryRun: true }
    );
    expect(batches).toEqual([]);
    expect(entries.map(({ status }) => status)).toEqual(['would_import', 'skipped', 'refused']);
    expect(entries[0]).toEqual({ line: 1, status: 'would_import', source_subject: 'src-1' });
    expect(counts).toMatchObject({ imported: 0, would_import: 1 });
  });

  it('writes one batch at a time, and reports each only after its write', async () => {
    const { store, batches } = realm();
    const seen: [written: number, reported: number[]][] = [];
    await run(
      store,
      ['a', 'b', '', 'c', 'd', 'e'].map((name) =>
        name === '' ? ' ' : record(`${name}@example.com`)
      ),
      {
        batchSize: 2,
        report: async (entries) => {
          seen.push([batches.length, entries.map(({ line }) => line)]);
        },
      }
    );
    // An empty line is no record, and keeps its number.
    expect(seen).toEqual([
      [1, [1, 2]],
      [2, [4, 5]],
      [3, [6]],
    ]);
  });

  it('reports only the batches written when a later one fails, and says how far it came', async () => {
    const { store } = realm();
    const { create } = store;
    const failing: ImportStore = {
      ...store,
      create: async (accounts) => {
        if (accounts[0]?.email === 'bob@example.com') throw new Error('connection lost');
        return create(accounts);
      },
    };
    const entries: ReportEntry[] = [];
    const progress: number[] = [];
    await expect(
      importUsers({
        lines: [record('ada@example.com'), record('bob@example.com'), record('cem@example.com')],
        store: failing,
        dryRun: false,
        batchSize: 1,
        report: async (batch) => {
          entries.push(...batch);
        },
        progress: ({ imported }) => progress.push(imported),
      })
    ).rejects.toThrow('connection lost');
    expect(entries).toEqual([{ line: 1, status: 'imported', sub: 'sub-of-ada@example.com' }]);
    expect(progress).toEqual([1]);
  });
});
