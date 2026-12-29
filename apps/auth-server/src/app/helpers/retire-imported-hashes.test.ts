import { describe, expect, it, vi } from 'vitest';

import {
  createRetirementStore,
  type ImportedHashAccount,
  retireImportedHashes,
  type RetirementServer,
} from './retire-imported-hashes';

/** The end of an import (#1342): what it retires, records and counts, without a database. */

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const OPERATOR = 'import-operator';

const account = (
  index: number,
  format = 'pbkdf2-sha256'
): ImportedHashAccount => ({
  id: `credential-${index}`,
  userId: `user-${index}`,
  passwordHash: `$${format}$i=27500$c2FsdA$aGFzaC0${index}`,
});

/** The walk over `accounts`, in their order. */
const pagesOf = (accounts: readonly ImportedHashAccount[]) =>
  vi.fn(async ({ after, limit }: { after?: string; limit: number }) => {
    const start =
      after === undefined
        ? 0
        : accounts.findIndex(({ id }) => id === after) + 1;
    return accounts.slice(start, start + limit);
  });

describe('retireImportedHashes (#1342)', () => {
  const accounts = [
    account(1),
    account(2, 'pbkdf2-sha512'),
    account(3),
    account(4),
    account(5),
  ];

  it('retires every hash in batches, and counts them by format', async () => {
    const imported = pagesOf(accounts);
    const retire = vi.fn(async (batch: readonly ImportedHashAccount[]) =>
      batch.map(({ passwordHash }) =>
        passwordHash.startsWith('$pbkdf2-sha512$')
          ? ('pbkdf2-sha512' as const)
          : ('pbkdf2-sha256' as const)
      )
    );
    const progress = vi.fn();
    const counts = await retireImportedHashes({
      store: { imported, retire },
      dryRun: false,
      batchSize: 2,
      progress,
    });
    expect(
      retire.mock.calls.map(([batch]) => batch.map(({ id }) => id))
    ).toEqual([
      ['credential-1', 'credential-2'],
      ['credential-3', 'credential-4'],
      ['credential-5'],
    ]);
    expect([...counts]).toEqual([
      ['pbkdf2-sha256', 4],
      ['pbkdf2-sha512', 1],
    ]);
    expect(progress).toHaveBeenCalledTimes(3);
  });

  it('counts only what it retired: a hash a sign-in replaced meanwhile is not one', async () => {
    const counts = await retireImportedHashes({
      store: {
        imported: pagesOf(accounts),
        retire: async () => ['pbkdf2-sha256'],
      },
      dryRun: false,
      batchSize: 5,
    });
    expect([...counts]).toEqual([['pbkdf2-sha256', 1]]);
  });

  it('changes nothing in a dry run, and counts what it would retire', async () => {
    const retire = vi.fn();
    const counts = await retireImportedHashes({
      store: { imported: pagesOf(accounts), retire },
      dryRun: true,
      batchSize: 2,
    });
    expect(retire).not.toHaveBeenCalled();
    expect([...counts]).toEqual([
      ['pbkdf2-sha256', 4],
      ['pbkdf2-sha512', 1],
    ]);
  });

  it('ends at once in a realm that holds none', async () => {
    const retire = vi.fn();
    const counts = await retireImportedHashes({
      store: { imported: pagesOf([]), retire },
      dryRun: false,
    });
    expect(counts.size).toBe(0);
    expect(retire).not.toHaveBeenCalled();
  });
});

describe('createRetirementStore (#1342)', () => {
  function stubServer(replaced: (userId: string) => boolean) {
    const calls: string[] = [];
    const events: unknown[] = [];
    const written: unknown[] = [];
    let made = 0;
    const server = {
      db: {
        transaction: async (
          work: (tx: unknown) => Promise<unknown>,
          options: unknown
        ) => {
          calls.push(`begin:${JSON.stringify(options)}`);
          return work('tx-1');
        },
      },
      passwordHasher: {
        unmatchableHash: () => `$argon2id$random-${(made += 1)}`,
      },
      repositories: {
        userCredentials: {
          replacePasswordHash: async (
            realmId: string,
            userId: string,
            expected: string,
            replacement: unknown,
            tx: unknown
          ) => {
            calls.push(
              `replace:${realmId}:${userId}:${expected}:${String(tx)}`
            );
            written.push(replacement);
            return replaced(userId);
          },
        },
        events: {
          emit: async (tx: unknown, event: { subject: { id: string } }) => {
            calls.push(`emit:${event.subject.id}:${String(tx)}`);
            events.push(event);
          },
        },
      },
    } as unknown as RetirementServer;
    return { server, calls, events, written };
  }

  it('replaces each hash it listed with one of its own, then records them, in one transaction', async () => {
    const { server, calls, events, written } = stubServer(() => true);
    const accounts = [account(1), account(2, 'pbkdf2-sha1')];
    const formats = await createRetirementStore(server, REALM, OPERATOR).retire(
      accounts
    );
    expect(formats).toEqual(['pbkdf2-sha256', 'pbkdf2-sha1']);
    expect(calls).toEqual([
      'begin:{"isolationLevel":"read committed"}',
      `replace:${REALM}:user-1:${accounts[0]?.passwordHash}:tx-1`,
      `replace:${REALM}:user-2:${accounts[1]?.passwordHash}:tx-1`,
      'emit:user-1:tx-1',
      'emit:user-2:tx-1',
    ]);
    // Two accounts never share a hash, or one could tell the other's state.
    expect(written).toEqual([
      { password_hash: '$argon2id$random-1', password_normalization: 'nfc' },
      { password_hash: '$argon2id$random-2', password_normalization: 'nfc' },
    ]);
    expect(events[0]).toEqual({
      type: 'urn:qauth:event:user.imported_password_retired:v1-rc.0',
      realm: REALM,
      actor: { type: 'operator_cli', id: OPERATOR },
      subject: { type: 'user', id: 'user-1' },
      data: { format: 'pbkdf2-sha256' },
    });
  });

  it('records nothing for a hash that was replaced since it was listed', async () => {
    const { server, events } = stubServer((userId) => userId !== 'user-1');
    const formats = await createRetirementStore(server, REALM, OPERATOR).retire(
      [account(1), account(2)]
    );
    expect(formats).toEqual(['pbkdf2-sha256']);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ subject: { id: 'user-2' } });
  });
});
