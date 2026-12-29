import { describe, expect, it, vi } from 'vitest';

import { createRepositoryPasswordRehash } from './password-rehash';

/** The rehash of a weaker stored password hash (#1342), over stub repositories. */

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const USER = '0199fa20-5e1a-7000-8000-000000000001';
const CLIENT = 'notes-app';
const WEAK = '$pbkdf2-sha256$i=27500$salt$hash';
const STRONG = '$argon2id$strong';
/** `Zürich` as a Mac types it, `u` and U+0308, and its NFC form. */
const TYPED = 'Zu\u0308rich';
const NFC = 'Z\u00FCrich';

function stubRehash(options: { stored?: string; recordFails?: boolean } = {}) {
  let stored = options.stored ?? WEAK;
  const calls: string[] = [];
  const written: Readonly<Record<string, unknown>>[] = [];
  const recorded: unknown[] = [];
  const rehash = createRepositoryPasswordRehash({
    hasher: {
      needsRehash: (hash) => hash !== STRONG,
      hashPassword: async (password) => {
        calls.push(`hash:${password}`);
        return `argon2id(${password})`;
      },
    },
    formatOf: (hash) =>
      hash.startsWith('$pbkdf2-sha256$') ? 'pbkdf2-sha256' : undefined,
    userCredentials: {
      replacePasswordHash: async (
        realmId,
        userId,
        expected,
        replacement,
        tx
      ) => {
        calls.push(`replace:${realmId}:${userId}:${String(tx)}`);
        if (stored !== expected) return false;
        written.push(replacement);
        stored = String(replacement['password_hash']);
        return true;
      },
    },
    transaction: async (work) => {
      calls.push('begin');
      const result = await work('tx-1');
      calls.push('commit');
      return result;
    },
    recorded: async (input, tx) => {
      calls.push(`record:${String(tx)}`);
      if (options.recordFails === true) throw new Error('event store down');
      recorded.push(input);
    },
  });
  return { rehash, calls, written, recorded };
}

const proved = (hash = WEAK) => ({
  realmId: REALM,
  userId: USER,
  clientId: CLIENT,
  hash,
  presented: TYPED,
});

describe('createRepositoryPasswordRehash (#1342)', () => {
  it('hashes the NFC form outside the transaction, then writes and records it in one', async () => {
    const { rehash, calls, written, recorded } = stubRehash();
    await rehash.passwordProved(proved());
    expect(calls).toEqual([
      `hash:${NFC}`,
      'begin',
      `replace:${REALM}:${USER}:tx-1`,
      'record:tx-1',
      'commit',
    ]);
    // The hash and its marker alone: the address's proof and the set time stay.
    expect(written).toEqual([
      { password_hash: `argon2id(${NFC})`, password_normalization: 'nfc' },
    ]);
    expect(recorded).toEqual([
      {
        realmId: REALM,
        userId: USER,
        clientId: CLIENT,
        previousFormat: 'pbkdf2-sha256',
      },
    ]);
    expect(JSON.stringify(recorded)).not.toMatch(/\$pbkdf2|argon2id\(/);
  });

  it('does nothing for a hash strong enough, not even a hash of its own', async () => {
    const { rehash, calls } = stubRehash({ stored: STRONG });
    await rehash.passwordProved(proved(STRONG));
    expect(calls).toEqual([]);
  });

  it('records nothing when another writer replaced the hash since', async () => {
    const { rehash, written, recorded } = stubRehash({
      stored: '$argon2id$reset-meanwhile',
    });
    await rehash.passwordProved(proved());
    expect(written).toEqual([]);
    expect(recorded).toEqual([]);
  });

  it('replaces the hash once for two sign-ins that verified it', async () => {
    const { rehash, written, recorded } = stubRehash();
    await Promise.all([
      rehash.passwordProved(proved()),
      rehash.passwordProved(proved()),
    ]);
    expect(written).toHaveLength(1);
    expect(recorded).toHaveLength(1);
  });

  it('fails when its record cannot be written, so the transaction keeps the old hash', async () => {
    const { rehash, calls } = stubRehash({ recordFails: true });
    await expect(rehash.passwordProved(proved())).rejects.toThrow(
      'event store down'
    );
    expect(calls).not.toContain('commit');
  });

  it('leaves a hash in no format it can name', async () => {
    const { rehash, calls } = stubRehash({ stored: '$unknown$' });
    await rehash.passwordProved(proved('$unknown$'));
    expect(calls).toEqual([]);
  });

  it('passes an error of the hasher on', async () => {
    const recorded = vi.fn();
    const rehash = createRepositoryPasswordRehash({
      hasher: {
        needsRehash: () => true,
        hashPassword: async () => Promise.reject(new Error('no memory')),
      },
      formatOf: () => 'argon2id',
      userCredentials: { replacePasswordHash: recorded },
      transaction: async (work) => work(undefined),
      recorded,
    });
    await expect(rehash.passwordProved(proved())).rejects.toThrow('no memory');
    expect(recorded).not.toHaveBeenCalled();
  });
});
