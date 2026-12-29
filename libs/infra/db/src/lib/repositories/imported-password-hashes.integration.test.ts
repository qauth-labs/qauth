/**
 * Real-DB integration tests of the imported password hashes (#1342): the
 * compare-and-swap that replaces one, the walk `--retire-imported-hashes`
 * makes, and the function the admin role reads their formats through
 * (migration 0122).
 *
 * Exercises what a recording client cannot: two writers of one row at once,
 * the merge over `credential_data`, and the patterns as PostgreSQL reads them.
 *
 * Requires Docker; self-skips without it and fails on CI
 * (`requireDockerOrSkip`).
 */
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import type { UserCredentialsRepository } from '../../types';
import { realms, users } from '../schema';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import { createUserCredentialsRepository } from './user-credentials.repository';

const SEEDED_AT = 1_700_000_000_000;
const IMPORTED = {
  'pbkdf2-sha1': '$pbkdf2-sha1$i=20000$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA',
  'pbkdf2-sha256': '$pbkdf2-sha256$i=27500$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA',
  'pbkdf2-sha512':
    '$pbkdf2-sha512$i=210000,pad=14$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA',
} as const;
const ARGON2ID =
  '$argon2id$v=19$m=7168,t=5,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA';
const replacementOf = (hash: string) => ({
  password_hash: hash,
  password_normalization: 'nfc',
});

describe('imported password hashes (real Postgres, #1342)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let credentials: UserCredentialsRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    credentials = createUserCredentialsRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (testCtx) => {
    if (!dockerUp || !ctx) {
      testCtx.skip();
      return;
    }
    await ctx.reset();
  });

  function db() {
    if (!ctx) throw new Error('integration db not initialised');
    return ctx.database.db;
  }

  async function seedRealm(name: string): Promise<string> {
    const [realm] = await db()
      .insert(realms)
      .values({ name })
      .returning({ id: realms.id });
    assert.isDefined(realm);
    return realm.id;
  }

  /** An account of the realm whose password is stored as `hash`, as an import stores one. */
  async function seedAccount(realmId: string, address: string, hash: string) {
    const [user] = await db()
      .insert(users)
      .values({ realmId })
      .returning({ id: users.id });
    assert.isDefined(user);
    const credential = await credentials.create({
      userId: user.id,
      realmId,
      providerType: 'password',
      externalSub: address,
      credentialData: {
        password_hash: hash,
        email_verified: false,
        future_sibling: 'stays',
      },
      disabledAt: SEEDED_AT,
      createdAt: SEEDED_AT,
      updatedAt: SEEDED_AT,
    });
    return { userId: user.id, credentialId: credential.id };
  }

  it('replaces the hash and its marker, and nothing else of the credential', async () => {
    const realmId = await seedRealm('replace');
    const account = await seedAccount(
      realmId,
      'ada@example.com',
      IMPORTED['pbkdf2-sha256']
    );

    await expect(
      credentials.replacePasswordHash(
        realmId,
        account.userId,
        IMPORTED['pbkdf2-sha256'],
        replacementOf('$argon2id$new')
      )
    ).resolves.toBe(true);

    const stored = await credentials.findById(realmId, account.credentialId);
    expect(stored?.credentialData).toEqual({
      password_hash: '$argon2id$new',
      password_normalization: 'nfc',
      email_verified: false,
      future_sibling: 'stays',
    });
    expect(stored?.disabledAt).toBe(SEEDED_AT);
    expect(stored?.updatedAt).toBeGreaterThan(SEEDED_AT);
  });

  it('lets one of two writers that expect the same hash replace it', async () => {
    const realmId = await seedRealm('race');
    const account = await seedAccount(
      realmId,
      'ada@example.com',
      IMPORTED['pbkdf2-sha1']
    );

    const outcomes = await Promise.all(
      ['$argon2id$first', '$argon2id$second'].map((hash) =>
        db().transaction((tx) =>
          credentials.replacePasswordHash(
            realmId,
            account.userId,
            IMPORTED['pbkdf2-sha1'],
            replacementOf(hash),
            tx
          )
        )
      )
    );

    expect([...outcomes].sort()).toEqual([false, true]);
    const stored = await credentials.findById(realmId, account.credentialId);
    expect(stored?.credentialData).toMatchObject({
      password_hash: outcomes[0] ? '$argon2id$first' : '$argon2id$second',
    });
  });

  it('writes nothing over another hash, another account’s or another realm’s', async () => {
    const realmId = await seedRealm('scope');
    const otherRealm = await seedRealm('scope-other');
    const hash = IMPORTED['pbkdf2-sha256'];
    const account = await seedAccount(realmId, 'ada@example.com', hash);
    const other = await seedAccount(realmId, 'bob@example.com', ARGON2ID);

    const replacement = replacementOf('$argon2id$new');
    for (const [realm, user, expected] of [
      [realmId, account.userId, ARGON2ID],
      [realmId, other.userId, hash],
      [otherRealm, account.userId, hash],
    ] as const) {
      await expect(
        credentials.replacePasswordHash(realm, user, expected, replacement)
      ).resolves.toBe(false);
    }
    const stored = await credentials.findById(realmId, account.credentialId);
    expect(stored?.credentialData).toMatchObject({ password_hash: hash });
  });

  it('walks the realm’s PBKDF2 hashes a page at a time, and no other', async () => {
    const realmId = await seedRealm('walk');
    const ids: string[] = [];
    for (const [format, hash] of Object.entries(IMPORTED)) {
      ids.push(
        (await seedAccount(realmId, `${format}@example.com`, hash)).credentialId
      );
    }
    await seedAccount(realmId, 'argon2id@example.com', ARGON2ID);
    await seedAccount(
      await seedRealm('walk-other'),
      'x@example.com',
      IMPORTED['pbkdf2-sha1']
    );

    const first = await credentials.listImportedPasswordHashes(realmId, {
      limit: 2,
    });
    const rest = await credentials.listImportedPasswordHashes(realmId, {
      after: defined(first[1]).id,
      limit: 2,
    });
    expect([...first, ...rest].map((row) => row.id)).toEqual([...ids].sort());
    expect([...first, ...rest].map((row) => row.passwordHash).sort()).toEqual(
      Object.values(IMPORTED).sort()
    );
  });

  it('names the format of each imported hash, for the realm’s listed accounts', async () => {
    const realmId = await seedRealm('formats');
    const expected = new Map<string, string>();
    const userIds: string[] = [];
    for (const [format, hash] of Object.entries(IMPORTED)) {
      const account = await seedAccount(realmId, `${format}@example.com`, hash);
      expected.set(account.credentialId, format);
      userIds.push(account.userId);
    }
    userIds.push(
      (await seedAccount(realmId, 'argon2id@example.com', ARGON2ID)).userId
    );
    const unlisted = await seedAccount(
      realmId,
      'unlisted@example.com',
      IMPORTED['pbkdf2-sha1']
    );

    const formats = await credentials.findImportedHashFormats(realmId, userIds);
    expect(new Map([...formats].sort())).toEqual(new Map([...expected].sort()));
    expect(formats.has(unlisted.credentialId)).toBe(false);
    await expect(
      credentials.findImportedHashFormats(
        await seedRealm('formats-other'),
        userIds
      )
    ).resolves.toEqual(new Map());
  });
});
