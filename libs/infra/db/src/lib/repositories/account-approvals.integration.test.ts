/**
 * Real-Postgres integration tests for a person's approvals of their own account
 * operations (#1665, ADR-019 Decision 7): each move happens only from the state it
 * names, only before the expiry, for the person alone, at most once under
 * concurrent writers, and not at all when its transaction rolls back. The page's
 * moves run through the functions of migration 0160, here as the owner;
 * `database-users.integration.test.ts` runs them as the web role. The table's
 * CHECKs are exercised with raw SQL.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  type AccountApprovalsRepository,
  createAccountApprovalsRepository,
  type NewAccountApproval,
} from './account-approvals.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createRealmsRepository,
  type RealmsRepository,
} from './realms.repository';
import { createUserCredentialsRepository } from './user-credentials.repository';
import {
  createUsersRepository,
  type UsersRepository,
} from './users.repository';

/**
 * When the approvals here are filed: far ahead of the database's clock, which a
 * write checks the expiry against too, so only the `now` a test hands over
 * expires one. 2100-01-01.
 */
const NOW = 4_102_444_800_000;
const LIFETIME = 5 * 60_000;
const PASSKEY = 'the-passkey';
const OP_HASH = createHash('sha256').update('the call').digest();
const OTHER_HASH = createHash('sha256').update('another call').digest();

describe('the approvals of account operations (real Postgres, #1665)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let approvals: AccountApprovalsRepository;
  let realms: RealmsRepository;
  let users: UsersRepository;
  let credentials: ReturnType<typeof createUserCredentialsRepository>;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    approvals = createAccountApprovalsRepository(ctx.database.db);
    realms = createRealmsRepository(ctx.database.db);
    users = createUsersRepository(ctx.database.db);
    credentials = createUserCredentialsRepository(ctx.database.db);
  }, 180_000);

  afterAll(async () => {
    await ctx?.teardown();
  });

  beforeEach(async (test) => {
    if (!dockerUp || !ctx) {
      test.skip();
      return;
    }
    await ctx.reset();
  });

  function db(): IntegrationDb {
    if (!ctx) throw new Error('no database');
    return ctx;
  }

  const person = async (realmId: string) =>
    (await users.create({ realmId }, testPrimaryCredential())).id;

  /** Register a passkey to the person, new until `newUntil`. */
  const register = (
    { realmId, userId }: { realmId: string; userId: string },
    externalSub = PASSKEY,
    newUntil: number | null = null
  ) =>
    credentials.create({
      userId,
      realmId,
      providerType: 'webauthn',
      externalSub,
      credentialData: {},
      newUntil,
    });

  /** A person with a passkey, and an approval they filed. */
  async function filed(overrides: Partial<NewAccountApproval> = {}) {
    const realm = await realms.create({
      name: `realm-${randomBytes(4).toString('hex')}`,
    });
    const userId = await person(realm.id);
    await register({ realmId: realm.id, userId });
    const approval = await approvals.create({
      realmId: realm.id,
      userId,
      operationId: 'account.agents.update',
      display: {
        title: 'Rename the agent release-bot',
        fields: [{ label: 'Name', value: 'Deploy bot', before: 'Release bot' }],
      },
      opHash: OP_HASH,
      nonce: randomBytes(32),
      createdAt: NOW,
      expiresAt: NOW + LIFETIME,
      ...overrides,
    });
    return { approval, key: { realmId: realm.id, userId, id: approval.id } };
  }

  const approve = (key: Parameters<AccountApprovalsRepository['approve']>[0]) =>
    approvals.approve(key, { credentialId: PASSKEY, now: NOW + 1_000 });

  const use = (
    key: Parameters<AccountApprovalsRepository['use']>[0],
    change: Partial<{ opHash: Buffer; now: number }> = {}
  ) =>
    db().database.db.transaction((tx) =>
      approvals.use(key, { opHash: OP_HASH, now: NOW + 2_000, ...change }, tx)
    );

  const statusOf = async (
    key: Parameters<AccountApprovalsRepository['findOwned']>[0]
  ) => (await approvals.findOwned(key))?.status;

  it('files a pending approval, which its person alone finds, and the page without its nonce', async () => {
    const { approval, key } = await filed();
    expect(approval).toMatchObject({
      status: 'pending',
      credentialId: null,
      approvedAt: null,
      usedAt: null,
    });
    expect(await approvals.findOwned(key)).toEqual(approval);
    const page = await approvals.findForPage(key);
    expect(page).toEqual({
      id: approval.id,
      realmId: key.realmId,
      userId: key.userId,
      operationId: 'account.agents.update',
      display: approval.display,
      opHash: OP_HASH,
      status: 'pending',
      createdAt: NOW,
      expiresAt: NOW + LIFETIME,
    });

    const other = await person(key.realmId);
    for (const elsewhere of [
      { ...key, userId: other },
      { ...key, realmId: randomUUID() },
      { ...key, id: randomUUID() },
      { ...key, id: 'no id' },
    ]) {
      expect(await approvals.findOwned(elsewhere)).toBeUndefined();
      expect(await approvals.findForPage(elsewhere)).toBeUndefined();
      expect(await approve(elsewhere)).toBeUndefined();
      expect(await approvals.decline(elsewhere, NOW)).toBeUndefined();
      expect(await approvals.withdraw(elsewhere, NOW)).toBeUndefined();
      expect(await use(elsewhere)).toBeUndefined();
    }
    expect(await statusOf(key)).toBe('pending');
  });

  it('is approved once, with a live passkey of the person that is not new', async () => {
    const { key } = await filed();
    const other = await person(key.realmId);
    await register({ ...key, userId: other }, 'passkey-of-another');
    await register(key, 'new-passkey', NOW + 60_000);
    const disabled = await register(key, 'disabled-passkey');
    await db().database.pool.query(
      'UPDATE user_credentials SET disabled_at = $2 WHERE id = $1',
      [disabled.id, NOW]
    );
    for (const credentialId of [
      'unknown-passkey',
      'passkey-of-another',
      'new-passkey',
      'disabled-passkey',
    ])
      expect(
        await approvals.approve(key, { credentialId, now: NOW + 1_000 }),
        credentialId
      ).toBeUndefined();
    expect(await statusOf(key)).toBe('pending');

    expect(await approve(key)).toMatchObject({ status: 'approved' });
    expect(await approvals.findOwned(key)).toMatchObject({
      credentialId: PASSKEY,
      approvedAt: expect.any(Number),
    });
    expect(await approve(key)).toBeUndefined();
    expect(await approvals.decline(key, NOW + 1_000)).toBeUndefined();
  });

  it('takes a passkey once its waiting time is over', async () => {
    const { key } = await filed();
    await register(key, 'new-passkey', NOW + 1_000);
    expect(
      await approvals.approve(key, {
        credentialId: 'new-passkey',
        now: NOW + 1_000,
      })
    ).toMatchObject({ status: 'approved' });
  });

  it('is used once, for the call it was filed for, and only once it is approved', async () => {
    const { approval, key } = await filed();
    expect(await use(key)).toBeUndefined();
    await approve(key);
    expect(await use(key, { opHash: OTHER_HASH })).toBeUndefined();
    expect(await use(key)).toMatchObject({
      status: 'used',
      usedAt: NOW + 2_000,
    });
    expect(await use(key)).toBeUndefined();
    const stored = await approvals.findOwned(key);
    expect(stored?.nonce).toHaveLength(32);
    expect(stored?.nonce).not.toEqual(approval.nonce);
  });

  it('counts for nothing once the passkey that gave it is removed or disabled', async () => {
    const disabled = await filed();
    const removed = await filed();
    for (const { key } of [disabled, removed]) {
      await approve(key);
      // Another passkey of the account does not stand in for it.
      await register(key, 'another-passkey');
    }
    await db().database.pool.query(
      'UPDATE user_credentials SET disabled_at = $3 WHERE user_id = $1 AND external_sub = $2',
      [disabled.key.userId, PASSKEY, NOW]
    );
    await db().database.pool.query(
      'DELETE FROM user_credentials WHERE user_id = $1 AND external_sub = $2',
      [removed.key.userId, PASSKEY]
    );
    for (const { key } of [disabled, removed]) {
      expect(await use(key)).toBeUndefined();
      expect(await statusOf(key)).toBe('approved');
    }
  });

  it('is used by one of two calls at once', async () => {
    const { key } = await filed();
    await approve(key);
    const answers = await Promise.all([use(key), use(key), use(key)]);
    expect(answers.filter((answer) => answer !== undefined)).toHaveLength(1);
    expect(await statusOf(key)).toBe('used');
  });

  it('stays approved when the operation is rolled back', async () => {
    const { approval, key } = await filed();
    await approve(key);
    await expect(
      db().database.db.transaction(async (tx) => {
        expect(
          await approvals.use(key, { opHash: OP_HASH, now: NOW + 2_000 }, tx)
        ).toBeDefined();
        throw new Error('the operation failed');
      })
    ).rejects.toThrow('the operation failed');
    const stored = await approvals.findOwned(key);
    expect(stored?.status).toBe('approved');
    expect(stored?.nonce).toEqual(approval.nonce);
    expect(await use(key)).toMatchObject({ status: 'used' });
  });

  it('counts for nothing from its expiry on', async () => {
    const { key } = await filed();
    const late = NOW + LIFETIME;
    expect(
      await approvals.approve(key, { credentialId: PASSKEY, now: late })
    ).toBeUndefined();
    expect(await approvals.decline(key, late)).toBeUndefined();
    expect(await approvals.withdraw(key, late)).toBeUndefined();
    await approve(key);
    expect(await use(key, { now: late })).toBeUndefined();
    expect(await use(key, { now: late - 1 })).toMatchObject({ status: 'used' });
  });

  it('checks the expiry at the database’s clock too, whatever the caller says', async () => {
    const { key } = await filed({ createdAt: 1_000, expiresAt: 2_000 });
    expect(
      await approvals.approve(key, { credentialId: PASSKEY, now: 1_500 })
    ).toBeUndefined();
    expect(await approvals.decline(key, 1_500)).toBeUndefined();
    expect(await approvals.withdraw(key, 1_500)).toBeUndefined();
    expect(await approvals.expireLapsed(1_500, 10)).toBe(1);
  });

  it('closes for good when it is declined or withdrawn', async () => {
    const declined = await filed();
    expect(await approvals.decline(declined.key, NOW + 1_000)).toMatchObject({
      status: 'declined',
    });
    const pending = await filed();
    const given = await filed();
    await approve(given.key);
    for (const { key } of [pending, given])
      expect(await approvals.withdraw(key, NOW + 1_000)).toMatchObject({
        status: 'withdrawn',
      });
    for (const { approval, key } of [declined, pending, given]) {
      expect(await approve(key)).toBeUndefined();
      expect(await use(key)).toBeUndefined();
      expect(await approvals.withdraw(key, NOW + 1_000)).toBeUndefined();
      expect((await approvals.findOwned(key))?.nonce).not.toEqual(
        approval.nonce
      );
    }
  });

  it('is expired by the sweep with a new nonce each, a batch at a time, and deleted once it is closed', async () => {
    const open = [await filed(), await filed(), await filed()];
    await approve(defined(open[0]).key);
    const used = await filed();
    await approve(used.key);
    await use(used.key);
    expect(await approvals.expireLapsed(NOW + LIFETIME - 1, 10)).toBe(0);
    expect(await approvals.deleteClosed(NOW + LIFETIME, 10)).toBe(0);

    expect(await approvals.expireLapsed(NOW + LIFETIME, 2)).toBe(2);
    // An open one is never deleted, however old.
    expect(await approvals.deleteClosed(NOW + LIFETIME + 1, 1)).toBe(1);
    expect(await approvals.expireLapsed(NOW + LIFETIME, 2)).toBe(1);
    const left = (
      await Promise.all(open.map(({ key }) => approvals.findOwned(key)))
    ).filter((row) => row !== undefined);
    expect(new Set(left.map(({ nonce }) => nonce.toString('hex'))).size).toBe(
      left.length
    );
    for (const row of left) {
      expect(row.status).toBe('expired');
      expect(open.map(({ approval }) => approval.nonce)).not.toContainEqual(
        row.nonce
      );
    }
    expect(await approvals.deleteClosed(NOW + LIFETIME + 1, 10)).toBe(3);
    expect(await statusOf(used.key)).toBeUndefined();
  });

  it('goes with its person and with its realm', async () => {
    const first = await filed();
    await db().database.pool.query('DELETE FROM users WHERE id = $1', [
      first.key.userId,
    ]);
    expect(await statusOf(first.key)).toBeUndefined();
    const second = await filed();
    await db().database.pool.query('DELETE FROM realms WHERE id = $1', [
      second.key.realmId,
    ]);
    expect(await statusOf(second.key)).toBeUndefined();
  });

  it.each([
    [
      'a status no approval has',
      `status = 'cancelled'`,
      'account_approvals_status',
    ],
    [
      'approved with no passkey',
      `status = 'approved'`,
      'account_approvals_passkey_when_approved',
    ],
    [
      'used with no time',
      `status = 'used', credential_id = 'x', approved_at = 1`,
      'account_approvals_used_exactly_when_used',
    ],
    ['a short hash', `op_hash = '\\x00'`, 'account_approvals_op_hash_sha256'],
    ['a short nonce', `nonce = '\\x00'`, 'account_approvals_nonce_length'],
    [
      'an expiry before its filing',
      'expires_at = created_at',
      'account_approvals_expires_after_created',
    ],
    [
      'a text that is no object',
      `display = '[]'`,
      'account_approvals_display_object',
    ],
  ])('the table refuses %s', async (_what, change, constraint) => {
    const { key } = await filed();
    await expect(
      db().database.pool.query(
        `UPDATE account_approvals SET ${change} WHERE id = $1`,
        [key.id]
      )
    ).rejects.toMatchObject({ constraint });
  });
});
