/**
 * Real-Postgres integration tests for approval requests (issue #512, ADR-019
 * Decision 7).
 *
 * Every move of an approval takes its row lock, then is one conditional
 * `UPDATE … RETURNING`: these tests hold that each move happens only from the
 * state it names, only before the expiry, at most once under concurrent
 * writers, and not at all when the transaction that made it rolls back; and
 * that a move that closes an approval, and the expiry sweep, overwrite its
 * nonce (#901). The purge deletes only closed approvals past its cut-off, and
 * it and the cascade of a realm's deletion run on their indexes (#903). The
 * table's CHECKs are exercised with raw SQL. Who may make each move is the auth
 * server's approval engine, tested there.
 *
 * Requires Docker; self-skips without it, same as the sibling suites.
 */
import { createHash, randomBytes } from 'node:crypto';

import {
  requireDockerOrSkip,
  testPrimaryCredential,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import { sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import type { DbClient } from '../../types';
import type { AdminApprovalEntry } from '../schema/admin-approvals';
import {
  type AdminApprovalsRepository,
  createAdminApprovalsRepository,
  type NewAdminApproval,
} from './admin-approvals.repository';
import { type IntegrationDb, setupIntegrationDb } from './integration-setup';
import {
  createRealmsRepository,
  type RealmsRepository,
} from './realms.repository';
import {
  createUsersRepository,
  type UsersRepository,
} from './users.repository';

/**
 * When most approvals here are filed: far ahead of the database's clock, which
 * a write checks the expiry against too, so only the `now` a test hands over
 * expires one. 2100-01-01.
 */
const NOW = 4_102_444_800_000;
const LIFETIME = 5 * 60_000;

const sha256 = (text: string) => createHash('sha256').update(text).digest();

/** What an approver of the approvals here is shown. */
const DISPLAY = {
  operation: 'keys.rotate',
  title: 'Rotate the signing key signing-1',
  fields: [{ label: 'Retire the old key after', value: '7 days' }],
  reason: null,
};

describe('approval requests (real Postgres)', () => {
  let ctx: IntegrationDb | undefined;
  let dockerUp = false;
  let approvals: AdminApprovalsRepository;
  let realms: RealmsRepository;
  let users: UsersRepository;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    ctx = await setupIntegrationDb();
    approvals = createAdminApprovalsRepository(ctx.database.db);
    realms = createRealmsRepository(ctx.database.db);
    users = createUsersRepository(ctx.database.db);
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

  /** A realm, its requester and a filed approval needing `required` approvals. */
  async function filed(
    required = 1,
    overrides: Partial<NewAdminApproval> = {}
  ) {
    const realm = await realms.create({
      name: `realm-${randomBytes(4).toString('hex')}`,
    });
    const requester = await users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    const approval = await approvals.create({
      realmId: realm.id,
      requesterKind: 'human',
      requesterRealmId: realm.id,
      requesterId: requester.id,
      operationId: 'keys.rotate',
      method: 'POST',
      params: { realmId: realm.id, keyId: 'signing-1' },
      query: {},
      display: DISPLAY,
      opHash: sha256('operation'),
      nonce: randomBytes(32),
      reason: null,
      classification: {
        class: 'security',
        effects: ['key-custody'],
        permissions: ['keys.rotate'],
      },
      approvalsRequired: required,
      createdAt: NOW,
      expiresAt: NOW + LIFETIME,
      ...overrides,
    });
    return { realm, requester, approval };
  }

  const entry = (
    approverId: string,
    approverRealmId: string
  ): AdminApprovalEntry => ({
    approverRealmId,
    approverId,
    credentialId: `credential-${approverId}`,
    factor: 'test',
    approvedAt: NOW + 1_000,
  });

  it('files a pending approval with no approval yet, readable in its realm only', async () => {
    const { realm, approval } = await filed();
    expect(approval).toMatchObject({
      status: 'pending',
      approvals: [],
      usedAt: null,
    });
    expect(approval.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-/);
    expect(await approvals.findById(realm.id, approval.id)).toMatchObject({
      opHash: sha256('operation'),
      method: 'POST',
      params: { realmId: realm.id, keyId: 'signing-1' },
      query: {},
      display: DISPLAY,
    });
    const other = await realms.create({ name: 'other' });
    expect(await approvals.findById(other.id, approval.id)).toBeUndefined();
    expect(await approvals.findById(realm.id, 'not-a-uuid')).toBeUndefined();
  });

  it('becomes approved with its last approval, and takes each approver once', async () => {
    const { realm, requester, approval } = await filed(2);
    const second = await users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );

    const first = await approvals.addApproval(realm.id, approval.id, {
      expectedCount: 0,
      entry: entry(requester.id, realm.id),
      now: NOW + 1_000,
    });
    expect(first).toMatchObject({ status: 'pending' });
    // The same approver again, or a writer that read an older count.
    expect(
      await approvals.addApproval(realm.id, approval.id, {
        expectedCount: 1,
        entry: entry(requester.id, realm.id),
        now: NOW + 1_000,
      })
    ).toBeUndefined();
    expect(
      await approvals.addApproval(realm.id, approval.id, {
        expectedCount: 0,
        entry: entry(second.id, realm.id),
        now: NOW + 1_000,
      })
    ).toBeUndefined();

    const done = await approvals.addApproval(realm.id, approval.id, {
      expectedCount: 1,
      entry: { ...entry(second.id, realm.id), approverCreatedBy: requester.id },
      now: NOW + 1_000,
    });
    expect(done?.status).toBe('approved');
    expect(done?.approvals.map((given) => given.approverId)).toEqual([
      requester.id,
      second.id,
    ]);
    // Who created each approver, as the two-admin rule read it (#521): none named is null.
    expect(done?.approvals.map((given) => given.approverCreatedBy)).toEqual([
      null,
      requester.id,
    ]);
  });

  it('takes no approval, denial or cancellation once expired', async () => {
    const { realm, requester, approval } = await filed();
    const expired = NOW + LIFETIME;
    expect(
      await approvals.addApproval(realm.id, approval.id, {
        expectedCount: 0,
        entry: entry(requester.id, realm.id),
        now: expired,
      })
    ).toBeUndefined();
    expect(
      await approvals.deny(realm.id, approval.id, {
        expectedCount: 0,
        now: expired,
      })
    ).toBeUndefined();
    expect(
      await approvals.cancel(realm.id, approval.id, {
        requesterRealmId: realm.id,
        requesterId: requester.id,
        expected: { status: 'pending', approvalCount: 0 },
        now: expired,
      })
    ).toBeUndefined();
  });

  it('is cancelled only by its requester, from the state the caller saw', async () => {
    const { realm, requester, approval } = await filed();
    const stranger = await users.create(
      { realmId: realm.id },
      testPrimaryCredential()
    );
    const cancel = (requesterId: string, status: 'pending' | 'approved') =>
      approvals.cancel(realm.id, approval.id, {
        requesterRealmId: realm.id,
        requesterId,
        expected: { status, approvalCount: 0 },
        now: NOW + 1_000,
      });

    expect(await cancel(stranger.id, 'pending')).toBeUndefined();
    expect(await cancel(requester.id, 'approved')).toBeUndefined();
    expect((await cancel(requester.id, 'pending'))?.status).toBe('cancelled');
    expect(await cancel(requester.id, 'pending')).toBeUndefined();
  });

  it('denies a pending approval once, and nothing approves it after', async () => {
    const { realm, requester, approval } = await filed();
    expect(
      (
        await approvals.deny(realm.id, approval.id, {
          expectedCount: 0,
          now: NOW + 1_000,
        })
      )?.status
    ).toBe('denied');
    expect(
      await approvals.addApproval(realm.id, approval.id, {
        expectedCount: 0,
        entry: entry(requester.id, realm.id),
        now: NOW + 1_000,
      })
    ).toBeUndefined();
  });

  /** A filed approval with its one approval in. */
  async function approved(overrides: Partial<NewAdminApproval> = {}) {
    const filedApproval = await filed(1, overrides);
    const { realm, requester, approval } = filedApproval;
    await approvals.addApproval(approval.realmId, approval.id, {
      expectedCount: 0,
      entry: entry(requester.id, realm.id),
      now: NOW + 1_000,
    });
    return filedApproval;
  }

  it('is consumed once, for its own request and before it expires', async () => {
    const { realm, approval } = await approved();
    const consume = (opHash: Buffer, now: number) =>
      db().database.db.transaction((tx) =>
        approvals.consume(realm.id, approval.id, { opHash, now }, tx)
      );

    expect(
      await consume(sha256('another operation'), NOW + 2_000)
    ).toBeUndefined();
    expect(await consume(sha256('operation'), NOW + LIFETIME)).toBeUndefined();
    const used = await consume(sha256('operation'), NOW + 2_000);
    expect(used).toMatchObject({ status: 'consumed', usedAt: NOW + 2_000 });
    expect(await consume(sha256('operation'), NOW + 2_000)).toBeUndefined();
  });

  it('is consumed by exactly one of two concurrent transactions', async () => {
    const { realm, approval } = await approved();
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });

    // The first transaction consumes and stays open; the second blocks on the
    // row until the first commits, then finds it consumed.
    const first = db().database.db.transaction(async (tx) => {
      const used = await approvals.consume(
        realm.id,
        approval.id,
        { opHash: sha256('operation'), now: NOW + 2_000 },
        tx
      );
      await held;
      return used;
    });
    await waitFor(async () => (await openTransactionsOnApprovals()) >= 1);
    const second = db().database.db.transaction((tx) =>
      approvals.consume(
        realm.id,
        approval.id,
        { opHash: sha256('operation'), now: NOW + 2_000 },
        tx
      )
    );
    await waitFor(async () => (await lockWaiters()) >= 1);
    release();

    const results = await Promise.all([first, second]);
    expect(results.map((result) => result?.status)).toEqual([
      'consumed',
      undefined,
    ]);
  });

  it('is not consumed once it expired while another transaction held it', async () => {
    // A transaction that consumed it holds its row past the expiry, then
    // rolls back. The consumer that waited on the row sampled its `now`
    // before the wait: the expiry is checked again once it holds the row.
    const filedAt = Date.now();
    const { realm, requester, approval } = await filed(1, {
      createdAt: filedAt - 1_000,
      expiresAt: filedAt + 1_000,
    });
    await approvals.addApproval(realm.id, approval.id, {
      expectedCount: 0,
      entry: entry(requester.id, realm.id),
      now: filedAt,
    });
    let rollBack: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      rollBack = resolve;
    });
    const consume = (tx: Parameters<AdminApprovalsRepository['consume']>[3]) =>
      approvals.consume(
        realm.id,
        approval.id,
        { opHash: sha256('operation'), now: filedAt },
        tx
      );

    const first = db().database.db.transaction(async (tx) => {
      expect(await consume(tx)).toMatchObject({ status: 'consumed' });
      await held;
      throw new Error('the operation failed after the approval expired');
    });
    await waitFor(async () => (await openTransactionsOnApprovals()) >= 1);
    const second = db().database.db.transaction((tx) => consume(tx));
    await waitFor(async () => (await lockWaiters()) >= 1);
    await new Promise((resolve) =>
      setTimeout(resolve, approval.expiresAt - Date.now() + 200)
    );
    rollBack();

    await expect(first).rejects.toThrow('the operation failed');
    expect(await second).toBeUndefined();
    expect((await approvals.findById(realm.id, approval.id))?.status).toBe(
      'approved'
    );
  });

  it('stays approved when the transaction that consumed it rolls back', async () => {
    const { realm, approval } = await approved();
    await expect(
      db().database.db.transaction(async (tx) => {
        await approvals.consume(
          realm.id,
          approval.id,
          { opHash: sha256('operation'), now: NOW + 2_000 },
          tx
        );
        throw new Error('the operation failed after its change');
      })
    ).rejects.toThrow('the operation failed');
    expect((await approvals.findById(realm.id, approval.id))?.status).toBe(
      'approved'
    );
  });

  it('keeps its status consistent with the approvals it holds', async () => {
    const { approval } = await filed();
    const update = (assignment: string) =>
      db().database.pool.query(
        `UPDATE admin_approvals SET ${assignment} WHERE id = $1`,
        [approval.id]
      );
    await expect(update(`status = 'approved'`)).rejects.toMatchObject({
      constraint: 'admin_approvals_status_matches_approvals',
    });
    await expect(
      update(`status = 'consumed', used_at = 1`)
    ).rejects.toMatchObject({
      constraint: 'admin_approvals_status_matches_approvals',
    });
    await expect(
      update(`status = 'cancelled', used_at = 1`)
    ).rejects.toMatchObject({
      constraint: 'admin_approvals_used_exactly_when_consumed',
    });
    await expect(update(`status = 'expired_unused'`)).rejects.toMatchObject({
      constraint: 'admin_approvals_status',
    });
    // An open approval has what its approver is shown; a closed one may not.
    await expect(update(`display = NULL`)).rejects.toMatchObject({
      constraint: 'admin_approvals_open_has_display',
    });
    await expect(update(`display = '[]'`)).rejects.toMatchObject({
      constraint: 'admin_approvals_display_object',
    });
    await expect(update(`params = '[]'`)).rejects.toMatchObject({
      constraint: 'admin_approvals_params_object',
    });
    await expect(update(`query = '"q"'`)).rejects.toMatchObject({
      constraint: 'admin_approvals_query_object',
    });
    await expect(update(`method = ''`)).rejects.toMatchObject({
      constraint: 'admin_approvals_method_not_empty',
    });
    await update(`status = 'expired', display = NULL`);
    await expect(update(`approvals_required = 3`)).rejects.toMatchObject({
      constraint: 'admin_approvals_required_range',
    });
    await expect(update(`expires_at = created_at`)).rejects.toMatchObject({
      constraint: 'admin_approvals_expires_after_created',
    });
    await expect(update(`op_hash = '\\x00'`)).rejects.toMatchObject({
      constraint: 'admin_approvals_op_hash_sha256',
    });
  });

  /** The stored nonce of `id`. */
  async function nonceOf(id: string): Promise<Buffer> {
    const { rows } = await db().database.pool.query<{ nonce: Buffer }>(
      'SELECT nonce FROM admin_approvals WHERE id = $1',
      [id]
    );
    return defined(rows[0]).nonce;
  }

  // Acceptance criterion (#901): a closed approval's nonce is no longer the
  // one its op_hash was computed with.
  it('overwrites the nonce once consumed, cancelled or denied, and keeps it while open', async () => {
    const used = await approved();
    expect(await nonceOf(used.approval.id)).toEqual(used.approval.nonce);
    const consumed = await db().database.db.transaction((tx) =>
      approvals.consume(
        used.realm.id,
        used.approval.id,
        { opHash: sha256('operation'), now: NOW + 2_000 },
        tx
      )
    );
    expect(consumed?.nonce).toHaveLength(32);
    expect(consumed?.nonce.equals(used.approval.nonce)).toBe(false);
    expect(await nonceOf(used.approval.id)).toEqual(consumed?.nonce);
    // The op_hash stays: the audit log binds to it.
    expect(consumed?.opHash).toEqual(sha256('operation'));

    const cancelled = await filed();
    const withdrawn = await approvals.cancel(
      cancelled.realm.id,
      cancelled.approval.id,
      {
        requesterRealmId: cancelled.realm.id,
        requesterId: cancelled.requester.id,
        expected: { status: 'pending', approvalCount: 0 },
        now: NOW + 1_000,
      }
    );
    expect(withdrawn?.nonce.equals(cancelled.approval.nonce)).toBe(false);

    const denied = await filed();
    const declined = await approvals.deny(denied.realm.id, denied.approval.id, {
      expectedCount: 0,
      now: NOW + 1_000,
    });
    expect(declined?.nonce.equals(denied.approval.nonce)).toBe(false);

    // Each overwrite draws its own bytes.
    const nonces = [consumed?.nonce, withdrawn?.nonce, declined?.nonce].map(
      (nonce) => nonce?.toString('hex')
    );
    expect(new Set(nonces).size).toBe(3);
  });

  it('keeps no column that holds a body or a hash of the request without its nonce', async () => {
    const { rows } = await db().database.pool.query<{ column_name: string }>(
      `SELECT column_name FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'admin_approvals' ORDER BY column_name`
    );
    expect(rows.map((row) => row.column_name)).toEqual([
      'approvals',
      'approvals_required',
      'classification',
      'created_at',
      'display',
      'expires_at',
      'id',
      'method',
      'nonce',
      'op_hash',
      'operation_id',
      'params',
      'query',
      'realm_id',
      'reason',
      'requester_id',
      'requester_kind',
      'requester_realm_id',
      'status',
      'used_at',
    ]);
  });

  it('marks the approvals that expired unused, with a new nonce, and nothing else', async () => {
    const lapsedPending = await filed();
    const lapsedApproved = await approved();
    const live = await filed(1, {
      createdAt: NOW + LIFETIME,
      expiresAt: NOW + 2 * LIFETIME,
    });
    const closed = await filed();
    await approvals.deny(closed.realm.id, closed.approval.id, {
      expectedCount: 0,
      now: NOW + 1_000,
    });
    const closedNonce = await nonceOf(closed.approval.id);

    // Before their expiry, nothing.
    expect(await approvals.expireLapsed(NOW + LIFETIME - 1, 100)).toBe(0);
    // At it, the two open ones that expired, across realms.
    expect(await approvals.expireLapsed(NOW + LIFETIME, 100)).toBe(2);
    for (const { realm, approval } of [lapsedPending, lapsedApproved]) {
      const stored = await approvals.findById(realm.id, approval.id);
      expect(stored?.status).toBe('expired');
      expect(stored?.nonce.equals(approval.nonce)).toBe(false);
      expect(stored?.opHash).toEqual(approval.opHash);
    }
    expect(
      await approvals.findById(live.realm.id, live.approval.id)
    ).toMatchObject({
      status: 'pending',
      nonce: live.approval.nonce,
    });
    expect(
      await approvals.findById(closed.realm.id, closed.approval.id)
    ).toMatchObject({
      status: 'denied',
      nonce: closedNonce,
    });
    // Repeated, it marks nothing twice; an expired approval takes no move.
    expect(await approvals.expireLapsed(NOW + LIFETIME, 100)).toBe(0);
    expect(
      await approvals.cancel(
        lapsedPending.realm.id,
        lapsedPending.approval.id,
        {
          requesterRealmId: lapsedPending.realm.id,
          requesterId: lapsedPending.requester.id,
          expected: { status: 'pending', approvalCount: 0 },
          now: NOW + 1_000,
        }
      )
    ).toBeUndefined();
  });

  it('marks at most its limit, the earliest expired first', async () => {
    const first = await filed(1, {
      createdAt: NOW - 2_000,
      expiresAt: NOW - 1_000,
    });
    const second = await filed(1, { createdAt: NOW - 2_000, expiresAt: NOW });
    expect(await approvals.expireLapsed(NOW + LIFETIME, 1)).toBe(1);
    expect(
      (await approvals.findById(first.realm.id, first.approval.id))?.status
    ).toBe('expired');
    expect(
      (await approvals.findById(second.realm.id, second.approval.id))?.status
    ).toBe('pending');
    expect(await approvals.expireLapsed(NOW + LIFETIME, 1)).toBe(1);
    expect(await approvals.expireLapsed(NOW + LIFETIME, 1)).toBe(0);
  });

  it('skips an approval another transaction holds, and marks it once it is free', async () => {
    const { realm, approval } = await approved();
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const holder = db().database.db.transaction(async (tx) => {
      await tx.execute(
        sql`SELECT id FROM admin_approvals WHERE id = ${approval.id} FOR UPDATE`
      );
      await held;
    });
    await waitFor(async () => (await rowLocksOnApprovals()) >= 1);

    expect(await approvals.expireLapsed(NOW + LIFETIME, 100)).toBe(0);
    release();
    await holder;
    expect(await approvals.expireLapsed(NOW + LIFETIME, 100)).toBe(1);
    expect((await approvals.findById(realm.id, approval.id))?.status).toBe(
      'expired'
    );
  });

  it('files an approval pending and empty, whatever else its caller hands over', async () => {
    const { realm, approval } = await approved();
    const stored = await approvals.findById(realm.id, approval.id);
    expect(stored).toMatchObject({ status: 'approved' });
    const again = await approvals.create({
      ...(stored as NonNullable<typeof stored>),
      display: DISPLAY,
      createdAt: NOW + 1_000,
    });
    expect(again.id).not.toBe(approval.id);
    expect(again).toMatchObject({
      status: 'pending',
      approvals: [],
      usedAt: null,
    });
  });

  describe('pageReadable (#1321)', () => {
    /** Who reads, as the admin API's authority stage found them. */
    const reader = (
      realmId: string,
      accountId: string,
      holdsApprove: boolean,
      kind: 'human' | 'service_account' = 'human'
    ) => ({ realmId, accountId, kind, holdsApprove });
    const ids = (rows: readonly { id: string }[]) => rows.map((row) => row.id);
    const page = { limit: 50 };
    const at = { now: NOW + 1_000 };

    it('shows a request to its requester, an account that approved it, and an approver while one is missing', async () => {
      const { realm, requester, approval } = await filed(2);
      const approver = await users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      );
      const reading = (accountId: string, holdsApprove: boolean) =>
        approvals.pageReadable(
          realm.id,
          reader(realm.id, accountId, holdsApprove),
          at,
          page
        );

      expect(ids(await reading(requester.id, false))).toEqual([approval.id]);
      expect(ids(await reading(approver.id, true))).toEqual([approval.id]);
      // No approvals.approve: nothing of another's request.
      expect(await reading(approver.id, false)).toEqual([]);
      // A service account never approves.
      expect(
        await approvals.pageReadable(
          realm.id,
          reader(realm.id, approver.id, true, 'service_account'),
          at,
          page
        )
      ).toEqual([]);
      // Another realm's reader of the same account id.
      const other = await realms.create({ name: 'other' });
      expect(
        await approvals.pageReadable(
          other.id,
          reader(realm.id, requester.id, true),
          at,
          page
        )
      ).toEqual([]);

      // The requester's step-up and the second approval are in: the approver
      // still reads what it approved, and a third admin reads nothing.
      await approvals.addApproval(realm.id, approval.id, {
        expectedCount: 0,
        entry: entry(requester.id, realm.id),
        now: NOW + 1_000,
      });
      await approvals.addApproval(realm.id, approval.id, {
        expectedCount: 1,
        entry: entry(approver.id, realm.id),
        now: NOW + 1_000,
      });
      const third = await users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      );
      expect(ids(await reading(approver.id, false))).toEqual([approval.id]);
      expect(await reading(third.id, true)).toEqual([]);
    });

    it('shows no other admin a request whose requester needs no second approval', async () => {
      const { realm, requester, approval } = await filed(1);
      const approver = await users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      );
      expect(
        await approvals.pageReadable(
          realm.id,
          reader(realm.id, approver.id, true),
          at,
          page
        )
      ).toEqual([]);
      expect(
        ids(
          await approvals.pageReadable(
            realm.id,
            reader(realm.id, requester.id, true),
            at,
            page
          )
        )
      ).toEqual([approval.id]);
    });

    it("shows a service account's request to every approver until it holds its approvals", async () => {
      const realm = await realms.create({ name: 'service' });
      const account = await users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      );
      const approver = await users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      );
      const { approval } = await filed(1, {
        realmId: realm.id,
        requesterKind: 'service_account',
        requesterRealmId: realm.id,
        requesterId: account.id,
        params: { realmId: realm.id, keyId: 'signing-1' },
      });
      const approverReads = () =>
        approvals.pageReadable(
          realm.id,
          reader(realm.id, approver.id, true),
          at,
          page
        );
      expect(ids(await approverReads())).toEqual([approval.id]);
      expect(
        ids(
          await approvals.pageReadable(
            realm.id,
            reader(realm.id, account.id, false, 'service_account'),
            at,
            page
          )
        )
      ).toEqual([approval.id]);
      const third = await users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      );
      await approvals.addApproval(realm.id, approval.id, {
        expectedCount: 0,
        entry: entry(third.id, realm.id),
        now: NOW + 1_000,
      });
      expect(await approverReads()).toEqual([]);
    });

    it("keeps the reader's own requests, the ones awaiting it, and a status as shown", async () => {
      const { realm, requester, approval: theirs } = await filed(2);
      const approver = await users.create(
        { realmId: realm.id },
        testPrimaryCredential()
      );
      const { approval: mine } = await filed(2, {
        realmId: realm.id,
        requesterRealmId: realm.id,
        requesterId: approver.id,
        params: { realmId: realm.id, keyId: 'signing-1' },
        createdAt: NOW + 10,
        expiresAt: NOW + 10 + LIFETIME,
      });
      const { approval: lapsed } = await filed(2, {
        realmId: realm.id,
        requesterRealmId: realm.id,
        requesterId: requester.id,
        params: { realmId: realm.id, keyId: 'signing-1' },
        createdAt: NOW - LIFETIME - 10,
        expiresAt: NOW - 10,
      });
      const approving = reader(realm.id, approver.id, true);
      const list = (
        filter: Partial<Parameters<AdminApprovalsRepository['pageReadable']>[2]>
      ) =>
        approvals.pageReadable(realm.id, approving, { ...at, ...filter }, page);

      // Newest first.
      expect(ids(await list({}))).toEqual([mine.id, theirs.id, lapsed.id]);
      expect(ids(await list({ requestedByReader: true }))).toEqual([mine.id]);
      // Pending and unexpired, not its own.
      expect(ids(await list({ awaitingReader: true }))).toEqual([theirs.id]);
      expect(ids(await list({ status: 'pending' }))).toEqual([
        mine.id,
        theirs.id,
      ]);
      // Stored pending, shown expired.
      expect(ids(await list({ status: 'expired' }))).toEqual([lapsed.id]);
      expect(await list({ status: 'approved' })).toEqual([]);
      // No approvals.approve: nothing awaits it.
      expect(
        await approvals.pageReadable(
          realm.id,
          reader(realm.id, approver.id, false),
          { ...at, awaitingReader: true },
          page
        )
      ).toEqual([]);
    });

    it('pages by keyset, newest first, rows of one time by id', async () => {
      const { realm, requester, approval: first } = await filed(1);
      const more = [];
      for (const createdAt of [NOW, NOW, NOW + 5]) {
        more.push(
          (
            await filed(1, {
              realmId: realm.id,
              requesterRealmId: realm.id,
              requesterId: requester.id,
              params: { realmId: realm.id, keyId: 'signing-1' },
              createdAt,
              expiresAt: createdAt + LIFETIME,
            })
          ).approval
        );
      }
      const order = [...more, first]
        .sort((a, b) => b.createdAt - a.createdAt || (a.id < b.id ? 1 : -1))
        .map((row) => row.id);
      const owner = reader(realm.id, requester.id, false);
      const seen: string[] = [];
      let after: { at: number; id: string } | undefined;
      for (;;) {
        const rows = await approvals.pageReadable(realm.id, owner, at, {
          limit: 2,
          ...(after === undefined ? {} : { after }),
        });
        seen.push(...ids(rows));
        const last = rows.at(-1);
        if (rows.length < 2 || last === undefined) break;
        after = { at: last.createdAt, id: last.id };
      }
      expect(seen).toEqual(order);
    });
  });

  describe('the purge (#903)', () => {
    const DAY = 24 * 60 * 60_000;

    it('deletes every closed approval that expired before the cut-off, and no open one', async () => {
      const denied = await filed();
      await approvals.deny(denied.realm.id, denied.approval.id, {
        expectedCount: 0,
        now: NOW + 1_000,
      });
      const cancelled = await filed();
      await approvals.cancel(cancelled.realm.id, cancelled.approval.id, {
        requesterRealmId: cancelled.realm.id,
        requesterId: cancelled.requester.id,
        expected: { status: 'pending', approvalCount: 0 },
        now: NOW + 1_000,
      });
      const consumed = await approved();
      await db().database.db.transaction((tx) =>
        approvals.consume(
          consumed.realm.id,
          consumed.approval.id,
          { opHash: sha256('operation'), now: NOW + 2_000 },
          tx
        )
      );
      const expired = await filed();
      expect(await approvals.expireLapsed(NOW + LIFETIME, 100)).toBe(1);
      // Filed after the sweep, so still stored open, and long past the expiry.
      const pending = await filed();
      const approvedUnused = await approved();
      const newer = await filed(1, {
        createdAt: NOW + DAY,
        expiresAt: NOW + DAY + LIFETIME,
      });
      await approvals.deny(newer.realm.id, newer.approval.id, {
        expectedCount: 0,
        now: NOW + DAY + 1_000,
      });
      const statusOf = async ({
        realm,
        approval,
      }: Awaited<ReturnType<typeof filed>>) =>
        (await approvals.findById(realm.id, approval.id))?.status;

      // At the cut-off itself, nothing: the row expired at it, not before it.
      expect(await approvals.deleteClosed(NOW + LIFETIME, 100)).toBe(0);
      expect(await approvals.deleteClosed(NOW + LIFETIME + 1, 100)).toBe(4);
      for (const closed of [denied, cancelled, consumed, expired]) {
        expect(await statusOf(closed)).toBeUndefined();
      }
      expect(await statusOf(pending)).toBe('pending');
      expect(await statusOf(approvedUnused)).toBe('approved');
      expect(await statusOf(newer)).toBe('denied');

      // Repeated, it deletes nothing; once the sweep closed the open ones, it
      // deletes them too.
      expect(await approvals.deleteClosed(NOW + LIFETIME + 1, 100)).toBe(0);
      expect(await approvals.expireLapsed(NOW + LIFETIME, 100)).toBe(2);
      expect(await approvals.deleteClosed(NOW + LIFETIME + 1, 100)).toBe(2);
      expect(await statusOf(newer)).toBe('denied');
    });

    it('deletes at most its limit, the earliest expired first', async () => {
      const first = await filed(1, {
        createdAt: NOW - 3_000,
        expiresAt: NOW - 2_000,
      });
      const second = await filed(1, {
        createdAt: NOW - 3_000,
        expiresAt: NOW - 1_000,
      });
      expect(await approvals.expireLapsed(NOW, 100)).toBe(2);

      expect(await approvals.deleteClosed(NOW, 1)).toBe(1);
      expect(
        await approvals.findById(first.realm.id, first.approval.id)
      ).toBeUndefined();
      expect(
        await approvals.findById(second.realm.id, second.approval.id)
      ).toBeDefined();
      expect(await approvals.deleteClosed(NOW, 1)).toBe(1);
      expect(await approvals.deleteClosed(NOW, 1)).toBe(0);
    });

    it('skips an approval another transaction holds, and deletes it once it is free', async () => {
      const { approval } = await filed();
      await approvals.expireLapsed(NOW + LIFETIME, 100);
      let release: () => void = () => undefined;
      const held = new Promise<void>((resolve) => {
        release = resolve;
      });
      const holder = db().database.db.transaction(async (tx) => {
        await tx.execute(
          sql`SELECT id FROM admin_approvals WHERE id = ${approval.id} FOR UPDATE`
        );
        await held;
      });
      await waitFor(async () => (await rowLocksOnApprovals()) >= 1);

      expect(await approvals.deleteClosed(NOW + LIFETIME + 1, 100)).toBe(0);
      release();
      await holder;
      expect(await approvals.deleteClosed(NOW + LIFETIME + 1, 100)).toBe(1);
    });
  });

  // Acceptance criterion (#903): the plans Postgres made, on a table large
  // enough that it prefers an index wherever there is one.
  describe('the indexes a row is removed by (#903)', () => {
    /** Every scan of a plan, depth first: its node type, its table and its index. */
    function scansOf(plan: Record<string, unknown>): {
      node: string;
      relation: string | undefined;
      index: string | undefined;
    }[] {
      const children =
        (plan['Plans'] as Record<string, unknown>[] | undefined) ?? [];
      const node = plan['Node Type'] as string;
      const own = /Scan$/.test(node)
        ? [
            {
              node,
              relation: plan['Relation Name'] as string | undefined,
              index: plan['Index Name'] as string | undefined,
            },
          ]
        : [];
      return [...own, ...children.flatMap(scansOf)];
    }

    /**
     * 200 realms of one account each, and 30 approvals filed by each account
     * against one other realm: 27 closed, 3 pending. Each approval expires a
     * minute after the one filed before it.
     */
    async function seedApprovals(): Promise<void> {
      const { pool } = db().database;
      const target = await realms.create({ name: 'target' });
      await pool.query(
        `INSERT INTO realms (name) SELECT 'requesters-' || g FROM generate_series(1, 200) g`
      );
      await pool.query(
        `INSERT INTO users (realm_id) SELECT id FROM realms WHERE name LIKE 'requesters-%'`
      );
      await pool.query(
        `INSERT INTO admin_approvals
           (realm_id, requester_kind, requester_realm_id, requester_id, operation_id, method,
            params, query, display, op_hash, nonce, classification, approvals_required, status,
            created_at, expires_at)
         SELECT $1, 'service_account', u.realm_id, u.id, 'keys.rotate', 'POST', '{}', '{}',
                '{"operation":"keys.rotate","title":"Rotate a key","fields":[],"reason":null}',
                sha256('operation'), sha256('nonce'), '{}', 1,
                CASE WHEN g <= 27 THEN 'cancelled' ELSE 'pending' END,
                $2::bigint + n * 60000, $2::bigint + n * 60000 + $3::bigint
           FROM (SELECT u.id, u.realm_id, g, row_number() OVER (ORDER BY g, u.id) AS n
                   FROM users u CROSS JOIN generate_series(1, 30) g) u`,
        [target.id, NOW, LIFETIME]
      );
      await pool.query(
        'ANALYZE realms; ANALYZE users; ANALYZE admin_approvals'
      );
    }

    it('the purge reads the closed approvals past the cut-off through idx_admin_approvals_closed_expiry', async () => {
      await seedApprovals();
      const { pool } = db().database;
      // The repository's own statement, through a client that records it.
      const captured: { text: string; values: unknown[] }[] = [];
      const recording = {
        query: (
          config: { text: string; values?: unknown[] },
          values?: unknown[]
        ) => {
          captured.push({
            text: config.text,
            values: config.values ?? values ?? [],
          });
          return pool.query(config, values);
        },
      };
      const recorded = createAdminApprovalsRepository(
        drizzle(recording as unknown as Pool) as unknown as DbClient
      );
      // The first 24 of the 6000 expired before it, and all of them are closed.
      expect(
        await recorded.deleteClosed(NOW + LIFETIME + 25 * 60_000, 100)
      ).toBe(24);
      expect(captured).toHaveLength(1);

      const { rows } = await pool.query(
        `EXPLAIN (FORMAT JSON) ${defined(captured[0]).text}`,
        defined(captured[0]).values
      );
      const scans = scansOf(
        rows[0]['QUERY PLAN'][0].Plan as Record<string, unknown>
      );

      expect(scans.map((scan) => scan.index)).toContain(
        'idx_admin_approvals_closed_expiry'
      );
      expect(
        scans.filter(
          (scan) =>
            scan.node === 'Seq Scan' && scan.relation === 'admin_approvals'
        )
      ).toEqual([]);
    });

    it('deleting a realm finds the approvals its accounts filed through idx_admin_approvals_requester_realm', async () => {
      await seedApprovals();
      const { rows } = await db().database.pool.query<{ id: string }>(
        `SELECT id FROM realms WHERE name = 'requesters-1'`
      );
      // EXPLAIN shows a foreign key's cascade as a trigger, without its plan;
      // auto_explain sends the plan of every statement the DELETE runs.
      const client = await db().database.pool.connect();
      const plans: { 'Query Text': string; Plan: Record<string, unknown> }[] =
        [];
      const onNotice = (notice: { message?: string }) => {
        const message = notice.message ?? '';
        if (/^duration: .* plan:/.test(message)) {
          plans.push(JSON.parse(message.slice(message.indexOf('{'))));
        }
      };
      client.on('notice', onNotice);
      try {
        await client.query(`LOAD 'auto_explain'`);
        await client.query(`BEGIN`);
        await client.query(
          `SET LOCAL auto_explain.log_min_duration = 0;
           SET LOCAL auto_explain.log_nested_statements = on;
           SET LOCAL auto_explain.log_format = 'json';
           SET LOCAL auto_explain.log_level = 'notice'`
        );
        await client.query('DELETE FROM realms WHERE id = $1', [
          defined(rows[0]).id,
        ]);
        await client.query('COMMIT');
      } finally {
        client.off('notice', onNotice);
        // Closed, not returned to the pool: the module stays loaded in it.
        client.release(true);
      }

      const cascades = plans.filter(
        (plan) =>
          /^DELETE FROM ONLY "public"\."admin_approvals"/.test(
            plan['Query Text']
          ) && plan['Query Text'].includes('"requester_realm_id"')
      );
      expect(cascades).toHaveLength(1);
      expect(
        scansOf(defined(cascades[0]).Plan).map((scan) => scan.index)
      ).toContain('idx_admin_approvals_requester_realm');
      expect(
        scansOf(defined(cascades[0]).Plan).map((scan) => scan.node)
      ).not.toContain('Seq Scan');
      const left = await db().database.pool.query(
        'SELECT 1 FROM admin_approvals WHERE requester_realm_id = $1',
        [defined(rows[0]).id]
      );
      expect(left.rows).toEqual([]);
    });
  });

  describe("lockOpen, before the realm's deletion (#1836)", () => {
    const signal = () => {
      let give: () => void = () => undefined;
      const given = new Promise<void>((resolve) => {
        give = resolve;
      });
      return { give, given };
    };
    const consume = (
      realmId: string,
      id: string,
      tx: Parameters<AdminApprovalsRepository['consume']>[3]
    ) =>
      approvals.consume(
        realmId,
        id,
        { opHash: sha256('operation'), now: NOW + 2_000 },
        tx
      );
    /** Another approval of the realm, filed by the same requester and given. */
    async function another({
      realm,
      requester,
    }: Awaited<ReturnType<typeof approved>>) {
      const { approval } = await approved({
        realmId: realm.id,
        requesterRealmId: realm.id,
        requesterId: requester.id,
      });
      return approval;
    }

    it('waits for the operation that consumed one, and lets it have the others meanwhile', async () => {
      const first = await approved();
      const { realm, requester, approval } = first;
      const other = await another(first);
      const operation = signal();

      // As the deletion of the requester does: it holds its own approval, then
      // deletes the others the requester filed.
      const running = db().database.db.transaction(async (tx) => {
        expect(await consume(realm.id, approval.id, tx)).toBeDefined();
        await operation.given;
        await tx.execute(
          sql`delete from admin_approvals where requester_id = ${requester.id} and id <> ${approval.id}`
        );
      });
      await waitFor(async () => (await openTransactionsOnApprovals()) >= 1);
      let deleted = false;
      const deletion = db().database.db.transaction(async (tx) => {
        await approvals.lockOpen(realm.id, tx);
        deleted = true;
      });
      await waitFor(async () => (await lockWaiters()) >= 1);
      expect(deleted).toBe(false);
      operation.give();

      await Promise.all([running, deletion]);
      expect(deleted).toBe(true);
      expect((await approvals.findById(realm.id, approval.id))?.status).toBe(
        'consumed'
      );
      expect(await approvals.findById(realm.id, other.id)).toBeUndefined();
    });

    it('keeps every open approval of the realm from being used until its transaction ends, and no other', async () => {
      const first = await approved();
      const { realm, approval } = first;
      const other = await another(first);
      const elsewhere = await approved();
      const locked = signal();
      const deletion = signal();

      const deleting = db().database.db.transaction(async (tx) => {
        await approvals.lockOpen(realm.id, tx);
        locked.give();
        await deletion.given;
        await tx.execute(sql`delete from realms where id = ${realm.id}`);
      });
      await locked.given;
      const uses = [approval, other].map(({ id }) =>
        db().database.db.transaction((tx) => consume(realm.id, id, tx))
      );
      await waitFor(async () => (await lockWaiters()) >= 2);
      // Another realm's approval is used meanwhile.
      expect(
        await db().database.db.transaction((tx) =>
          consume(elsewhere.realm.id, elsewhere.approval.id, tx)
        )
      ).toMatchObject({ status: 'consumed' });
      deletion.give();

      await deleting;
      expect(await Promise.all(uses)).toEqual([undefined, undefined]);
    });

    it('leaves a closed approval alone, and an id that is no realm', async () => {
      const { realm, approval } = await approved();
      await db().database.db.transaction((tx) =>
        consume(realm.id, approval.id, tx)
      );
      await db().database.db.transaction(async (tx) => {
        await approvals.lockOpen(realm.id, tx);
        await approvals.lockOpen('not-a-uuid', tx);
        const free = await db().database.pool.query(
          'SELECT 1 FROM admin_approvals WHERE id = $1 FOR UPDATE NOWAIT',
          [approval.id]
        );
        expect(free.rows).toHaveLength(1);
      });
    });
  });

  it('goes with its realm', async () => {
    const { realm, approval } = await filed();
    await db().database.pool.query('DELETE FROM realms WHERE id = $1', [
      realm.id,
    ]);
    expect(await approvals.findById(realm.id, approval.id)).toBeUndefined();
  });

  /**
   * Backends of this database inside a transaction that touched
   * admin_approvals. `l.database` keeps out the server's other databases:
   * copied from one template, their tables have the same OIDs.
   */
  async function openTransactionsOnApprovals(): Promise<number> {
    const { rows } = await db().database.pool.query<{ count: string }>(
      `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
        WHERE c.relname = 'admin_approvals' AND l.mode = 'RowExclusiveLock' AND l.granted
          AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())`
    );
    return Number(defined(rows[0]).count);
  }

  /** Backends of this database holding a row lock (`FOR UPDATE`) on admin_approvals. */
  async function rowLocksOnApprovals(): Promise<number> {
    const { rows } = await db().database.pool.query<{ count: string }>(
      `SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation
        WHERE c.relname = 'admin_approvals' AND l.mode = 'RowShareLock' AND l.granted
          AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())`
    );
    return Number(defined(rows[0]).count);
  }

  /** Backends of this database waiting on a lock. */
  async function lockWaiters(): Promise<number> {
    const { rows } = await db().database.pool.query<{ count: string }>(
      `SELECT count(*) FROM pg_stat_activity
        WHERE datname = current_database() AND wait_event_type = 'Lock'`
    );
    return Number(defined(rows[0]).count);
  }
});

/** Poll `condition` until it holds, for up to 10 s. */
async function waitFor(condition: () => Promise<boolean>): Promise<void> {
  const deadline = Date.now() + 10_000;
  while (!(await condition())) {
    if (Date.now() > deadline) throw new Error('the condition never held');
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}
