import type { FastifyBaseLogger, FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { memoryAccountApprovals } from '../../testing/memory-account-approvals';
import {
  ACCOUNT_APPROVAL_RETENTION_DAYS,
  ACCOUNT_APPROVAL_SWEEP_BATCH,
  ACCOUNT_APPROVAL_SWEEP_INTERVAL_MS,
  ACCOUNT_APPROVAL_SWEEP_JOB_NAME,
  createAccountApprovalSweepJob,
} from './account-approval-sweep';

const NOW = 1_800_000_000_000;
const DAY = 24 * 60 * 60_000;

/** The repository, closing and deleting so many approvals on each call. */
function repositories(expired: number[], deleted: number[] = []) {
  const calls = (counts: number[]) => {
    const call = vi.fn<(before: number, limit: number) => Promise<number>>();
    for (const count of counts) call.mockResolvedValueOnce(count);
    return call.mockResolvedValue(0);
  };
  return {
    accountApprovals: {
      expireLapsed: calls(expired),
      deleteClosed: calls(deleted),
    },
  };
}

function context(signal = new AbortController().signal) {
  const info = vi.fn();
  return {
    signal,
    now: () => NOW,
    log: { info } as unknown as FastifyBaseLogger,
    info,
  };
}

const job = (repos: object) =>
  createAccountApprovalSweepJob(repos as FastifyInstance['repositories']);

// Which rows the statements take is proved against Postgres, in
// `account-approvals.integration.test.ts` of the database library.
describe('account-approval-sweep (#1665)', () => {
  it('runs every minute on the api role, and keeps a closed approval 30 days', () => {
    const defined = job(repositories([]));
    expect(defined.name).toBe(ACCOUNT_APPROVAL_SWEEP_JOB_NAME);
    expect(defined.role).toBe('api');
    expect(defined.intervalMs).toBe(ACCOUNT_APPROVAL_SWEEP_INTERVAL_MS);
    expect(ACCOUNT_APPROVAL_SWEEP_INTERVAL_MS).toBe(60_000);
    expect(ACCOUNT_APPROVAL_RETENTION_DAYS).toBe(30);
  });

  it('closes what expired and deletes what expired long ago, each batch after batch', async () => {
    const repos = repositories(
      [ACCOUNT_APPROVAL_SWEEP_BATCH, 2],
      [ACCOUNT_APPROVAL_SWEEP_BATCH, ACCOUNT_APPROVAL_SWEEP_BATCH, 3]
    );
    const ctx = context();
    await job(repos).run(ctx);
    const { expireLapsed, deleteClosed } = repos.accountApprovals;
    expect(expireLapsed.mock.calls).toEqual(
      Array(2).fill([NOW, ACCOUNT_APPROVAL_SWEEP_BATCH])
    );
    expect(deleteClosed.mock.calls).toEqual(
      Array(3).fill([NOW - 30 * DAY, ACCOUNT_APPROVAL_SWEEP_BATCH])
    );
    expect(ctx.info).toHaveBeenCalledWith(
      {
        expired: ACCOUNT_APPROVAL_SWEEP_BATCH + 2,
        deleted: 2 * ACCOUNT_APPROVAL_SWEEP_BATCH + 3,
      },
      'account approvals swept'
    );
  });

  it('retires the nonce of one that expired unused, and deletes it 30 days later', async () => {
    const accountApprovals = memoryAccountApprovals();
    const nonce = Buffer.alloc(32, 1);
    const { id } = await accountApprovals.create({
      realmId: 'realm',
      userId: 'person',
      operationId: 'account.agents.update',
      display: { title: 'Change an agent', fields: [] },
      opHash: Buffer.alloc(32, 2),
      nonce,
      createdAt: NOW - 300_000,
      expiresAt: NOW,
    });
    await job({ accountApprovals }).run(context());
    const row = accountApprovals.rows.get(id);
    expect(row?.status).toBe('expired');
    expect(row?.nonce.equals(nonce)).toBe(false);
    await job({ accountApprovals }).run({
      ...context(),
      now: () => NOW + 30 * DAY + 1,
    });
    expect(accountApprovals.rows.size).toBe(0);
  });

  it('stops when its signal aborts, before it starts and between two batches', async () => {
    const stopped = new AbortController();
    stopped.abort(new Error('shutdown'));
    const idle = repositories([]);
    await expect(job(idle).run(context(stopped.signal))).rejects.toThrow(
      'shutdown'
    );
    expect(idle.accountApprovals.expireLapsed).not.toHaveBeenCalled();

    const controller = new AbortController();
    const repos = repositories([]);
    repos.accountApprovals.expireLapsed.mockImplementationOnce(async () => {
      controller.abort(new Error('shutdown'));
      return ACCOUNT_APPROVAL_SWEEP_BATCH;
    });
    await expect(job(repos).run(context(controller.signal))).rejects.toThrow(
      'shutdown'
    );
    expect(repos.accountApprovals.expireLapsed).toHaveBeenCalledOnce();
    expect(repos.accountApprovals.deleteClosed).not.toHaveBeenCalled();
  });
});
