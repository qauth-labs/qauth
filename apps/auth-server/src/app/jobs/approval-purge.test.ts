import { ADMIN_EVENT_RETENTION_MIN_DAYS } from '@qauth-labs/shared-validation';
import type { FastifyBaseLogger } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  APPROVAL_PURGE_BATCH,
  APPROVAL_PURGE_INTERVAL_MS,
  APPROVAL_PURGE_JOB_NAME,
  APPROVAL_RETENTION_DAYS,
  type ApprovalPurgeRepositories,
  createApprovalPurgeJob,
} from './approval-purge';

const NOW = 1_800_000_000_000;
const DAY = 24 * 60 * 60_000;

/** The repository, deleting `batches[i]` approvals on its i-th call. */
function repositories(...batches: number[]) {
  const deleteClosed =
    vi.fn<(expiredBefore: number, limit: number) => Promise<number>>();
  for (const deleted of batches) deleteClosed.mockResolvedValueOnce(deleted);
  deleteClosed.mockResolvedValue(0);
  return { adminApprovals: { deleteClosed } };
}

function context(signal = new AbortController().signal) {
  const log = { info: vi.fn() };
  return {
    signal,
    now: () => NOW,
    log: log as unknown as FastifyBaseLogger,
    info: log.info,
  };
}

const job = (repos: ReturnType<typeof repositories>) =>
  createApprovalPurgeJob(repos as unknown as ApprovalPurgeRepositories);

// Which rows go is proved against Postgres: the repository's in
// `admin-approvals.integration.test.ts`, the job's in
// `jobs.integration.test.ts`. This pins the job around them.
describe('approval-purge (#903)', () => {
  it('runs hourly on the admin role, keeping 90 days, no fewer than an admin event is kept', () => {
    const defined = job(repositories());

    expect(defined.name).toBe(APPROVAL_PURGE_JOB_NAME);
    expect(defined.role).toBe('admin');
    expect(defined.intervalMs).toBe(APPROVAL_PURGE_INTERVAL_MS);
    expect(APPROVAL_PURGE_INTERVAL_MS).toBe(60 * 60_000);
    expect(APPROVAL_RETENTION_DAYS).toBe(90);
    expect(APPROVAL_RETENTION_DAYS).toBeGreaterThanOrEqual(
      ADMIN_EVENT_RETENTION_MIN_DAYS
    );
  });

  it('deletes what expired more than the retention ago, batch after batch until one comes back short', async () => {
    const repos = repositories(APPROVAL_PURGE_BATCH, APPROVAL_PURGE_BATCH, 3);
    const ctx = context();

    await job(repos).run(ctx);

    expect(repos.adminApprovals.deleteClosed).toHaveBeenCalledTimes(3);
    for (const call of repos.adminApprovals.deleteClosed.mock.calls) {
      expect(call).toEqual([NOW - 90 * DAY, APPROVAL_PURGE_BATCH]);
    }
    expect(ctx.info).toHaveBeenCalledWith(
      { deleted: 2 * APPROVAL_PURGE_BATCH + 3 },
      'old approvals purged'
    );
  });

  it('deletes nothing once its signal is aborted', async () => {
    const repos = repositories();
    const controller = new AbortController();
    controller.abort(new Error('shutdown'));

    await expect(job(repos).run(context(controller.signal))).rejects.toThrow(
      'shutdown'
    );

    expect(repos.adminApprovals.deleteClosed).not.toHaveBeenCalled();
  });

  it('stops between batches when its signal aborts', async () => {
    const controller = new AbortController();
    const repos = repositories();
    repos.adminApprovals.deleteClosed.mockImplementationOnce(async () => {
      controller.abort(new Error('shutdown'));
      return APPROVAL_PURGE_BATCH;
    });

    await expect(job(repos).run(context(controller.signal))).rejects.toThrow(
      'shutdown'
    );

    expect(repos.adminApprovals.deleteClosed).toHaveBeenCalledTimes(1);
  });
});
