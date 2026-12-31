import type { FastifyBaseLogger } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  createSsfPollSetExpiryJob,
  SSF_POLL_SET_EXPIRY_BATCH,
  SSF_POLL_SET_EXPIRY_JOB_NAME,
  type SsfPollSetExpiryRepositories,
} from './ssf-poll-set-expiry';

const NOW = 1_800_000_000_000;

type Expired = Awaited<
  ReturnType<SsfPollSetExpiryRepositories['ssfPollSets']['expire']>
>;

/** A job over a repository that gives up these batches, one a call, then nothing. */
function setup(
  batches: (Expired | Error)[],
  signal = new AbortController().signal
) {
  const expire = vi.fn(async () => {
    const next = batches.shift() ?? [];
    if (next instanceof Error) throw next;
    return next;
  });
  const warn = vi.fn();
  const job = createSsfPollSetExpiryJob({
    ssfPollSets: { expire },
  } as unknown as SsfPollSetExpiryRepositories);
  const run = () =>
    job.run({
      signal,
      now: () => NOW,
      log: { warn } as unknown as FastifyBaseLogger,
    });
  return { job, run, expire, warn };
}

// Which SETs end is one SQL statement, proved against Postgres in
// `ssf-poll-sets.integration.test.ts`. This pins the job around it.
describe('ssf-poll-set-expiry (#1659)', () => {
  it('runs hourly on the api role', () => {
    const { job } = setup([]);
    expect(job.name).toBe(SSF_POLL_SET_EXPIRY_JOB_NAME);
    expect(job.role).toBe('api');
    expect(job.intervalMs).toBe(60 * 60_000);
  });

  it('gives up batch after batch, and says once for each stream how many it lost', async () => {
    const { run, expire, warn } = setup([
      [
        { realmId: 'r1', streamId: 's1', count: 900 },
        { realmId: 'r2', streamId: 's2', count: 100 },
      ],
      [{ realmId: 'r1', streamId: 's1', count: 5 }],
    ]);

    await run();

    expect(expire).toHaveBeenCalledTimes(3);
    expect(expire).toHaveBeenCalledWith(
      'not_acknowledged',
      SSF_POLL_SET_EXPIRY_BATCH,
      NOW
    );
    expect(warn.mock.calls.map(([fields]) => fields)).toEqual([
      { streamId: 's1', realmId: 'r1', deleted: 905 },
      { streamId: 's2', realmId: 'r2', deleted: 100 },
    ]);
  });

  it('logs nothing when nothing ran out', async () => {
    const { run, warn } = setup([]);
    await run();
    expect(warn).not.toHaveBeenCalled();
  });

  it('says what it deleted even when a later batch fails', async () => {
    const { run, warn } = setup([
      [{ realmId: 'r1', streamId: 's1', count: 1 }],
      new Error('no database'),
    ]);
    await expect(run()).rejects.toThrow('no database');
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('deletes nothing once its signal is aborted', async () => {
    const { run, expire } = setup([], AbortSignal.abort(new Error('shutdown')));
    await expect(run()).rejects.toThrow('shutdown');
    expect(expire).not.toHaveBeenCalled();
  });
});
