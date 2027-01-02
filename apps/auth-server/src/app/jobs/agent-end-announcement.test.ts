import type { FastifyBaseLogger, FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  AGENT_END_ANNOUNCEMENT_JOB_NAME,
  createAgentEndAnnouncementJob,
} from './agent-end-announcement';
import { jitterWindowMs } from './job-runner';

const NOW = 1_800_000_000_000;

// How an end is told of is in `helpers/agent-end-announcement.test.ts`. This pins the
// job around it.
describe('agent-end-announcement (#1736)', () => {
  /** A ledger with `waiting` ends, each of which takes `each` ms to tell of. */
  function setup(waiting: number, each = 0) {
    let now = NOW;
    let left = waiting;
    const listUnannounced = vi.fn(async ({ limit }: { limit: number }) =>
      Array.from({ length: Math.min(left, limit) }, (_, n) => ({
        id: `end-${n}`,
        endedAt: NOW,
      }))
    );
    const info = vi.fn();
    const job = createAgentEndAnnouncementJob({
      db: { transaction: (work: (tx: unknown) => unknown) => work({}) },
      repositories: {
        agentTokenLedger: {
          listUnannounced,
          markAnnounced: async () => {
            left -= 1;
            now += each;
            return { wholeTree: false, endedBy: 'system', nodeTokens: [] };
          },
        },
        events: {},
      },
    } as unknown as FastifyInstance);
    const run = (signal = new AbortController().signal) =>
      job.run({
        signal,
        now: () => now,
        log: { info } as unknown as FastifyBaseLogger,
      });
    return { job, run, info, listUnannounced, leftOver: () => left };
  }

  it('runs on the api role, quietly, and wakes within two seconds of any end', () => {
    const { job } = setup(0);
    expect(job).toMatchObject({
      name: AGENT_END_ANNOUNCEMENT_JOB_NAME,
      role: 'api',
      quiet: true,
    });
    expect(job.intervalMs + jitterWindowMs(job.intervalMs)).toBeLessThan(2000);
  });

  it('tells of every end, in any tree, and logs how many when there was one', async () => {
    const { run, info, listUnannounced, leftOver } = setup(3);
    await run();
    await run();
    expect(leftOver()).toBe(0);
    expect(listUnannounced).toHaveBeenCalledWith(
      expect.not.objectContaining({ tree: expect.anything() })
    );
    expect(info.mock.calls).toEqual([
      [{ announced: 3 }, 'ends in Authority Trees announced'],
    ]);
  });

  it('stops before its time limit and when it is told to, and leaves the rest to the next run', async () => {
    const slow = setup(50, 100);
    await slow.run();
    expect(slow.leftOver()).toBeGreaterThan(0);
    expect(slow.leftOver()).toBeLessThan(50);
    expect((50 - slow.leftOver()) * 100).toBeLessThan(slow.job.timeoutMs);

    const stopped = setup(50);
    await stopped.run(AbortSignal.abort(new Error('shutdown')));
    expect(stopped.leftOver()).toBe(50);
  });
});
