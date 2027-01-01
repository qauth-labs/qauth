import type { FastifyBaseLogger, FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  AGENT_DENYLIST_REPAIR_JOB_NAME,
  createAgentDenylistRepairJob,
} from './agent-denylist-repair';

const NOW = 1_800_000_000_000;

// Which tokens the ledger lists is SQL, and the pages are `denylistRevoked`'s, in
// `helpers/agent-tree-end.test.ts`. This pins the job around them.
describe('agent-denylist-repair (#1702)', () => {
  function setup(exec = async (): Promise<unknown> => [[null, 'OK']]) {
    const listRevoked = vi.fn(async () => [
      {
        jti: 'jti-1',
        realmId: 'realm-1',
        clientId: 'agent',
        expiresAt: NOW + 60_000,
      },
    ]);
    const setex = vi.fn();
    const job = createAgentDenylistRepairJob({
      redis: { pipeline: () => ({ setex, exec }) },
      repositories: { agentTokenLedger: { listRevoked } },
    } as unknown as FastifyInstance);
    const run = (signal = new AbortController().signal) =>
      job.run({
        signal,
        now: () => NOW,
        log: { debug: vi.fn() } as unknown as FastifyBaseLogger,
      });
    return { job, run, listRevoked, setex };
  }

  it('runs every ten seconds on the api role', () => {
    const { job } = setup();
    expect(job).toMatchObject({
      name: AGENT_DENYLIST_REPAIR_JOB_NAME,
      role: 'api',
      intervalMs: 10_000,
    });
  });

  it('writes the denylist again, of every tree, each time it runs', async () => {
    const { run, listRevoked, setex } = setup();
    await run();
    await run();

    expect(listRevoked).toHaveBeenCalledTimes(2);
    expect(listRevoked).toHaveBeenCalledWith(
      expect.objectContaining({ now: NOW, tree: undefined })
    );
    expect(setex.mock.calls).toEqual(
      Array(2).fill([
        'revoked-access-token:jti-1',
        60,
        JSON.stringify({ realmId: 'realm-1', clientId: 'agent' }),
      ])
    );
  });

  it('fails while Redis takes no write, so that the runner says so, and reads nothing once it is stopped', async () => {
    const failure = new Error('Connection is closed.');
    await expect(setup(async () => [[failure, undefined]]).run()).rejects.toBe(
      failure
    );

    const { run, listRevoked } = setup();
    await expect(run(AbortSignal.abort(new Error('shutdown')))).rejects.toThrow(
      'shutdown'
    );
    expect(listRevoked).not.toHaveBeenCalled();
  });
});
