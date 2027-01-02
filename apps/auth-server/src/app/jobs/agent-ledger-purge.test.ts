import type { FastifyBaseLogger } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  AGENT_LEDGER_PURGE_JOB_NAME,
  AGENT_LEDGER_PURGE_ROWS,
  AGENT_LEDGER_PURGE_TREES,
  type AgentLedgerPurgeRepositories,
  createAgentLedgerPurgeJob,
} from './agent-ledger-purge';

const NOW = 1_800_000_000_000;
const DAY = 24 * 60 * 60_000;

/** A job over a ledger that deletes these many rows, one number a batch, then nothing. */
function setup(
  {
    trees = [],
    rows = [],
    ends = [],
    actions = [],
    vends = [],
  }: {
    trees?: number[];
    rows?: number[];
    ends?: number[];
    actions?: number[];
    vends?: number[];
  } = {},
  retentionDays = 90,
  signal = new AbortController().signal
) {
  const deleteEndedTrees = vi.fn(async () => trees.shift() ?? 0);
  const deleteOldRows = vi.fn(async () => rows.shift() ?? 0);
  const deleteOldEnds = vi.fn(async () => ends.shift() ?? 0);
  const deleteOldActions = vi.fn(async () => actions.shift() ?? 0);
  const deleteOldVends = vi.fn(async () => vends.shift() ?? 0);
  const info = vi.fn();
  const job = createAgentLedgerPurgeJob(
    {
      agentTokenLedger: { deleteEndedTrees, deleteOldRows, deleteOldEnds },
      agentActions: { deleteOld: deleteOldActions },
      credentialVends: { deleteOld: deleteOldVends },
    } as unknown as AgentLedgerPurgeRepositories,
    retentionDays
  );
  const run = () =>
    job.run({
      signal,
      now: () => NOW,
      log: { info } as unknown as FastifyBaseLogger,
    });
  return {
    job,
    run,
    deleteEndedTrees,
    deleteOldRows,
    deleteOldEnds,
    deleteOldActions,
    deleteOldVends,
    info,
  };
}

// Which rows go is SQL, proved against Postgres in the repository's
// integration suite. This pins the job around it.
describe('agent-ledger-purge (#1672)', () => {
  it('runs hourly on the api role', () => {
    const { job } = setup();
    expect(job.name).toBe(AGENT_LEDGER_PURGE_JOB_NAME);
    expect(job.role).toBe('api');
    expect(job.intervalMs).toBe(60 * 60_000);
  });

  it('deletes the old actions, the ended trees, then the old rows and the old records of an end and of a credential, each in batches until none is left', async () => {
    const {
      run,
      deleteEndedTrees,
      deleteOldRows,
      deleteOldEnds,
      deleteOldActions,
      deleteOldVends,
      info,
    } = setup(
      {
        trees: [250, 3],
        rows: [1000, 1],
        ends: [1000, 2],
        actions: [1000, 3],
        vends: [1000, 4],
      },
      7
    );

    await run();

    const past = { expiredBefore: NOW - 7 * DAY, now: NOW };
    expect(deleteEndedTrees.mock.calls).toEqual(
      Array(3).fill([{ ...past, limit: AGENT_LEDGER_PURGE_TREES }])
    );
    expect(deleteOldRows.mock.calls).toEqual(
      Array(3).fill([{ ...past, limit: AGENT_LEDGER_PURGE_ROWS }])
    );
    for (const byOwnAge of [deleteOldEnds, deleteOldVends])
      expect(byOwnAge.mock.calls).toEqual(
        Array(3).fill([
          { expiredBefore: past.expiredBefore, limit: AGENT_LEDGER_PURGE_ROWS },
        ])
      );
    expect(deleteOldActions.mock.calls).toEqual(
      Array(3).fill([
        { receivedBefore: past.expiredBefore, limit: AGENT_LEDGER_PURGE_ROWS },
      ])
    );
    // So that few are left to go with their tree, in its one statement.
    expect(deleteOldActions.mock.invocationCallOrder[2]).toBeLessThan(
      deleteEndedTrees.mock.invocationCallOrder[0] ?? 0
    );
    // An old row of a tree that ended goes with its tree.
    expect(deleteEndedTrees.mock.invocationCallOrder[2]).toBeLessThan(
      deleteOldRows.mock.invocationCallOrder[0] ?? 0
    );
    expect(info).toHaveBeenCalledExactlyOnceWith(
      {
        deleted: {
          oldActions: 1003,
          endedTrees: 253,
          oldRows: 1001,
          oldEnds: 1002,
          oldVends: 1004,
        },
      },
      'agent ledger purged'
    );
  });

  it('stops between two batches once its signal is aborted', async () => {
    const controller = new AbortController();
    const { run, deleteEndedTrees, deleteOldRows } = setup(
      { trees: [100, 100] },
      90,
      controller.signal
    );
    deleteEndedTrees.mockImplementationOnce(async () => {
      controller.abort(new Error('shutdown'));
      return 100;
    });

    await expect(run()).rejects.toThrow('shutdown');

    expect(deleteEndedTrees).toHaveBeenCalledTimes(1);
    expect(deleteOldRows).not.toHaveBeenCalled();
  });

  it('refuses a retention that is not whole days', () => {
    for (const retentionDays of [0, -1, 1.5, Number.NaN]) {
      expect(() => setup({}, retentionDays)).toThrow(
        'AGENT_LEDGER_RETENTION_DAYS'
      );
    }
  });
});
