import { describe, expect, it, vi } from 'vitest';

import {
  createRepositoryUnclaimedAccounts,
  type UnclaimedAccountPolicy,
  type UnclaimedAccountRepositories,
} from './unclaimed-accounts';

const REALM = '0199fa20-0000-7000-8000-00000000aaaa';
const USER = '0199fa20-5e1a-7000-8000-000000000001';
const SUCCESSOR = '0199fa20-5e1a-7000-8000-000000000800';
const ADDRESS = 'alice@example.com';
const INPUT = {
  realmId: REALM,
  clientId: 'notes-web',
  userId: USER,
  identifier: ADDRESS,
  flow: 'register' as const,
};

/** Repositories and a policy that record every step in one array, as one transaction's would. */
function build(
  options: { locks?: boolean; ends?: boolean; successor?: string } = {}
) {
  const steps: string[] = [];
  let committed: string[] = [];
  const stores: UnclaimedAccountRepositories<string> = {
    users: {
      lockUnclaimed: async (realmId, id, identifier, tx) => {
        steps.push(`lock:${realmId}:${id}:${identifier}:${tx}`);
        return options.locks ?? true;
      },
      endUnclaimed: async (realmId, id, identifier, tx) => {
        steps.push(`end:${realmId}:${id}:${identifier}:${tx}`);
        return (options.ends ?? true) ? (options.successor ?? SUCCESSOR) : null;
      },
    },
  };
  const policy: UnclaimedAccountPolicy<string, { sessions: string[] }> = {
    ending: vi.fn(async (ending, tx) => {
      steps.push(`sessions:${ending.userId}:${tx}`);
      return { sessions: ['sid-1'] };
    }),
    recorded: vi.fn(async (ending, read, tx) => {
      steps.push(
        `event:${ending.userId}->${ending.successor}:${read.sessions.join()}:${tx}`
      );
    }),
    committed: vi.fn(async () => undefined),
  };
  const transaction = async <T>(
    work: (tx: string) => Promise<T>
  ): Promise<T> => {
    const before = steps.length;
    try {
      const result = await work('tx-1');
      committed = [...steps];
      return result;
    } catch (error) {
      steps.splice(before);
      throw error;
    }
  };
  const accounts = createRepositoryUnclaimedAccounts(
    stores,
    transaction,
    policy
  );
  return { accounts, policy, steps, committed: () => committed };
}

describe('createRepositoryUnclaimedAccounts (#641)', () => {
  it('locks, ends the sessions, deletes the account and records the end, in one transaction', async () => {
    const built = build();
    expect(await built.accounts.end(INPUT)).toEqual({
      kind: 'ended',
      successor: SUCCESSOR,
    });
    expect(built.committed()).toEqual([
      `lock:${REALM}:${USER}:${ADDRESS}:tx-1`,
      `sessions:${USER}:tx-1`,
      `end:${REALM}:${USER}:${ADDRESS}:tx-1`,
      `event:${USER}->${SUCCESSOR}:sid-1:tx-1`,
    ]);
    expect(built.policy.committed).toHaveBeenCalledWith(
      { ...INPUT, successor: SUCCESSOR },
      { sessions: ['sid-1'] }
    );
  });

  it('keeps an account the lock does not find unclaimed, with nothing written', async () => {
    const built = build({ locks: false });
    expect(await built.accounts.end(INPUT)).toEqual({ kind: 'kept' });
    expect(built.policy.ending).not.toHaveBeenCalled();
    expect(built.policy.recorded).not.toHaveBeenCalled();
    expect(built.policy.committed).not.toHaveBeenCalled();
  });

  it('rolls the ended sessions back when the deletion deletes nothing, and keeps the account', async () => {
    const built = build({ ends: false });
    expect(await built.accounts.end(INPUT)).toEqual({ kind: 'kept' });
    expect(built.steps).toEqual([]);
    expect(built.policy.recorded).not.toHaveBeenCalled();
    expect(built.policy.committed).not.toHaveBeenCalled();
  });

  it('never names the ended account its own successor', async () => {
    const built = build({ successor: USER });
    await expect(built.accounts.end(INPUT)).rejects.toThrow('successor');
    expect(built.steps).toEqual([]);
  });

  it('lets a failure of the store through, with nothing committed', async () => {
    const built = build();
    vi.mocked(built.policy.recorded).mockRejectedValueOnce(
      new Error('events down')
    );
    await expect(built.accounts.end(INPUT)).rejects.toThrow('events down');
    expect(built.steps).toEqual([]);
    expect(built.policy.committed).not.toHaveBeenCalled();
  });
});
