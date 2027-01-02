import type { FastifyInstance } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { ENV } = vi.hoisted(() => ({ ENV: { AUTHORITY_TREE_ENABLED: true } }));
vi.mock('../../config/env', () => ({ env: ENV }));

import {
  denylistReplaced,
  findRefreshRepeat,
  grantsTheSame,
  type RefreshAttempt,
  REPEAT_WINDOW_MS,
  type StoredRefreshToken,
} from './refresh-repeat';
import type { EventTransaction } from './user-events';

/**
 * When a rotated refresh token is taken once more (ADR-015 Decision 2, #1729). What
 * the database has to say of it, which token is live and which access token unused,
 * is in `repositories/refresh-repeat.integration.test.ts` of its library, and the
 * whole request in `authority-tree-repeated-refresh.integration.test.ts`.
 */

const NOW = 1_800_000_000_000;
const KEY = 'k'.repeat(43);
const REALM = 'realm-1';
const TX = {} as EventTransaction;

const PRESENTED = { id: 'first', treeId: 'tree-1' } as StoredRefreshToken;
const LIVE = { id: 'second', accessTokenJti: 'jti-2' } as StoredRefreshToken;

beforeEach(() => {
  ENV.AUTHORITY_TREE_ENABLED = true;
});

/** A server whose database finds `rotation` and the row `unused`. */
function setup({
  rotatedAt = NOW - 1000,
  live = LIVE as StoredRefreshToken | null,
  instanceJkt = KEY as string | null,
  used = false,
} = {}) {
  const lockRotation = vi.fn(async () =>
    live === null ? undefined : { rotatedAt, successor: live }
  );
  const findUnusedRefresh = vi.fn(async (_realm: string, jti: string) =>
    used ? undefined : { jti, instanceJkt }
  );
  const own = {} as EventTransaction;
  const transaction = vi.fn((run: (tx: EventTransaction) => unknown) =>
    run(own)
  );
  const fastify = {
    db: { transaction },
    repositories: {
      refreshTokens: { lockRotation },
      agentTokenLedger: { findUnusedRefresh },
    },
  } as unknown as FastifyInstance;
  const ask = (attempt: Partial<RefreshAttempt> = {}, tx?: EventTransaction) =>
    findRefreshRepeat(
      fastify,
      {
        realmId: REALM,
        presented: PRESENTED,
        proofKey: KEY,
        receivedAt: NOW,
        ...attempt,
      },
      tx
    );
  return { ask, lockRotation, findUnusedRefresh, transaction, own };
}

describe('findRefreshRepeat', () => {
  it('goes on from the live token that replaced the presented one', async () => {
    const { ask, lockRotation, findUnusedRefresh, transaction } = setup();

    expect(await ask({}, TX)).toEqual({
      live: LIVE,
      unusedJti: 'jti-2',
      secondsSinceRotation: 1,
    });

    expect(lockRotation).toHaveBeenCalledExactlyOnceWith(PRESENTED, TX);
    expect(findUnusedRefresh).toHaveBeenCalledExactlyOnceWith(
      REALM,
      'jti-2',
      TX
    );
    expect(transaction).not.toHaveBeenCalled();
  });

  it('reads under the locks of a transaction of its own when it is given none', async () => {
    const { ask, lockRotation, own } = setup();
    expect(await ask()).toBeDefined();
    expect(lockRotation).toHaveBeenCalledExactlyOnceWith(PRESENTED, own);
  });

  it.each([
    [0, 0],
    [999, 0],
    [59_999, 59],
    [REPEAT_WINDOW_MS, 60],
    // Rotated by another request after this one came.
    [-5000, 0],
  ])(
    'takes it %i ms after the rotation, and says %i seconds',
    async (age, seconds) => {
      expect(await setup({ rotatedAt: NOW - age }).ask()).toMatchObject({
        secondsSinceRotation: seconds,
      });
    }
  );

  it.each([
    ['later than a minute', { rotatedAt: NOW - REPEAT_WINDOW_MS - 1 }],
    ['when no live token replaced it', { live: null }],
    [
      'when the live token does not say which access token came with it',
      { live: { ...LIVE, accessTokenJti: null } },
    ],
    ['when its access token was used', { used: true }],
    ['when the rotation was under another key', { instanceJkt: 'other' }],
    ['when the rotation was under no key', { instanceJkt: null }],
  ])('takes none %s', async (_case, state) => {
    expect(await setup(state).ask()).toBeUndefined();
  });

  it.each<[string, Partial<RefreshAttempt>]>([
    ['of a family in no tree', { presented: { ...PRESENTED, treeId: null } }],
    ['without a proof', { proofKey: undefined }],
  ])('takes none %s, and reads nothing for it', async (_case, attempt) => {
    const { ask, lockRotation, transaction } = setup({ instanceJkt: null });
    expect(await ask(attempt)).toBeUndefined();
    expect(transaction).not.toHaveBeenCalled();
    expect(lockRotation).not.toHaveBeenCalled();
  });

  it('takes none while the Authority Tree is off, and reads nothing', async () => {
    ENV.AUTHORITY_TREE_ENABLED = false;
    const { ask, lockRotation } = setup();
    expect(await ask()).toBeUndefined();
    expect(lockRotation).not.toHaveBeenCalled();
  });
});

describe('grantsTheSame', () => {
  const grant = (scopes: string[], resource: string[] = []) => ({
    scopes,
    resource,
  });

  it.each([
    [grant(['a', 'b']), grant(['b', 'a']), true],
    [grant(['a', 'a']), grant(['a']), true],
    [grant(['a', 'b']), grant(['a']), false],
    [grant(['a']), grant(['b']), false],
    [grant(['a'], ['r', 's']), grant(['a'], ['r']), false],
    [grant(['a'], ['r']), grant(['a'], ['r']), true],
  ])('compares %j and %j', (one, other, same) => {
    expect(grantsTheSame(one, other)).toBe(same);
    expect(grantsTheSame(other, one)).toBe(same);
  });
});

describe('denylistReplaced', () => {
  const tree = { realmId: REALM, treeId: 'tree-1' };

  it('writes the revoked tokens of the tree', async () => {
    const listRevoked = vi.fn(async () => []);
    await denylistReplaced(
      {
        repositories: { agentTokenLedger: { listRevoked } },
      } as unknown as FastifyInstance,
      tree
    );
    expect(listRevoked).toHaveBeenCalledExactlyOnceWith(
      expect.objectContaining({ tree })
    );
  });

  it('leaves it to the repair job when it cannot, and says so', async () => {
    const warn = vi.fn();
    const failure = new Error('Connection is closed.');
    await denylistReplaced(
      {
        log: { warn },
        repositories: {
          agentTokenLedger: { listRevoked: vi.fn().mockRejectedValue(failure) },
        },
      } as unknown as FastifyInstance,
      tree
    );
    expect(warn).toHaveBeenCalledExactlyOnceWith(
      { err: failure, ...tree },
      expect.stringContaining('agent-denylist-repair')
    );
  });
});
