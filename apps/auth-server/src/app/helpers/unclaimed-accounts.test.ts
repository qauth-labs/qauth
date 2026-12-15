import type { FastifyInstance, FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { createServerUnclaimedAccounts, UNCLAIMED_END_SESSION_REASON } from './unclaimed-accounts';

/**
 * The server's end of an unclaimed account (#641), against repositories that
 * record their calls: what it revokes, what it records and what follows the
 * commit. The container-backed suite (`unclaimed-account.integration.test.ts`)
 * runs it through the hosted pages.
 */

const REALM = '0190a000-0000-7000-8000-000000000001';
const USER = '0190a000-0000-7000-8000-0000000000e1';
const SUCCESSOR = '0190a000-0000-7000-8000-0000000000e2';
const SESSION = '0190a000-0000-7000-8000-0000000000a1';
const OWNED = '0190a000-0000-7000-8000-0000000000c1';
const ADDRESS = 'alice@example.com';
const TX = { tx: true };
const INPUT = {
  realmId: REALM,
  clientId: 'notes-web',
  userId: USER,
  identifier: ADDRESS,
  flow: 'reset' as const,
};

function harness(options: { locks?: boolean; successor?: string | null; request?: boolean } = {}) {
  const repositories = {
    users: {
      lockUnclaimed: vi.fn(async () => options.locks ?? true),
      endUnclaimed: vi.fn(async () =>
        options.successor === undefined ? SUCCESSOR : options.successor
      ),
    },
    sessions: {
      revokeForUser: vi.fn(async () => [{ session: { id: SESSION } }]),
    },
    oauthClients: {
      listByDeveloper: vi.fn(async () => [{ id: OWNED, realmId: REALM, clientId: 'my-app' }]),
    },
    events: { emit: vi.fn(async () => 'event-id'), emitInOwnTransaction: vi.fn() },
  };
  const redis = { del: vi.fn(async () => 1) };
  const log = { error: vi.fn() };
  const fastify = {
    repositories,
    redis,
    log,
    db: { transaction: vi.fn(async (work: (tx: unknown) => Promise<unknown>) => work(TX)) },
  } as unknown as FastifyInstance;
  const request = {
    server: fastify,
    headers: { 'user-agent': 'agent' },
    id: 'trace-1',
    ip: '192.0.2.9',
    realm: { id: REALM },
  } as unknown as FastifyRequest;
  const clearPasswordFailures = vi.fn(async () => undefined);
  const accounts = createServerUnclaimedAccounts(fastify, {
    requestOf: () => (options.request === false ? undefined : request),
    clearPasswordFailures,
  });
  return { accounts, repositories, redis, log, clearPasswordFailures };
}

/** The events written, by type, each with what the store took. */
function emitted(
  repositories: ReturnType<typeof harness>['repositories']
): Array<Record<string, unknown>> {
  return repositories.events.emit.mock.calls.map((call) => {
    const [tx, event] = call as unknown as [unknown, Record<string, unknown>];
    return { tx, ...event };
  });
}

describe('createServerUnclaimedAccounts (#641)', () => {
  it('revokes every session of the account in the end’s transaction, which queues its back-channel notices', async () => {
    const { accounts, repositories } = harness();
    expect(await accounts.end(INPUT)).toEqual({ kind: 'ended', successor: SUCCESSOR });
    expect(repositories.users.lockUnclaimed).toHaveBeenCalledWith(REALM, USER, ADDRESS, TX);
    expect(repositories.sessions.revokeForUser).toHaveBeenCalledWith(
      REALM,
      USER,
      UNCLAIMED_END_SESSION_REASON,
      {},
      TX
    );
    expect(repositories.oauthClients.listByDeveloper).toHaveBeenCalledWith(REALM, USER, TX);
    expect(repositories.users.endUnclaimed).toHaveBeenCalledWith(REALM, USER, ADDRESS, TX);
    // The sessions end before the deletion, whose cascade removes them.
    expect(repositories.sessions.revokeForUser.mock.invocationCallOrder[0]).toBeLessThan(
      repositories.users.endUnclaimed.mock.invocationCallOrder[0]
    );
  });

  it('records each deleted client, then the end naming both ids, in the end’s transaction', async () => {
    const { accounts, repositories } = harness();
    await accounts.end(INPUT);
    const events = emitted(repositories);
    expect(events.map((event) => event['type'])).toEqual([
      'urn:qauth:event:client.deleted:v1-rc.0',
      'urn:qauth:event:user.unclaimed_ended:v1-rc.0',
    ]);
    expect(events.every((event) => event['tx'] === TX)).toBe(true);
    expect(events[0]).toMatchObject({
      realm: REALM,
      subject: { type: 'client', id: 'my-app' },
      actor: { type: 'user', id: SUCCESSOR },
    });
    expect(events[1]).toMatchObject({
      realm: REALM,
      subject: { type: 'user', id: USER },
      actor: { type: 'user', id: SUCCESSOR },
      client: { id: 'notes-web' },
      data: { successor: SUCCESSOR, flow: 'reset' },
    });
    // Both after the deletion, so a deletion that fails writes none.
    expect(repositories.users.endUnclaimed.mock.invocationCallOrder[0]).toBeLessThan(
      repositories.events.emit.mock.invocationCallOrder[0]
    );
  });

  it('drops the ended sessions’ side records and clears the address’s password failures after the commit', async () => {
    const { accounts, redis, clearPasswordFailures } = harness();
    await accounts.end(INPUT);
    expect(redis.del).toHaveBeenCalledTimes(1);
    expect(String(redis.del.mock.calls[0]?.[0 as never])).toContain(SESSION);
    expect(clearPasswordFailures).toHaveBeenCalledWith(REALM, ADDRESS);
  });

  it('keeps the end when a step after the commit fails, and logs it', async () => {
    const { accounts, redis, log, clearPasswordFailures } = harness();
    redis.del.mockRejectedValueOnce(new Error('redis down'));
    clearPasswordFailures.mockRejectedValueOnce(new Error('redis down'));
    expect(await accounts.end(INPUT)).toEqual({ kind: 'ended', successor: SUCCESSOR });
    expect(log.error).toHaveBeenCalledTimes(2);
  });

  it('keeps an account the lock does not hold, and writes nothing', async () => {
    const { accounts, repositories, clearPasswordFailures } = harness({ locks: false });
    expect(await accounts.end(INPUT)).toEqual({ kind: 'kept' });
    expect(repositories.sessions.revokeForUser).not.toHaveBeenCalled();
    expect(repositories.users.endUnclaimed).not.toHaveBeenCalled();
    expect(repositories.events.emit).not.toHaveBeenCalled();
    expect(clearPasswordFailures).not.toHaveBeenCalled();
  });

  it('keeps an account the deletion did not delete, and records nothing', async () => {
    const { accounts, repositories, clearPasswordFailures } = harness({ successor: null });
    expect(await accounts.end(INPUT)).toEqual({ kind: 'kept' });
    expect(repositories.events.emit).not.toHaveBeenCalled();
    expect(clearPasswordFailures).not.toHaveBeenCalled();
  });

  it('refuses an end outside the request that proved the mailbox', async () => {
    const { accounts } = harness({ request: false });
    await expect(accounts.end(INPUT)).rejects.toThrow('outside the request');
  });
});
