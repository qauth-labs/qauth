import type { FastifyBaseLogger } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { runRealmSignOut } = vi.hoisted(() => ({ runRealmSignOut: vi.fn() }));
vi.mock('../helpers/realm-sign-out', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../helpers/realm-sign-out')>()),
  runRealmSignOut,
}));

import {
  REALM_SIGN_OUT_IDLE_MS,
  type RealmSignOutServer,
} from '../helpers/realm-sign-out';
import {
  createRealmSignOutJob,
  REALM_SIGN_OUT_INTERVAL_MS,
  REALM_SIGN_OUT_JOB_NAME,
  REALM_SIGN_OUT_TAKE_OVER,
} from './realm-sign-out';

const REALM = '0190f0a0-0000-7000-8000-0000000000aa';

function context(signal = new AbortController().signal) {
  const log = { info: vi.fn(), error: vi.fn() };
  return {
    signal,
    now: () => 0,
    log: log as unknown as FastifyBaseLogger,
    error: log.error,
  };
}

function job(...idle: string[]) {
  const takeOverIdle = vi.fn(async () =>
    idle.map((id) => ({ realmId: REALM, id }))
  );
  const server = {
    repositories: { realmSessionRevocations: { takeOverIdle } },
  } as unknown as RealmSignOutServer;
  return {
    server,
    takeOverIdle,
    job: createRealmSignOutJob(server, { lastSeenIntervalSeconds: 60 }),
  };
}

beforeEach(() => {
  runRealmSignOut.mockReset().mockResolvedValue(true);
});

// The run itself is `helpers/realm-sign-out.test.ts`; this pins the job around it.
describe('realm-sign-out (#1510)', () => {
  it('runs every minute on the admin role, whose listener starts every sign-out', () => {
    const { job: defined } = job();

    expect(defined.name).toBe(REALM_SIGN_OUT_JOB_NAME);
    expect(defined.role).toBe('admin');
    expect(defined.intervalMs).toBe(REALM_SIGN_OUT_INTERVAL_MS);
    expect(REALM_SIGN_OUT_INTERVAL_MS).toBe(60_000);
  });

  it('goes on with the sign-outs no batch moved for a minute, one after the other', async () => {
    const world = job('one', 'two');

    await world.job.run(context());

    expect(world.takeOverIdle).toHaveBeenCalledExactlyOnceWith(
      REALM_SIGN_OUT_IDLE_MS,
      REALM_SIGN_OUT_TAKE_OVER
    );
    expect(
      runRealmSignOut.mock.calls.map(([server, target]) => [server, target])
    ).toEqual([
      [world.server, { realmId: REALM, id: 'one' }],
      [world.server, { realmId: REALM, id: 'two' }],
    ]);
  });

  it('runs the others when one fails, and then fails, so the runner records it', async () => {
    const world = job('one', 'two');
    runRealmSignOut.mockRejectedValueOnce(new Error('no connection'));
    const ctx = context();

    await expect(world.job.run(ctx)).rejects.toThrow(
      '1 realm-wide sign-out(s) failed'
    );

    expect(runRealmSignOut).toHaveBeenCalledTimes(2);
    expect(ctx.error).toHaveBeenCalledOnce();
  });

  it('stops at its signal, between two sign-outs and between two batches', async () => {
    const world = job('one', 'two');
    const controller = new AbortController();
    runRealmSignOut.mockImplementationOnce(
      async (_server, _target, options) => {
        expect(options.stopping()).toBe(false);
        controller.abort(new Error('shutdown'));
        expect(options.stopping()).toBe(true);
        return false;
      }
    );

    await expect(world.job.run(context(controller.signal))).rejects.toThrow(
      'shutdown'
    );

    expect(runRealmSignOut).toHaveBeenCalledOnce();
  });
});
