import { cachePlugin } from '@qauth-labs/fastify-plugin-cache';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import {
  requireDockerOrSkip,
  type StartedRedis,
  startRedisContainer,
} from '@qauth-labs/shared-testing';
import { defined } from '@qauth-labs/shared-testing/defined';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  afterAll,
  assert,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import { REDIS_KEYS } from './constants';
import {
  attachAuthSessionUser,
  authSessionHandleHash,
  type AuthSessionState,
  bindAuthSession,
  completeAuthSession,
  countAuthSessionFailure,
  endAuthSession,
  endUserAuthSessions,
  startAuthSession,
  takeAuthSession,
} from './helpers/auth-session';

/**
 * THE `auth_session` STORE AGAINST A REAL REDIS (#647, ADR-017 Decision 6):
 * the acceptance criteria that rest on Redis itself, its `GETDEL`, its
 * `PXAT` deadlines and its sorted sets.
 *
 * - Of concurrent answers with one handle, only the first is processed; the
 *   others replay a burned handle, which ends the transaction, so the first
 *   binds no handle and issues no code.
 * - A handle from another client is `client_mismatch`, and the owner's
 *   transaction lives on.
 * - A replay by the owning client ends the live transaction.
 * - The handle expires at the absolute lifetime, not after its last use.
 * - The fourth wrong answer to one step ends the transaction.
 * - A reset ends every live transaction of the user.
 *
 * The route that answers a round with the store is
 * `routes/oauth/authorize-challenge.ts`; `helpers/auth-session.test.ts` runs
 * the same rules against an in-memory Redis.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const REALM = '0199a000-0000-7000-8000-000000000101';
const USER = '0199a000-0000-7000-8000-0000000001a1';
const OWNER = 'notes-backend';
const STRANGER = 'other-backend';
const END_USER_IP = '198.51.100.23';
const PASSWORD_STEP = stepUrn('password');
const EMAIL_CODE_STEP = stepUrn('email_code');

describe('the auth_session store (#647, real Redis)', () => {
  let dockerUp = false;
  let started: StartedRedis | undefined;
  let app: FastifyInstance | undefined;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    started = await startRedisContainer();
    app = Fastify({ logger: false });
    await app.register(cachePlugin, {
      config: {
        url: started.connectionUrl,
        maxRetriesPerRequest: 3,
        connectTimeout: 10_000,
        commandTimeout: 5_000,
        lazyConnect: true,
      },
    });
    await app.ready();
  }, 240_000);

  afterAll(async () => {
    if (app !== undefined) {
      app.redis.disconnect();
      await app.close().catch(() => undefined);
    }
    await started?.stop();
  });

  beforeEach(async () => {
    if (app !== undefined) await app.redis.flushdb();
  });

  /** The Redis client of the suite's node. */
  function redis(): FastifyInstance['redis'] {
    if (app === undefined) throw new Error('no Redis');
    return app.redis;
  }

  /** Start a transaction of the owning client, at `now` (by default, now). */
  function start(ttlSeconds = 600, now?: number) {
    return startAuthSession(redis(), {
      realmId: REALM,
      clientId: OWNER,
      endUserIp: END_USER_IP,
      ttlSeconds,
      ...(now === undefined ? {} : { now }),
    });
  }

  /** Present `handle` as `clientId`. */
  function take(handle: string, clientId = OWNER) {
    return takeAuthSession(
      redis(),
      { realmId: REALM, clientId, handle, endUserIp: END_USER_IP },
      app?.log as FastifyInstance['log']
    );
  }

  /** Present `handle` as the owner, who must get its state. */
  async function taken(handle: string): Promise<AuthSessionState> {
    const result = await take(handle);
    if (!result.taken)
      throw new Error(`expected the handle to be taken, got ${result.reason}`);
    return result.state;
  }

  /** Whether the transaction is live. */
  async function isLive(state: AuthSessionState): Promise<boolean> {
    return (
      (await redis().get(
        REDIS_KEYS.AUTH_SESSION_TRANSACTION(REALM, state.transactionId)
      )) !== null
    );
  }

  it('processes only the first of concurrent answers with one handle', async (ctx) => {
    if (!dockerUp) return ctx.skip();
    for (const concurrent of [2, 8]) {
      const { handle, state } = await start();

      const answers = await Promise.all(
        Array.from({ length: concurrent }, () => take(handle))
      );

      const processed = answers.filter((answer) => answer.taken);
      expect(processed).toHaveLength(1);
      const refused = answers.filter((answer) => !answer.taken);
      // One of the others found the transaction live and ended it; any
      // after it found it ended.
      expect(
        refused.filter((answer) => answer.reason === 'replay')
      ).toHaveLength(1);
      for (const answer of refused)
        expect(['replay', 'ended']).toContain(answer.reason);
      const [first] = processed;
      assert.isDefined(first);
      if (!first.taken) throw new Error('unreachable');
      expect(await bindAuthSession(redis(), first.state)).toBeNull();
      expect(await completeAuthSession(redis(), first.state)).toBe(false);
      expect(await isLive(state)).toBe(false);
    }
  });

  it("refuses another client's handle and leaves the owner's transaction alive", async (ctx) => {
    if (!dockerUp) return ctx.skip();
    const { handle, state } = await start();

    expect(await take(handle, STRANGER)).toEqual({
      taken: false,
      reason: 'client_mismatch',
      transactionId: state.transactionId,
    });
    expect(await isLive(state)).toBe(true);

    // The owner's next round takes the same handle.
    const round = await taken(handle);
    const next = await bindAuthSession(redis(), round);
    expect(next).not.toBeNull();
    // Nor does the stranger's replay of the burned handle end it.
    expect(await take(handle, STRANGER)).toMatchObject({
      reason: 'client_mismatch',
    });
    expect(await isLive(state)).toBe(true);
    expect((await taken(next as string)).rounds).toBe(3);
  });

  it('ends the live transaction when the owning client replays a used handle', async (ctx) => {
    if (!dockerUp) return ctx.skip();
    const { handle, state } = await start();
    const next = (await bindAuthSession(
      redis(),
      await taken(handle)
    )) as string;

    expect(await take(handle)).toEqual({
      taken: false,
      reason: 'replay',
      transactionId: state.transactionId,
    });
    expect(await isLive(state)).toBe(false);
    expect(
      await redis().get(
        REDIS_KEYS.AUTH_SESSION(REALM, authSessionHandleHash(next))
      )
    ).toBeNull();
    expect(await take(next)).toMatchObject({ taken: false, reason: 'ended' });
    // After the end, a used handle is no replay.
    expect(await take(handle)).toMatchObject({ taken: false, reason: 'ended' });
  });

  it('answers a used handle of a completed transaction with no replay', async (ctx) => {
    if (!dockerUp) return ctx.skip();
    const { handle, state } = await start();
    expect(await completeAuthSession(redis(), await taken(handle))).toBe(true);
    expect(await take(handle)).toEqual({
      taken: false,
      reason: 'ended',
      transactionId: state.transactionId,
    });
  });

  it('expires the handle at the absolute lifetime, not after its last use', async (ctx) => {
    if (!dockerUp) return ctx.skip();
    // The shortest lifetime the setting allows, begun 57 seconds ago: 3
    // seconds are left, which the test waits out.
    const ttlSeconds = 60;
    const leftMs = 3_000;
    const { handle, state } = await start(
      ttlSeconds,
      Date.now() - (ttlSeconds * 1000 - leftMs)
    );
    expect(state.expiresAt - state.createdAt).toBe(ttlSeconds * 1000);

    await new Promise((resolve) => setTimeout(resolve, 1_500));
    const next = (await bindAuthSession(
      redis(),
      await taken(handle)
    )) as string;
    // Bound halfway through, the new handle keeps the first one's deadline.
    const keys = [
      REDIS_KEYS.AUTH_SESSION(REALM, authSessionHandleHash(next)),
      REDIS_KEYS.AUTH_SESSION_HANDLE(REALM, authSessionHandleHash(next)),
      REDIS_KEYS.AUTH_SESSION_TRANSACTION(REALM, state.transactionId),
    ];
    for (const key of keys) {
      const before = Date.now();
      const left = await redis().pttl(key);
      expect(left).toBeGreaterThan(0);
      // Redis read its clock after `before`: what is left is at most this.
      expect(left).toBeLessThanOrEqual(state.expiresAt - before + 5);
      expect(left).toBeLessThan(leftMs - 1_000);
    }

    await new Promise((resolve) =>
      setTimeout(resolve, Math.max(0, state.expiresAt - Date.now()) + 200)
    );
    expect(await take(next)).toEqual({ taken: false, reason: 'unknown' });
    for (const key of keys) expect(await redis().exists(key)).toBe(0);
  });

  it('ends the transaction at the fourth wrong answer to one step, and an email code at its sixth', async (ctx) => {
    if (!dockerUp) return ctx.skip();
    for (const [step, ending] of [
      [PASSWORD_STEP, 4],
      [EMAIL_CODE_STEP, 6],
    ] as const) {
      let { handle } = await start();
      let ended: AuthSessionState | undefined;
      for (let wrong = 1; wrong <= ending; wrong += 1) {
        // The round takes the handle, and its answer is wrong.
        const counted = countAuthSessionFailure(await taken(handle), step);
        if (counted.exhausted) {
          expect(wrong).toBe(ending);
          expect(
            await endAuthSession(redis(), REALM, counted.state.transactionId)
          ).toBe(true);
          ended = counted.state;
          break;
        }
        handle = (await bindAuthSession(redis(), counted.state)) as string;
      }
      if (ended === undefined) throw new Error('the budget never ran out');
      expect(ended.failures[step]).toBe(ending);
      expect(await isLive(ended)).toBe(false);
      expect(await take(handle)).toMatchObject({
        taken: false,
        reason: 'ended',
      });
    }
  });

  it('lets a reset end every live transaction of the user but the round’s own', async (ctx) => {
    if (!dockerUp) return ctx.skip();
    const handles: string[] = [];
    const states: AuthSessionState[] = [];
    for (let index = 0; index < 3; index += 1) {
      const { handle } = await start();
      const attached = (await attachAuthSessionUser(
        redis(),
        await taken(handle),
        USER
      )) as AuthSessionState;
      handles.push((await bindAuthSession(redis(), attached)) as string);
      states.push(attached);
    }
    const index = REDIS_KEYS.AUTH_SESSION_USER_INDEX(REALM, USER);
    expect(await redis().zcard(index)).toBe(3);
    expect(await redis().pttl(index)).toBeGreaterThan(600_000);

    expect(
      await endUserAuthSessions(redis(), REALM, USER, {
        except: defined(states[2]).transactionId,
      })
    ).toBe(2);

    expect(await take(defined(handles[0]))).toMatchObject({
      taken: false,
      reason: 'ended',
    });
    expect(await take(defined(handles[1]))).toMatchObject({
      taken: false,
      reason: 'ended',
    });
    expect((await take(defined(handles[2]))).taken).toBe(true);
    expect(await redis().zrange(index, 0, -1)).toEqual([
      defined(states[2]).transactionId,
    ]);
  });

  it('stores the handle as its hash only', async (ctx) => {
    if (!dockerUp) return ctx.skip();
    const { handle } = await start();
    const next = (await bindAuthSession(
      redis(),
      await taken(handle)
    )) as string;
    const keys = await redis().keys('*');
    expect(keys.length).toBeGreaterThan(0);
    for (const key of keys) {
      const value =
        (await redis().type(key)) === 'string' ? await redis().get(key) : '';
      for (const secret of [handle, next]) {
        expect(key).not.toContain(secret);
        expect(value).not.toContain(secret);
      }
    }
  });
});
