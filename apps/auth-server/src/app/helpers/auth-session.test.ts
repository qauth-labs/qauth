import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import { defined } from '@qauth-labs/shared-testing/defined';
import type {
  FastifyBaseLogger,
  FastifyInstance,
  FastifyRequest,
} from 'fastify';
import {
  afterEach,
  assert,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  createMemoryInteractionRedis,
  type MemoryInteractionRedis,
} from '../../testing/interaction-redis';
import { REDIS_KEYS } from '../constants';
import {
  attachAuthSessionUser,
  AUTH_SESSION_MAX_ROUNDS,
  authSessionFailureBudget,
  authSessionHandleHash,
  authSessionRoundOf,
  type AuthSessionState,
  bindAuthSession,
  completeAuthSession,
  countAuthSessionFailure,
  endAuthSession,
  endUserAuthSessions,
  isAuthSessionHandle,
  markAuthSessionRound,
  mintAuthSessionHandle,
  startAuthSession,
  takeAuthSession,
} from './auth-session';

/**
 * The `auth_session` store (#647, ADR-017 Decision 6) against the in-memory
 * Redis of the interaction store's tests: the handle stored as a hash only,
 * one round per handle, the client binding, the replay rule, the absolute
 * lifetime, the budgets, the end-user address signal and the per-user index
 * a reset ends. `auth-session.integration.test.ts` runs the same rules
 * against a real Redis.
 */

type Redis = FastifyInstance['redis'];

const REALM = '0199a000-0000-7000-8000-000000000001';
const USER = '0199a000-0000-7000-8000-0000000000a1';
const OTHER_USER = '0199a000-0000-7000-8000-0000000000a2';
const OWNER = 'notes-backend';
const STRANGER = 'other-backend';
const END_USER_IP = '198.51.100.23';
const MOVED_IP = '203.0.113.9';
const TTL_SECONDS = 600;
const T0 = Date.parse('2026-12-17T09:00:00Z');
const PASSWORD_STEP = stepUrn('password');
const EMAIL_CODE_STEP = stepUrn('email_code');

const logger = {
  warn: vi.fn(),
  info: vi.fn(),
  error: vi.fn(),
  debug: vi.fn(),
} as unknown as FastifyBaseLogger;

let memory: MemoryInteractionRedis;
let redis: Redis;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(T0);
  memory = createMemoryInteractionRedis();
  redis = memory as unknown as Redis;
});

afterEach(() => {
  vi.useRealTimers();
});

/** Start a transaction of the owning client. */
function start(endUserIp = END_USER_IP) {
  return startAuthSession(redis, {
    realmId: REALM,
    clientId: OWNER,
    endUserIp,
    ttlSeconds: TTL_SECONDS,
  });
}

/** Take a handle as `clientId`, from `endUserIp`. */
function take(handle: string, clientId = OWNER, endUserIp = END_USER_IP) {
  return takeAuthSession(
    redis,
    { realmId: REALM, clientId, handle, endUserIp },
    logger
  );
}

/** Take a handle the owner must get, and return its state. */
async function taken(
  handle: string,
  endUserIp = END_USER_IP
): Promise<AuthSessionState> {
  const result = await take(handle, OWNER, endUserIp);
  if (!result.taken)
    throw new Error(`expected the handle to be taken, got ${result.reason}`);
  return result.state;
}

/** Whether the transaction is live: its record is there, and not past its deadline. */
async function isLive(state: AuthSessionState): Promise<boolean> {
  return (
    (await redis.get(
      REDIS_KEYS.AUTH_SESSION_TRANSACTION(REALM, state.transactionId)
    )) !== null
  );
}

describe('the auth_session handle', () => {
  it('is 32 CSPRNG bytes as 43 base64url characters, different every time (FiPA draft-04 §5.3.1)', () => {
    const handles = new Set(
      Array.from({ length: 64 }, () => mintAuthSessionHandle())
    );
    expect(handles.size).toBe(64);
    for (const handle of handles) {
      expect(handle).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(isAuthSessionHandle(handle)).toBe(true);
      expect(Buffer.from(handle, 'base64url')).toHaveLength(32);
    }
    expect(isAuthSessionHandle(`${mintAuthSessionHandle()}x`)).toBe(false);
    expect(isAuthSessionHandle('a'.repeat(42))).toBe(false);
    expect(isAuthSessionHandle(`${'a'.repeat(42)}=`)).toBe(false);
    expect(isAuthSessionHandle(undefined)).toBe(false);
  });

  it('is stored as its hash only, in every key and every value (acceptance: unit)', async () => {
    const first = await start();
    const state = await taken(first.handle);
    const attached = await attachAuthSessionUser(redis, state, USER);
    if (attached === null) throw new Error('expected the user to attach');
    const second = await bindAuthSession(redis, attached);
    if (second === null) throw new Error('expected a second handle');

    const stored = [
      ...[...memory.strings.entries()].flatMap(([key, { value }]) => [
        key,
        value,
      ]),
      ...[...memory.sortedSets.entries()].flatMap(([key, members]) => [
        key,
        ...members.keys(),
      ]),
    ];
    expect(stored.length).toBeGreaterThan(0);
    for (const handle of [first.handle, second]) {
      for (const item of stored) expect(item).not.toContain(handle);
      expect(
        memory.strings.has(
          REDIS_KEYS.AUTH_SESSION(REALM, authSessionHandleHash(handle))
        )
      ).toBe(handle === second);
      expect(
        memory.strings.has(
          REDIS_KEYS.AUTH_SESSION_HANDLE(REALM, authSessionHandleHash(handle))
        )
      ).toBe(true);
    }
  });
});

describe('a round', () => {
  it('takes the state once and binds a new handle: burn first, then bind', async () => {
    const { handle, state } = await start();
    expect(state.rounds).toBe(1);
    const round = await taken(handle);
    expect(round.rounds).toBe(2);
    expect(round.transactionId).toBe(state.transactionId);
    // Burned: the state is gone, the binding stays until the absolute expiry.
    expect(
      memory.strings.has(
        REDIS_KEYS.AUTH_SESSION(REALM, authSessionHandleHash(handle))
      )
    ).toBe(false);
    const next = await bindAuthSession(redis, round);
    expect(next).not.toBeNull();
    expect(next).not.toBe(handle);
    expect((await taken(next as string)).rounds).toBe(3);
  });

  it('refuses a handle QAuth never issued, or a malformed one, as unknown', async () => {
    await start();
    expect(await take(mintAuthSessionHandle())).toEqual({
      taken: false,
      reason: 'unknown',
    });
    expect(await take('not-a-handle')).toEqual({
      taken: false,
      reason: 'unknown',
    });
  });

  it("refuses another client's handle without ending the owner's transaction (FiPA draft-04 §5.3.1)", async () => {
    const { handle, state } = await start();
    expect(await take(handle, STRANGER)).toEqual({
      taken: false,
      reason: 'client_mismatch',
      transactionId: state.transactionId,
    });
    expect(await isLive(state)).toBe(true);
    // The owner's round goes on with the same handle.
    expect((await taken(handle)).rounds).toBe(2);
    // A burned handle from another client ends nothing either.
    expect((await take(handle, STRANGER)).taken).toBe(false);
    expect(await isLive(state)).toBe(true);
  });

  it('ends the live transaction when its own client replays a burned handle', async () => {
    const { handle, state } = await start();
    const round = await taken(handle);
    const next = (await bindAuthSession(redis, round)) as string;

    expect(await take(handle)).toEqual({
      taken: false,
      reason: 'replay',
      transactionId: state.transactionId,
    });
    expect(await isLive(state)).toBe(false);
    // The current handle went with the transaction.
    expect(await take(next)).toEqual({
      taken: false,
      reason: 'ended',
      transactionId: state.transactionId,
    });
  });

  it('processes only the first of two concurrent answers with one handle', async () => {
    const { handle, state } = await start();
    const answers = await Promise.all([take(handle), take(handle)]);

    const processed = answers.filter((answer) => answer.taken);
    expect(processed).toHaveLength(1);
    expect(answers.find((answer) => !answer.taken)).toMatchObject({
      reason: 'replay',
    });
    // The replay ended the transaction: the round in flight binds no handle
    // and issues no code.
    const [first] = processed;
    assert.isDefined(first);
    if (!first.taken) throw new Error('unreachable');
    expect(await bindAuthSession(redis, first.state)).toBeNull();
    expect(await completeAuthSession(redis, first.state)).toBe(false);
    expect(await isLive(state)).toBe(false);
  });

  it('answers a handle of a completed transaction as ended, with no replay', async () => {
    const { handle, state } = await start();
    const round = await taken(handle);
    expect(await completeAuthSession(redis, round)).toBe(true);
    expect(await isLive(state)).toBe(false);
    expect(await take(handle)).toEqual({
      taken: false,
      reason: 'ended',
      transactionId: state.transactionId,
    });
    // A second completion issues nothing.
    expect(await completeAuthSession(redis, round)).toBe(false);
  });

  it('propagates a Redis failure, so the caller refuses the round', async () => {
    const { handle } = await start();
    vi.mocked(memory.get).mockRejectedValueOnce(new Error('connection lost'));
    await expect(take(handle)).rejects.toThrow('connection lost');
  });
});

describe('the DPoP key (FiPA draft-04 §9.6.1, #716)', () => {
  const KEY_A = 'A'.repeat(43);
  const KEY_B = 'B'.repeat(43);

  function startBound(dpopJkt: string) {
    return startAuthSession(redis, {
      realmId: REALM,
      clientId: OWNER,
      endUserIp: END_USER_IP,
      ttlSeconds: TTL_SECONDS,
      dpopJkt,
    });
  }

  function takeWith(handle: string, dpopJkt?: string, clientId = OWNER) {
    return takeAuthSession(
      redis,
      {
        realmId: REALM,
        clientId,
        handle,
        endUserIp: END_USER_IP,
        ...(dpopJkt === undefined ? {} : { dpopJkt }),
      },
      logger
    );
  }

  it('lets only the key round 0 proved take a handle, on every round', async () => {
    const { handle } = await startBound(KEY_A);
    const first = await takeWith(handle, KEY_A);
    if (!first.taken) throw new Error('expected the handle to be taken');
    expect(first.state.dpopJkt).toBe(KEY_A);

    const next = await bindAuthSession(redis, first.state);
    if (next === null) throw new Error('expected a next handle');
    expect(await takeWith(next, KEY_B)).toMatchObject({
      taken: false,
      reason: 'dpop_key_mismatch',
    });
    expect(await takeWith(next)).toMatchObject({
      taken: false,
      reason: 'dpop_missing_proof',
    });
    // Neither refusal took anything: the right key goes on with the same handle.
    expect(await takeWith(next, KEY_A)).toMatchObject({ taken: true });
  });

  it('refuses a proof for a session started without one, and leaves the session live', async () => {
    const { handle } = await start();
    expect(await takeWith(handle, KEY_A)).toMatchObject({
      taken: false,
      reason: 'dpop_not_bound',
    });
    expect(await takeWith(handle)).toMatchObject({ taken: true });
  });

  it("answers another client's proof as another client, whatever its key", async () => {
    const { handle } = await startBound(KEY_A);
    expect(await takeWith(handle, KEY_A, STRANGER)).toMatchObject({
      taken: false,
      reason: 'client_mismatch',
    });
  });
});

describe('the lifetime', () => {
  it('is absolute from round 0: a round never extends it', async () => {
    const { handle, state } = await start();
    expect(state.expiresAt).toBe(T0 + TTL_SECONDS * 1000);

    vi.setSystemTime(T0 + 300_000);
    const round = await taken(handle);
    const next = (await bindAuthSession(redis, round)) as string;
    // Every key of the transaction expires at the same instant.
    const deadlines = new Set(
      [...memory.strings.values()].map((entry) => entry.deadline ?? Number.NaN)
    );
    expect([...deadlines]).toEqual([T0 + TTL_SECONDS * 1000]);

    vi.setSystemTime(T0 + TTL_SECONDS * 1000 - 1);
    const last = await taken(next);
    const handleAtTheEdge = (await bindAuthSession(redis, last)) as string;
    expect(handleAtTheEdge).toEqual(expect.any(String));

    vi.setSystemTime(T0 + TTL_SECONDS * 1000);
    expect(await take(handleAtTheEdge)).toEqual({
      taken: false,
      reason: 'unknown',
    });
    expect(await isLive(state)).toBe(false);
  });

  it('binds no handle once the expiry has passed', async () => {
    const { handle } = await start();
    const round = await taken(handle);
    vi.setSystemTime(T0 + TTL_SECONDS * 1000);
    expect(await bindAuthSession(redis, round)).toBeNull();
  });

  it('takes only a lifetime FIRST_PARTY_AUTH_SESSION_TTL allows: 60 to 900 seconds', async () => {
    const at = (ttlSeconds: number) =>
      startAuthSession(redis, {
        realmId: REALM,
        clientId: OWNER,
        endUserIp: END_USER_IP,
        ttlSeconds,
      });
    for (const ttlSeconds of [0, 59, 901, 600.5]) {
      await expect(at(ttlSeconds)).rejects.toThrow(RangeError);
    }
    expect((await at(60)).state.expiresAt).toBe(T0 + 60_000);
    expect((await at(900)).state.expiresAt).toBe(T0 + 900_000);
  });
});

describe('the budgets (FiPA draft-04 §9.3)', () => {
  it('allows 10 rounds, round 0 included, then ends the transaction', async () => {
    let { handle, state } = await start();
    for (let round = 2; round <= AUTH_SESSION_MAX_ROUNDS; round += 1) {
      state = await taken(handle);
      expect(state.rounds).toBe(round);
      handle = (await bindAuthSession(redis, state)) as string;
    }
    expect(await take(handle)).toEqual({
      taken: false,
      reason: 'rounds_exhausted',
      transactionId: state.transactionId,
    });
    expect(await isLive(state)).toBe(false);
  });

  it('refuses a state over a failure budget at the next take, and ends the transaction', async () => {
    const { handle } = await start();
    let state = await taken(handle);
    for (let wrong = 1; wrong <= 4; wrong += 1) {
      state = countAuthSessionFailure(state, PASSWORD_STEP).state;
    }
    // A round that stored it rather than ending the transaction.
    const next = (await bindAuthSession(redis, state)) as string;
    expect(await take(next)).toEqual({
      taken: false,
      reason: 'failures_exhausted',
      transactionId: state.transactionId,
    });
    expect(await isLive(state)).toBe(false);
  });

  it('ends a step at its fourth wrong answer, and an email code at its sixth', () => {
    expect(authSessionFailureBudget(PASSWORD_STEP)).toBe(3);
    expect(authSessionFailureBudget(EMAIL_CODE_STEP)).toBe(5);
    for (const [step, budget] of [
      [PASSWORD_STEP, 3],
      [EMAIL_CODE_STEP, 5],
    ] as const) {
      let state = {
        failures: { [stepUrn('identifier')]: 2 },
      } as unknown as AuthSessionState;
      for (let wrong = 1; wrong <= budget + 1; wrong += 1) {
        const counted = countAuthSessionFailure(state, step);
        expect(counted.exhausted).toBe(wrong > budget);
        state = counted.state;
      }
      expect(state.failures[step]).toBe(budget + 1);
      // Another step's count is its own.
      expect(state.failures[stepUrn('identifier')]).toBe(2);
    }
  });

  it('keeps the failures across rounds, in the state the next handle binds', async () => {
    const { handle } = await start();
    const round = await taken(handle);
    const failed = countAuthSessionFailure(round, PASSWORD_STEP).state;
    const next = (await bindAuthSession(redis, failed)) as string;
    expect((await taken(next)).failures).toEqual({ [PASSWORD_STEP]: 1 });
  });
});

describe('the end user’s address', () => {
  it('reports a change as a risk signal and never ends the transaction', async () => {
    const { handle, state } = await start();
    const moved = await take(handle, OWNER, MOVED_IP);
    expect(moved).toMatchObject({
      taken: true,
      previousEndUserIp: END_USER_IP,
    });
    if (!moved.taken) throw new Error('unreachable');
    expect(moved.state.endUserIp).toBe(MOVED_IP);
    expect(moved.state.ipChanges).toBe(1);
    expect(await isLive(state)).toBe(true);

    const next = (await bindAuthSession(redis, moved.state)) as string;
    const stayed = await take(next, OWNER, MOVED_IP);
    expect(stayed.taken).toBe(true);
    expect(stayed).not.toHaveProperty('previousEndUserIp');
    if (!stayed.taken) throw new Error('unreachable');
    expect(stayed.state.ipChanges).toBe(1);
  });
});

describe('the per-user index', () => {
  it('lets a reset end every live transaction of the user but its own round’s', async () => {
    const handles: string[] = [];
    const states: AuthSessionState[] = [];
    for (let index = 0; index < 3; index += 1) {
      const { handle } = await start();
      const round = await taken(handle);
      const attached = (await attachAuthSessionUser(
        redis,
        round,
        USER
      )) as AuthSessionState;
      handles.push((await bindAuthSession(redis, attached)) as string);
      states.push(attached);
    }
    const other = await start();
    const otherRound = await taken(other.handle);
    const otherAttached = (await attachAuthSessionUser(
      redis,
      otherRound,
      OTHER_USER
    )) as AuthSessionState;
    const otherHandle = (await bindAuthSession(redis, otherAttached)) as string;

    expect(
      await endUserAuthSessions(redis, REALM, USER, {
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
    expect((await take(otherHandle)).taken).toBe(true);
    // Only the spared transaction is left in the user's index.
    expect([
      ...(
        memory.sortedSets.get(
          REDIS_KEYS.AUTH_SESSION_USER_INDEX(REALM, USER)
        ) ?? new Map()
      ).keys(),
    ]).toEqual([defined(states[2]).transactionId]);
  });

  it('goes on ending the user’s other transactions when one fails, and reports the failure', async () => {
    const states: AuthSessionState[] = [];
    for (let index = 0; index < 2; index += 1) {
      const { handle } = await start();
      const round = await taken(handle);
      states.push(
        (await attachAuthSessionUser(redis, round, USER)) as AuthSessionState
      );
    }
    const getdel = vi.mocked(memory.getdel).getMockImplementation();
    if (getdel === undefined) throw new Error('the fake has no getdel');
    let failed = false;
    vi.mocked(memory.getdel).mockImplementation(async (key: string) => {
      if (!failed && key.startsWith('auth-session-transaction:')) {
        failed = true;
        throw new Error('connection lost');
      }
      return getdel(key);
    });

    await expect(
      endUserAuthSessions(redis, REALM, USER)
    ).rejects.toBeInstanceOf(AggregateError);
    // The first one the sweep tried failed; the second one ended all the same.
    expect(
      (await Promise.all(states.map((state) => isLive(state)))).sort()
    ).toEqual([false, true]);
  });

  it('ends a transaction a reset finds in flight: it binds no handle and issues no code', async () => {
    const { handle } = await start();
    const round = await taken(handle);
    const attached = (await attachAuthSessionUser(
      redis,
      round,
      USER
    )) as AuthSessionState;
    expect(await endUserAuthSessions(redis, REALM, USER)).toBe(1);
    expect(await bindAuthSession(redis, attached)).toBeNull();
    expect(await completeAuthSession(redis, attached)).toBe(false);
  });

  it('binds no handle when the transaction ends between the new state and the record', async () => {
    const { handle } = await start();
    const round = await taken(handle);
    const transactionKey = REDIS_KEYS.AUTH_SESSION_TRANSACTION(
      REALM,
      round.transactionId
    );
    const set = vi.mocked(memory.set).getMockImplementation();
    if (set === undefined) throw new Error('the fake has no set');
    vi.mocked(memory.set).mockImplementation(async (key, value, ...args) => {
      // A replay or a reset ends the transaction just before the record moves.
      if (key === transactionKey && args.includes('XX')) {
        await endAuthSession(redis, REALM, round.transactionId);
      }
      return set(key, value, ...args);
    });

    expect(await bindAuthSession(redis, round)).toBeNull();
    expect(await completeAuthSession(redis, round)).toBe(false);
    // No state of a new handle is left; only burn markers stay.
    expect(
      [...memory.strings.keys()].filter((key) =>
        key.startsWith('auth-session:')
      )
    ).toEqual([]);
  });

  it('refuses another user for a transaction that already signs one in', async () => {
    const { handle } = await start();
    const round = await taken(handle);
    const attached = (await attachAuthSessionUser(
      redis,
      round,
      USER
    )) as AuthSessionState;
    expect(await attachAuthSessionUser(redis, attached, USER)).toEqual(
      attached
    );
    expect(await attachAuthSessionUser(redis, attached, OTHER_USER)).toBeNull();
  });

  it('leaves the index when the transaction completes or ends', async () => {
    const index = REDIS_KEYS.AUTH_SESSION_USER_INDEX(REALM, USER);
    const first = await start();
    const done = (await attachAuthSessionUser(
      redis,
      await taken(first.handle),
      USER
    )) as AuthSessionState;
    expect(await completeAuthSession(redis, done)).toBe(true);
    const second = await start();
    const attached = (await attachAuthSessionUser(
      redis,
      await taken(second.handle),
      USER
    )) as AuthSessionState;
    await bindAuthSession(redis, attached);
    expect(await endAuthSession(redis, REALM, attached.transactionId)).toBe(
      true
    );
    expect(memory.sortedSets.has(index)).toBe(false);
  });

  it('expires the index after the longest transaction it lists, and prunes expired entries', async () => {
    const index = REDIS_KEYS.AUTH_SESSION_USER_INDEX(REALM, USER);
    const { handle } = await start();
    await attachAuthSessionUser(redis, await taken(handle), USER);
    expect(memory.pexpireat).toHaveBeenCalledWith(
      index,
      T0 + TTL_SECONDS * 1000 + 900_000
    );

    vi.setSystemTime(T0 + TTL_SECONDS * 1000 + 1);
    const later = await start();
    await attachAuthSessionUser(redis, await taken(later.handle), USER);
    expect(memory.sortedSets.get(index)?.size).toBe(1);
  });
});

describe('what the endpoint binds (#665)', () => {
  it('binds the handle the round built its answer with, at round 0 and after', async () => {
    const first = mintAuthSessionHandle();
    const { handle, state } = await startAuthSession(redis, {
      realmId: REALM,
      clientId: OWNER,
      endUserIp: END_USER_IP,
      ttlSeconds: TTL_SECONDS,
      handle: first,
    });
    expect(handle).toBe(first);
    const round = await taken(first);
    expect(round.transactionId).toBe(state.transactionId);
    const second = mintAuthSessionHandle();
    expect(await bindAuthSession(redis, round, T0, second)).toBe(second);
    expect((await taken(second)).rounds).toBe(3);
  });

  it('refuses a handle of the wrong shape, binding nothing', async () => {
    await expect(
      startAuthSession(redis, {
        realmId: REALM,
        clientId: OWNER,
        endUserIp: END_USER_IP,
        ttlSeconds: TTL_SECONDS,
        handle: 'not-a-handle',
      })
    ).rejects.toThrow('wrong shape');
    expect(memory.strings.size).toBe(0);
  });

  it('keeps the sign-in, the user and the failures round 0 took, for the next round', async () => {
    const signIn = { transaction: { v: 1 }, listing: [PASSWORD_STEP] };
    const { handle, state } = await startAuthSession(redis, {
      realmId: REALM,
      clientId: OWNER,
      endUserIp: END_USER_IP,
      ttlSeconds: TTL_SECONDS,
      userId: USER,
      signIn,
      failures: { [PASSWORD_STEP]: 1 },
    });
    expect(state).toMatchObject({
      userId: USER,
      signIn,
      failures: { [PASSWORD_STEP]: 1 },
    });
    expect(await taken(handle)).toMatchObject({
      userId: USER,
      signIn,
      failures: { [PASSWORD_STEP]: 1 },
    });
    // Listed under its user from round 0, so a reset ends it.
    expect(await endUserAuthSessions(redis, REALM, USER)).toBe(1);
  });
});

describe('the round of a request', () => {
  it('records the transaction a request’s round works on', () => {
    const request = {} as FastifyRequest;
    expect(authSessionRoundOf(request)).toBeUndefined();
    expect(authSessionRoundOf(undefined)).toBeUndefined();
    markAuthSessionRound(request, '0199a000-0000-7000-8000-0000000000f1');
    expect(authSessionRoundOf(request)).toBe(
      '0199a000-0000-7000-8000-0000000000f1'
    );
    expect(authSessionRoundOf({} as FastifyRequest)).toBeUndefined();
  });
});
