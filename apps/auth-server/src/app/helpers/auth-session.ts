import { createHash, randomBytes, randomUUID } from 'node:crypto';

import {
  FIRST_PARTY_AUTH_SESSION_TTL_MAX_SECONDS,
  FIRST_PARTY_AUTH_SESSION_TTL_MIN_SECONDS,
} from '@qauth-labs/server-config';
import { stepUrn } from '@qauth-labs/shared-interaction-contract';
import type {
  FastifyBaseLogger,
  FastifyInstance,
  FastifyRequest,
} from 'fastify';
import { z } from 'zod';

import { REDIS_KEYS } from '../constants';

/**
 * THE `auth_session` HANDLE (#647, ADR-017 Decision 6): what links the rounds
 * of one first-party sign-in at the authorization challenge endpoint
 * (FiPA -04 §5.3.1 "Auth Session"), kept in Redis.
 *
 * - **Value.** 32 CSPRNG bytes, base64url (43 characters), sent to the
 *   client's backend once, in the round's answer. Redis keys everything by
 *   the handle's SHA-256 ({@link authSessionHandleHash}), so the handle
 *   itself is stored nowhere.
 * - **One handle per round.** A round takes the state with `GETDEL`
 *   ({@link takeAuthSession}), and its answer binds a new handle
 *   ({@link bindAuthSession}): burn first, then bind (ADR-013 §5). Of two
 *   concurrent answers with one handle, only the first takes the state.
 * - **Burn marker and client binding.** Beside the state, Redis keeps what
 *   the handle was bound to, its transaction and its client, until the
 *   transaction's absolute expiry. It is read before the state is taken, so
 *   another client's request never takes it: that request gets
 *   `invalid_session` (`client_mismatch`), and the owner's transaction lives
 *   on. A handle whose state is gone was burned: presented by its own client
 *   while the transaction is live, it is a replay, which ends the
 *   transaction; once the transaction completed, expired or ended, it is
 *   `ended`, with no replay alarm.
 * - **The transaction.** One record per transaction names its current
 *   handle's hash: every round that binds a new handle writes that handle's
 *   binding and state, then points the record at it only while the record
 *   exists (`SET … XX`), and the code is issued only by the round that
 *   deletes it ({@link completeAuthSession}). Whatever ends a transaction (a
 *   replay, a reset, a spent budget) deletes it, so a round still in flight
 *   binds no new handle and issues no code.
 * - **Lifetime.** `FIRST_PARTY_AUTH_SESSION_TTL`, absolute from round 0:
 *   every key of the transaction expires at the same instant, and a round
 *   never extends it.
 * - **Budgets.** At most {@link AUTH_SESSION_MAX_ROUNDS} rounds, and
 *   {@link AUTH_SESSION_MAX_STEP_FAILURES} failed answers per step
 *   ({@link AUTH_SESSION_MAX_EMAIL_CODE_FAILURES} for an email code). Over
 *   budget, the transaction ends and the answer is `invalid_session`: the
 *   round that spends the budget ends it, and a take refuses a state over
 *   budget all the same.
 * - **The user.** Once a transaction knows whom it signs in, a per-user
 *   index lists it, so a password reset ends every live transaction of the
 *   account ({@link endUserAuthSessions}, ADR-017 Decision 8).
 * - **The DPoP key.** A transaction whose round 0 carried a DPoP proof is
 *   bound to the proof's key for its whole life (FiPA -04 §9.6.1, #716): the
 *   binding beside each handle names the key's thumbprint, and a round that
 *   proves no key, or another one, is refused before anything is taken, so
 *   the owner's transaction lives on. A transaction started without a proof
 *   is never bound later: a round that brings one is refused the same way.
 * - **The end user's address.** A round from another address than the
 *   round before is a risk signal: the round reports the previous address,
 *   and the transaction counts the changes, which the bot challenge reads as
 *   a soft threshold (F1b). It never ends the transaction.
 *
 * The handle travels in the form body only, and is never logged
 * (`LOG_REDACT_PATHS`) or audited. Neither the code's 200 nor the token
 * response carries one.
 */

/** The Redis client the auth server's cache plugin decorates. */
type Redis = FastifyInstance['redis'];

/** CSPRNG bytes per handle; 32 bytes are 43 base64url characters. */
const HANDLE_BYTES = 32;

/** Exactly what `randomBytes(32).toString('base64url')` produces. */
export const AUTH_SESSION_HANDLE_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** The rounds one transaction may take, round 0 included (ADR-017 Decision 7). */
export const AUTH_SESSION_MAX_ROUNDS = 10;

/** The failed answers one step may take before the transaction ends (ADR-017 Decision 7). */
export const AUTH_SESSION_MAX_STEP_FAILURES = 3;

/** The failed answers the email-code step may take (ADR-017 Decision 5). */
export const AUTH_SESSION_MAX_EMAIL_CODE_FAILURES = 5;

/** The step whose answers have the larger budget. */
const EMAIL_CODE_STEP = stepUrn('email_code');

/**
 * The longest a transaction may live, in milliseconds: the largest
 * `FIRST_PARTY_AUTH_SESSION_TTL`, which {@link startAuthSession} holds every
 * lifetime to. The per-user index lives this much past its newest entry, so
 * it outlives every transaction it lists.
 */
const AUTH_SESSION_MAX_TTL_MS = FIRST_PARTY_AUTH_SESSION_TTL_MAX_SECONDS * 1000;

/** A DPoP key's thumbprint: a base64url RFC 7638 SHA-256 hash (RFC 9449 §6.1). */
const DPOP_JKT_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** The state format. A state of another version reads as absent. */
export const AUTH_SESSION_STATE_VERSION = 1;

/**
 * The state of a transaction between two rounds. `rounds` counts the rounds
 * taken so far, round 0 included; `failures` counts the failed answers by
 * step URN; `endUserIp` is the end user's address as the last round's client
 * asserted it, and `ipChanges` counts the rounds that asserted another.
 */
export const authSessionStateSchema = z.strictObject({
  version: z.literal(AUTH_SESSION_STATE_VERSION),
  transactionId: z.uuid(),
  realmId: z.uuid(),
  clientId: z.string().min(1).max(2048),
  createdAt: z.number().int().nonnegative(),
  expiresAt: z.number().int().nonnegative(),
  rounds: z.number().int().min(1).max(AUTH_SESSION_MAX_ROUNDS),
  failures: z.record(z.string().max(96), z.number().int().nonnegative()),
  endUserIp: z.union([z.ipv4(), z.ipv6()]),
  ipChanges: z.number().int().nonnegative(),
  userId: z.uuid().optional(),
  /** The thumbprint of the DPoP key round 0 proved; absent when it proved none (#716). */
  dpopJkt: z.string().regex(DPOP_JKT_PATTERN).optional(),
  /**
   * What the endpoint keeps of the sign-in between rounds (#665): the
   * engine's transaction, the step it offered, the client's listing and the
   * authorization request frozen at round 0. Opaque here: the endpoint reads
   * it with its own schema (`helpers/authorization-challenge-round.ts`).
   */
  signIn: z.record(z.string(), z.unknown()).optional(),
});

export type AuthSessionState = Readonly<z.infer<typeof authSessionStateSchema>>;

/** What a handle was bound to: its transaction, its client and its DPoP key, if any. */
const handleBindingSchema = z.strictObject({
  transactionId: z.uuid(),
  clientId: z.string().min(1).max(2048),
  dpopJkt: z.string().regex(DPOP_JKT_PATTERN).optional(),
});

/** A live transaction: its current handle's hash and the user it signs in, once known. */
const transactionRecordSchema = z.strictObject({
  handleHash: z.string().regex(/^[0-9a-f]{64}$/),
  userId: z.uuid().optional(),
});

/**
 * Why a round's `auth_session` was refused, with `invalid_session` unless
 * said otherwise:
 *
 * - `unknown`: no handle QAuth holds: never issued, malformed, or past its
 *   transaction's absolute expiry;
 * - `client_mismatch`: bound to another client; the owner's transaction
 *   lives on;
 * - `replay`: a burned handle, presented by its own client while its
 *   transaction was live, which ended the transaction;
 * - `ended`: a burned handle of a transaction that already completed,
 *   expired or ended; no replay alarm;
 * - `rounds_exhausted`: the transaction took all its rounds;
 * - `failures_exhausted`: a step took more failed answers than its budget;
 * - `subject_mismatch`: a round named or proved another user than the one
 *   the transaction signs in ({@link attachAuthSessionUser} refuses it), and
 *   the caller ended the transaction (ADR-017 Decision 4, "One subject per
 *   transaction"). A take never answers it;
 * - `dpop_missing_proof`, `dpop_key_mismatch`: the transaction is bound to a
 *   DPoP key and the round proved none, or another one (FiPA -04 §9.6.1,
 *   #716); the caller answers `invalid_dpop_proof`, and the transaction lives
 *   on;
 * - `dpop_not_bound`: the round proved a DPoP key and the transaction started
 *   without one, so its code could not be bound from round 0 on; it lives on.
 */
export type AuthSessionRejection =
  | 'unknown'
  | 'client_mismatch'
  | 'replay'
  | 'ended'
  | 'rounds_exhausted'
  | 'failures_exhausted'
  | 'subject_mismatch'
  | 'dpop_missing_proof'
  | 'dpop_key_mismatch'
  | 'dpop_not_bound';

/** What {@link takeAuthSession} found. */
export type TakenAuthSession =
  | {
      readonly taken: true;
      /** The state this round works on, its round counted and its address recorded. */
      readonly state: AuthSessionState;
      /** The address the round before asserted, when this round asserts another. */
      readonly previousEndUserIp?: string;
    }
  | {
      readonly taken: false;
      readonly reason: AuthSessionRejection;
      /** The transaction the handle was bound to, when QAuth still knows it. */
      readonly transactionId?: string;
    };

/** A new handle. */
export function mintAuthSessionHandle(): string {
  return randomBytes(HANDLE_BYTES).toString('base64url');
}

/** Whether `value` has the shape of a handle, so a junk value never reaches Redis. */
export function isAuthSessionHandle(value: unknown): value is string {
  return typeof value === 'string' && AUTH_SESSION_HANDLE_PATTERN.test(value);
}

/** What Redis keys a handle by: its SHA-256, hex. */
export function authSessionHandleHash(handle: string): string {
  return createHash('sha256').update(handle).digest('hex');
}

/** The failed answers `step` may take. */
export function authSessionFailureBudget(step: string): number {
  return step === EMAIL_CODE_STEP
    ? AUTH_SESSION_MAX_EMAIL_CODE_FAILURES
    : AUTH_SESSION_MAX_STEP_FAILURES;
}

/** Throw the first error of a `MULTI`, or return its results. */
function assertExecuted(results: [Error | null, unknown][] | null): unknown[] {
  if (results === null) throw new Error('the Redis transaction was discarded');
  const failed = results.find(([error]) => error !== null);
  if (failed) throw failed[0];
  return results.map(([, value]) => value);
}

/** Parse a JSON value read from Redis, or `null` when it is absent or not of `schema`. */
function parseStored<T>(value: string | null, schema: z.ZodType<T>): T | null {
  if (value === null) return null;
  try {
    const parsed = schema.safeParse(JSON.parse(value));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

/**
 * Bind a new handle to `state`: its binding and its state are written, then
 * the transaction's record is pointed at it, all to expire at the
 * transaction's absolute expiry. `null` when the transaction is no longer
 * live, or past its expiry: the round then binds nothing (ADR-017 Decision 6,
 * "a round still in flight then binds no new handle").
 */
async function bindHandle(
  redis: Redis,
  state: AuthSessionState,
  mode: 'NX' | 'XX',
  now: number,
  minted: string = mintAuthSessionHandle()
): Promise<string | null> {
  if (!isAuthSessionHandle(minted))
    throw new Error('an auth_session handle of the wrong shape');
  if (state.expiresAt <= now) return null;
  const handle = minted;
  const handleHash = authSessionHandleHash(handle);
  const record = JSON.stringify(
    transactionRecordSchema.parse({
      handleHash,
      ...(state.userId === undefined ? {} : { userId: state.userId }),
    })
  );
  const stateKey = REDIS_KEYS.AUTH_SESSION(state.realmId, handleHash);
  const binding = JSON.stringify(
    handleBindingSchema.parse({
      transactionId: state.transactionId,
      clientId: state.clientId,
      ...(state.dpopJkt === undefined ? {} : { dpopJkt: state.dpopJkt }),
    })
  );
  const [bound] = assertExecuted(
    await redis
      .multi()
      .set(
        REDIS_KEYS.AUTH_SESSION_HANDLE(state.realmId, handleHash),
        binding,
        'PXAT',
        state.expiresAt,
        'NX'
      )
      .set(
        stateKey,
        JSON.stringify(authSessionStateSchema.parse(state)),
        'PXAT',
        state.expiresAt
      )
      .exec()
  );
  // 256 random bits never collide; a binding already there is a fault.
  if (bound !== 'OK')
    throw new Error('an auth_session handle was minted twice');
  // The record last, and only while it is there: a transaction that ended
  // before this write (a replay, a reset) keeps no state of the new handle,
  // and one that ends after it finds the new handle's state through the
  // record and deletes it. The binding stays, as the burn marker of a handle
  // that no one was given.
  const transactionKey = REDIS_KEYS.AUTH_SESSION_TRANSACTION(
    state.realmId,
    state.transactionId
  );
  const live =
    mode === 'NX'
      ? await redis.set(transactionKey, record, 'PXAT', state.expiresAt, 'NX')
      : await redis.set(transactionKey, record, 'PXAT', state.expiresAt, 'XX');
  if (live !== 'OK') {
    await redis.del(stateKey);
    return null;
  }
  return handle;
}

/**
 * Start a transaction at round 0 and bind its first handle (ADR-017
 * Decision 6). Its lifetime, `ttlSeconds`, runs from `now`; it is
 * `FIRST_PARTY_AUTH_SESSION_TTL`, and a lifetime outside that setting's
 * bounds throws, so the per-user index always outlives the transactions it
 * lists.
 *
 * `handle` is the handle to bind, when the round's answer was built with it
 * already (the FiPA mapper's `newAuthSession`); one is minted otherwise.
 * `userId`, when round 0 already knows whom it signs in, lists the
 * transaction in the user's index first, as {@link attachAuthSessionUser}
 * does. `dpopJkt` is the thumbprint of the DPoP key round 0 proved: every
 * later round must prove the same one. `signIn` is kept with the state, and
 * `failures` counts the failed answers round 0 took already (an eager answer
 * refused).
 */
export async function startAuthSession(
  redis: Redis,
  input: {
    readonly realmId: string;
    readonly clientId: string;
    readonly endUserIp: string;
    readonly ttlSeconds: number;
    readonly now?: number;
    readonly handle?: string;
    readonly userId?: string;
    readonly dpopJkt?: string;
    readonly signIn?: Readonly<Record<string, unknown>>;
    readonly failures?: Readonly<Record<string, number>>;
  }
): Promise<{ readonly handle: string; readonly state: AuthSessionState }> {
  const now = input.now ?? Date.now();
  if (
    !Number.isInteger(input.ttlSeconds) ||
    input.ttlSeconds < FIRST_PARTY_AUTH_SESSION_TTL_MIN_SECONDS ||
    input.ttlSeconds > FIRST_PARTY_AUTH_SESSION_TTL_MAX_SECONDS
  ) {
    throw new RangeError(
      `an auth_session lifetime is ${FIRST_PARTY_AUTH_SESSION_TTL_MIN_SECONDS} to ${FIRST_PARTY_AUTH_SESSION_TTL_MAX_SECONDS} seconds`
    );
  }
  const state = authSessionStateSchema.parse({
    version: AUTH_SESSION_STATE_VERSION,
    transactionId: randomUUID(),
    realmId: input.realmId,
    clientId: input.clientId,
    createdAt: now,
    expiresAt: now + input.ttlSeconds * 1000,
    rounds: 1,
    failures: { ...input.failures },
    endUserIp: input.endUserIp,
    ipChanges: 0,
    ...(input.dpopJkt === undefined ? {} : { dpopJkt: input.dpopJkt }),
    ...(input.signIn === undefined ? {} : { signIn: input.signIn }),
  });
  const started =
    input.userId === undefined
      ? state
      : await attachAuthSessionUser(redis, state, input.userId, now);
  if (started === null)
    throw new Error('a new auth_session transaction signs in nobody yet');
  const handle = await bindHandle(redis, started, 'NX', now, input.handle);
  if (handle === null)
    throw new Error('a new auth_session transaction could not be stored');
  return { handle, state: started };
}

/**
 * Take the state of the round that presents `handle` (ADR-017 Decision 6),
 * in this order:
 *
 * 1. The binding: a handle QAuth does not hold is `unknown`, one bound to
 *    another client is `client_mismatch`, and neither takes anything. Nor
 *    does a round whose DPoP key, `dpopJkt`, is not the one the transaction
 *    is bound to (`dpop_missing_proof`, `dpop_key_mismatch`,
 *    `dpop_not_bound`): whoever holds the handle without the key can neither
 *    use it nor end the transaction with it.
 * 2. The transaction: one no longer live (completed, expired, ended) is
 *    `ended`, with no replay alarm. One whose current handle is another
 *    has burned this one: a `replay`, which ends it.
 * 3. The state, with `GETDEL`. None left: a round still in flight took it,
 *    so this is a `replay` too, which ends the transaction; of concurrent
 *    answers with one handle, only the first is processed. A state past its
 *    expiry is `ended`; one that took all its rounds ends the transaction,
 *    `rounds_exhausted`, and one with a step over its failure budget ends it,
 *    `failures_exhausted`.
 *
 * The transaction is read before the state is taken, so a replay that ends
 * it can only follow the first round's take: that round is processed, and
 * then binds no handle and issues no code. A taken state counts this round
 * and records the end user's address; the round then binds a new handle
 * ({@link bindAuthSession}), or completes ({@link completeAuthSession}), or
 * ends the transaction. A Redis failure throws: the caller refuses the round
 * (ADR-017 Decision 7, fail closed).
 */
export async function takeAuthSession(
  redis: Redis,
  input: {
    readonly realmId: string;
    readonly clientId: string;
    readonly handle: string;
    readonly endUserIp: string;
    /** The thumbprint of the DPoP key this round proved; absent when it proved none. */
    readonly dpopJkt?: string;
    readonly now?: number;
  },
  logger: Pick<FastifyBaseLogger, 'warn'>
): Promise<TakenAuthSession> {
  const now = input.now ?? Date.now();
  if (!isAuthSessionHandle(input.handle))
    return { taken: false, reason: 'unknown' };
  const handleHash = authSessionHandleHash(input.handle);
  const stateKey = REDIS_KEYS.AUTH_SESSION(input.realmId, handleHash);

  const binding = parseStored(
    await redis.get(REDIS_KEYS.AUTH_SESSION_HANDLE(input.realmId, handleHash)),
    handleBindingSchema
  );
  if (binding === null) return { taken: false, reason: 'unknown' };
  const { transactionId } = binding;
  if (binding.clientId !== input.clientId) {
    return { taken: false, reason: 'client_mismatch', transactionId };
  }
  if (binding.dpopJkt !== input.dpopJkt) {
    const reason =
      binding.dpopJkt === undefined
        ? 'dpop_not_bound'
        : input.dpopJkt === undefined
          ? 'dpop_missing_proof'
          : 'dpop_key_mismatch';
    return { taken: false, reason, transactionId };
  }

  /** End the transaction, and answer `reason`, or `ended` when another request ended it first. */
  const end = async (
    reason: AuthSessionRejection
  ): Promise<TakenAuthSession> => {
    const ended = await endAuthSession(redis, input.realmId, transactionId);
    return {
      taken: false,
      reason: ended || reason !== 'replay' ? reason : 'ended',
      transactionId,
    };
  };

  const record = parseStored(
    await redis.get(
      REDIS_KEYS.AUTH_SESSION_TRANSACTION(input.realmId, transactionId)
    ),
    transactionRecordSchema
  );
  if (record === null) {
    // A state a bind wrote while its transaction ended can only be dropped.
    await redis.del(stateKey);
    return { taken: false, reason: 'ended', transactionId };
  }
  if (record.handleHash !== handleHash) return end('replay');

  const stored = await redis.getdel(stateKey);
  if (stored === null) return end('replay');
  const state = parseStored(stored, authSessionStateSchema);
  if (
    state === null ||
    state.transactionId !== transactionId ||
    state.realmId !== input.realmId ||
    state.clientId !== input.clientId ||
    state.dpopJkt !== binding.dpopJkt
  ) {
    logger.warn(
      { transactionId },
      'An auth_session state could not be read; its transaction ends'
    );
    return end('ended');
  }
  if (state.expiresAt <= now) return end('ended');
  if (state.rounds >= AUTH_SESSION_MAX_ROUNDS) return end('rounds_exhausted');
  if (
    Object.entries(state.failures).some(
      ([step, failures]) => failures > authSessionFailureBudget(step)
    )
  ) {
    return end('failures_exhausted');
  }

  const moved = state.endUserIp !== input.endUserIp;
  return {
    taken: true,
    state: {
      ...state,
      rounds: state.rounds + 1,
      endUserIp: input.endUserIp,
      ipChanges: moved ? state.ipChanges + 1 : state.ipChanges,
    },
    ...(moved ? { previousEndUserIp: state.endUserIp } : {}),
  };
}

/**
 * Count a failed answer to `step` in a taken state. `exhausted` when the
 * step has now taken more than its budget
 * ({@link authSessionFailureBudget}): the round then ends the transaction
 * and answers `invalid_session` (`failures_exhausted`), so the fourth wrong
 * answer to one step ends it. `step` is the step the server asked for, never
 * one the request names, so no client spreads a budget over steps of its own
 * making.
 */
export function countAuthSessionFailure(
  state: AuthSessionState,
  step: string
): { readonly state: AuthSessionState; readonly exhausted: boolean } {
  const failures = (state.failures[step] ?? 0) + 1;
  return {
    state: { ...state, failures: { ...state.failures, [step]: failures } },
    exhausted: failures > authSessionFailureBudget(step),
  };
}

/**
 * Bind the next round's handle to a taken state (burn first, then bind).
 * `null` when the transaction ended while the round was in flight, or ran
 * past its expiry: the round then answers `invalid_session` and sends no
 * handle. `handle` is the one to bind, when the round's answer was built with
 * it already; one is minted otherwise.
 */
export async function bindAuthSession(
  redis: Redis,
  state: AuthSessionState,
  now: number = Date.now(),
  handle?: string
): Promise<string | null> {
  return bindHandle(redis, state, 'XX', now, handle);
}

/**
 * Record the user a taken state signs in, and list its transaction in the
 * user's index, so a reset ends it ({@link endUserAuthSessions}). `null` when
 * the transaction already signs in another user: the caller ends it.
 */
export async function attachAuthSessionUser(
  redis: Redis,
  state: AuthSessionState,
  userId: string,
  now: number = Date.now()
): Promise<AuthSessionState | null> {
  if (state.userId !== undefined && state.userId !== userId) return null;
  const index = REDIS_KEYS.AUTH_SESSION_USER_INDEX(state.realmId, userId);
  assertExecuted(
    await redis
      .multi()
      .zremrangebyscore(index, '-inf', now)
      .zadd(index, state.expiresAt, state.transactionId)
      .pexpireat(index, state.expiresAt + AUTH_SESSION_MAX_TTL_MS)
      .exec()
  );
  return { ...state, userId };
}

/**
 * End a transaction for its code (ADR-017 Decision 6): the handle the round
 * took was the last. `false` when the transaction ended while the round was
 * in flight: the round then issues no code.
 */
export async function completeAuthSession(
  redis: Redis,
  state: AuthSessionState
): Promise<boolean> {
  return endAuthSession(
    redis,
    state.realmId,
    state.transactionId,
    state.userId
  );
}

/**
 * End a live transaction: its record, its current state and its entry in
 * its user's index go. `false` when it was not live.
 */
export async function endAuthSession(
  redis: Redis,
  realmId: string,
  transactionId: string,
  userId?: string
): Promise<boolean> {
  const record = await redis.getdel(
    REDIS_KEYS.AUTH_SESSION_TRANSACTION(realmId, transactionId)
  );
  if (record === null) return false;
  const parsed = parseStored(record, transactionRecordSchema);
  const owner = parsed?.userId ?? userId;
  const cleanup = redis.multi();
  if (parsed !== null)
    cleanup.del(REDIS_KEYS.AUTH_SESSION(realmId, parsed.handleHash));
  if (owner !== undefined) {
    cleanup.zrem(
      REDIS_KEYS.AUTH_SESSION_USER_INDEX(realmId, owner),
      transactionId
    );
  }
  assertExecuted(await cleanup.exec());
  return true;
}

/**
 * End every live transaction of a user (ADR-017 Decision 8: a password reset
 * ends every live `auth_session`), but `except`, the transaction of the
 * round that runs the reset, if any. Returns how many it ended. A failure to
 * end one transaction does not stop the others: the failures are thrown
 * together at the end, as an `AggregateError`.
 */
export async function endUserAuthSessions(
  redis: Redis,
  realmId: string,
  userId: string,
  options: { readonly except?: string; readonly now?: number } = {}
): Promise<number> {
  const now = options.now ?? Date.now();
  const index = REDIS_KEYS.AUTH_SESSION_USER_INDEX(realmId, userId);
  const listed = await redis.zrangebyscore(index, now, '+inf');
  let ended = 0;
  const failures: unknown[] = [];
  for (const transactionId of listed) {
    if (transactionId === options.except) continue;
    try {
      if (await endAuthSession(redis, realmId, transactionId, userId))
        ended += 1;
      await redis.zrem(index, transactionId);
    } catch (error) {
      failures.push(error);
    }
  }
  try {
    await redis.zremrangebyscore(index, '-inf', now);
  } catch (error) {
    failures.push(error);
  }
  if (failures.length > 0) {
    throw new AggregateError(
      failures,
      `${failures.length} step(s) of ending a user's auth_session transactions failed`
    );
  }
  return ended;
}

/**
 * The transaction each request's round works on, set once the round took its
 * handle: a reset that round runs spares its own transaction
 * ({@link endUserAuthSessions}).
 */
const roundTransactions = new WeakMap<FastifyRequest, string>();

/** Record that `request`'s round works on `transactionId`. */
export function markAuthSessionRound(
  request: FastifyRequest,
  transactionId: string
): void {
  roundTransactions.set(request, transactionId);
}

/** The transaction `request`'s round works on, if it took a handle. */
export function authSessionRoundOf(
  request: FastifyRequest | undefined
): string | undefined {
  return request === undefined ? undefined : roundTransactions.get(request);
}
