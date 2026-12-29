import { createHash, randomBytes } from 'node:crypto';

import {
  checkLadderPolicy,
  EMAIL_CODE_LADDER_POLICY,
  type IdentifierDigest,
  KNOWN_IP_SKIP_WINDOW_MS,
  type LadderCounter,
  type LadderHook,
  type LadderPolicy,
  type LadderReservation,
  type LadderSettlement,
  type LadderSubject,
  type LadderVerdict,
  NOTHING_DUE,
  PASSWORD_LADDER_POLICY,
  RECOVERY_CODE_LADDER_POLICY,
  TOTP_LADDER_POLICY,
} from '@qauth-labs/server-sign-in-engine';

/**
 * THE PER-ACCOUNT FAILURE LADDER IN REDIS (PRO-12, #615; ADR-017 Decision 7,
 * NIST SP 800-63B-4 §3.2.2).
 *
 * Every counter that gates a verification is reserved before the verifier
 * runs, by one atomic store operation: a Redis script reads the counter's
 * wait, refuses an attempt that falls inside it (neither verified nor
 * counted), and otherwise counts the attempt as a failure and sets the next
 * wait. Parallel attempts against one account, each in its own transaction,
 * so meet the same ladder as attempts sent one at a time. The attempt is then
 * settled: a success of the authenticator clears its counter and no other, a
 * counter of failures alone takes the attempt back, and a failure stays
 * counted and says whether the hard action is due.
 *
 * Keys hold no address. A counter is keyed on the identifier's keyed HMAC
 * (realm and normalised identifier, whether or not an account holds it) and
 * the counter: a factor, or `email_code` for the wrong email codes (#638,
 * ADR-017 Decision 7: the same key, a separate counter); the end-user IPs
 * known to an account are kept as their own keyed HMACs, never as addresses:
 *
 * - `sign-in-ladder:{<realm id>:<identifier HMAC>}:<counter>`: a hash of the
 *   run's consecutive counted failures (`n`), until when an attempt waits
 *   (`until`, epoch ms) and how long that wait was when it was set (`w`, ms),
 *   the run's id (`run`) and, once one came from a known
 *   IP, how many of them did (`k`, #968), kept after the last counted
 *   failure `freeRetentionMs` while `n` is below `longRetentionFrom` and
 *   `retentionMs` once it is not (#969): a spray that tries each made-up
 *   identifier a few times ages out in 2 days, and an account under attack
 *   keeps its run. The retention follows the count alone, so it is the same
 *   whether or not an account holds the identifier;
 * - `sign-in-ladder:{<realm id>:<identifier HMAC>}:known-ips`: a sorted set of
 *   end-user IP HMACs, scored by their last successful sign-in to the
 *   account. The ladder only writes it; the send caps read it
 *   ({@link knownEndUserIp}) to tell who still gets a mail;
 * - `sign-in-ladder:{<realm id>:ip:<IP HMAC>}:known`: a hash of the last
 *   successful sign-in from the IP to any account of the realm (`seen`), and,
 *   for each counter, the waits the IP skipped (`<counter>:n`) since when
 *   (`<counter>:since`). An IP known in the realm skips the wait of any
 *   identifier alike, so its answers do not depend on whether an account
 *   holds one. It skips `knownIpDailySkips` waits a day over all of them, and
 *   only while fewer than `knownIpFreeFailures` of the run's counted failures
 *   came from known IPs (the counter's `k`), since many clients may share it
 *   (#968);
 * - `sign-in-ladder:{<realm id>:user:<user id>}:recovery_code`: the wrong
 *   recovery codes of an account (#649, ADR-017 Decision 8), keyed on the
 *   user rather than an identifier, so every identifier of the account,
 *   every transaction and every IP meet one counter. Its ladder knows no IP
 *   (`knownIpMs` 0), so its known-IP key is never written. A user part, as an
 *   IP's, holds a `:`, which no HMAC does, so it never meets an identifier's key;
 * - `sign-in-ladder:{<realm id>:user:<user id>}:totp`: the wrong TOTP codes
 *   of an account (#653, ADR-017 Decision 7's second-factor row), keyed the
 *   same way and with no known IP either. A binding ends its run
 *   ({@link RedisFailureLadder.resetAccount}): the count was of the old
 *   secret.
 *
 * The braces are a Redis Cluster hash tag: both keys of an account sit in one
 * slot, so one script may write both. An IP's key sits in a slot of its own,
 * so scripts of their own read and write it.
 *
 * The password's ladder is the realm's (`realmLadderPolicyOf`, #1603): its admins
 * may make it stricter than `PASSWORD_LADDER_POLICY`, never looser.
 *
 * Fail closed: every Redis call is bounded by `timeoutMs`, and any error or
 * timeout of a reservation rejects, which the engine and the account API
 * turn into a refused round before any credential is checked.
 */

/** The prefix of every ladder key. */
export const LADDER_KEY_PREFIX = 'sign-in-ladder';

/** How long a Redis call of the ladder may take before the round is refused, in ms. */
export const LADDER_REDIS_TIMEOUT_MS = 2_000;

/** The most end-user IPs an account keeps known; the oldest goes first. */
export const LADDER_MAX_KNOWN_IPS = 16;

/** What the ladder needs of the Redis client (ioredis), by shape. */
export interface LadderRedis {
  evalsha(
    sha: string,
    numKeys: number,
    ...args: (string | number)[]
  ): Promise<unknown>;
  eval(
    script: string,
    numKeys: number,
    ...args: (string | number)[]
  ): Promise<unknown>;
  hget(key: string, field: string): Promise<string | null>;
  del(...keys: string[]): Promise<number>;
}

/** Options of {@link createRedisFailureLadder}. */
export interface RedisFailureLadderOptions {
  /**
   * The keyed HMAC an end-user IP is kept known under, in the realm: the
   * identifier HMAC's derivation under a label of its own, so a reader of
   * Redis learns no address.
   */
  readonly ipDigest: IdentifierDigest;
  /**
   * The rules of each counter's ladder; a counter without one is refused
   * (fail closed). The password's and the email codes' by default.
   */
  readonly policies?: Partial<Record<LadderCounter, LadderPolicy>>;
  /**
   * The password ladder of a realm (#1603, ADR-017 Decision 7), in place of
   * the one `policies` holds: read for every reservation of the password's
   * counter and every soft threshold asked of it, so a change an admin saves
   * reaches the next attempt. It is asked about the realm alone, never the
   * identifier, so the ladder is the same whether or not an account holds it.
   * A read that fails, and a policy that cannot hold, reject the call, and the
   * round is refused before any credential is checked. No other counter
   * follows the realm.
   */
  readonly realmLadderPolicyOf?: (realmId: string) => Promise<LadderPolicy>;
  /** The clock, in epoch ms. `Date.now` by default. */
  readonly now?: () => number;
  /** How long one Redis call may take. {@link LADDER_REDIS_TIMEOUT_MS} by default. */
  readonly timeoutMs?: number;
}

/** The ladder, and what the owner's reset (#642) needs of it. */
export interface RedisFailureLadder extends LadderHook {
  /** End the run of `factor` for the identifier: the owner's reset clears the password's (#642). */
  reset(input: {
    readonly realmId: string;
    readonly identifierHmac: string;
    readonly factor: LadderCounter;
  }): Promise<void>;
  /**
   * End the run of a counter of the account (the recovery codes' or the
   * TOTP's): a new TOTP's binding clears the old one's count (#653).
   */
  resetAccount(input: {
    readonly realmId: string;
    readonly userId: string;
    readonly factor: LadderCounter;
  }): Promise<void>;
}

/**
 * Reserve an attempt. KEYS: the counter. ARGV: now, freeFailures, firstWaitMs,
 * maxWaitMs, retentionMs, freeRetentionMs, whether the IP is known (`1`/`0`),
 * knownIpFreeFailures, whether the attempt holds a skip of its IP (`1`/`0`), a
 * new run id, longRetentionFrom. Returns `{0, ms left}` for an attempt inside
 * the wait, `{2, ms left}` for one inside it that a skip of its IP
 * ({@link SKIP_WAIT_SCRIPT}) would take past it, `{1, n, run}`
 * for a counted one. A known IP skips the wait only while fewer than
 * knownIpFreeFailures of the run's counted failures came from known IPs
 * (`k`, written only once one has); from then on it waits as any other
 * address does (#968). A counted attempt keeps the counter
 * `freeRetentionMs` while `n` is below longRetentionFrom and `retentionMs` from
 * then on.
 *
 * A wait that is running is never longer than the longest one of now: when a
 * realm shortened it (#1603), the excess of the stored wait's length (`w`) is
 * taken off its end. A wait set by a release that stored no length runs as it
 * was set.
 *
 * Redis runs scripts on Lua 5.1: numbers are doubles (an epoch in ms is exact
 * well past 2^50), a missing hash field reads as `false`, and a number a
 * script returns becomes an integer reply.
 */
export const RESERVE_SCRIPT = `
local now = tonumber(ARGV[1])
local free = tonumber(ARGV[2])
local first = tonumber(ARGV[3])
local longest = tonumber(ARGV[4])
local retention = tonumber(ARGV[5])
local freeRetention = tonumber(ARGV[6])
local known = ARGV[7] == '1'
local knownFree = tonumber(ARGV[8])
local skip = ARGV[9] == '1'
local longFrom = tonumber(ARGV[11])
local state = redis.call('HMGET', KEYS[1], 'n', 'until', 'run', 'k', 'w')
local n = tonumber(state[1]) or 0
local waitUntil = tonumber(state[2]) or 0
local excess = (tonumber(state[5]) or 0) - longest
if excess > 0 then waitUntil = waitUntil - excess end
local run = state[3]
if not run then run = ARGV[10] end
local k = tonumber(state[4]) or 0
if waitUntil > now then
  if not (known and k < knownFree) then return {0, waitUntil - now} end
  if not skip then return {2, waitUntil - now} end
end
n = n + 1
local wait = 0
if n >= free then
  local doublings = n - free
  if doublings >= 40 then
    wait = longest
  else
    wait = math.min(first * 2 ^ doublings, longest)
  end
end
local nextUntil = now + wait
if nextUntil < waitUntil then nextUntil = waitUntil end
redis.call('HSET', KEYS[1], 'n', n, 'until', nextUntil, 'run', run, 'w', nextUntil - now)
if known then redis.call('HINCRBY', KEYS[1], 'k', 1) end
if n >= longFrom then
  redis.call('PEXPIRE', KEYS[1], retention)
else
  redis.call('PEXPIRE', KEYS[1], freeRetention)
end
return {1, n, run}
`;

/**
 * Settle a success. KEYS: the counter, the known-IP set. ARGV: now, the
 * policy's onSuccess (`clear` or `withdraw`), the reservation's run id,
 * knownIpMs, the IP's HMAC (empty for none), the most known IPs kept.
 * Both act on the reservation's own run only: `clear` ends it, `withdraw`
 * takes this attempt back from it. A run another success already ended, and
 * a run begun since, stay as they are, so a success that settles late never
 * wipes failures counted after it. A withdrawn attempt leaves `k` as it is:
 * the known-IP bound it used stays used. The IP becomes known either way,
 * the stalest dropped past the cap.
 */
export const SETTLE_SUCCESS_SCRIPT = `
local now = tonumber(ARGV[1])
if redis.call('HGET', KEYS[1], 'run') == ARGV[3] then
  if ARGV[2] == 'clear' then
    redis.call('DEL', KEYS[1])
  else
    local n = redis.call('HINCRBY', KEYS[1], 'n', -1)
    if n <= 0 then redis.call('DEL', KEYS[1]) end
  end
end
local knownMs = tonumber(ARGV[4])
if knownMs > 0 and ARGV[5] ~= '' then
  redis.call('ZADD', KEYS[2], now, ARGV[5])
  redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now - knownMs)
  local excess = redis.call('ZCARD', KEYS[2]) - tonumber(ARGV[6])
  if excess > 0 then redis.call('ZREMRANGEBYRANK', KEYS[2], 0, excess - 1) end
  redis.call('PEXPIRE', KEYS[2], knownMs)
end
return 1
`;

/**
 * Make an end-user IP known in the realm. KEYS: the IP's hash. ARGV: now,
 * knownIpMs. The waits it skipped stay counted: a success gives none back.
 */
export const REMEMBER_IP_SCRIPT = `
redis.call('HSET', KEYS[1], 'seen', ARGV[1])
redis.call('PEXPIRE', KEYS[1], ARGV[2])
return 1
`;

/**
 * Take one skipped wait of a known IP. KEYS: the IP's hash. ARGV: now,
 * knownIpMs, knownIpDailySkips, the window the skips are counted over, the
 * counter. Returns 1 when the IP is known and has one left, 0 otherwise.
 */
export const SKIP_WAIT_SCRIPT = `
local now = tonumber(ARGV[1])
local fn, fsince = ARGV[5] .. ':n', ARGV[5] .. ':since'
local state = redis.call('HMGET', KEYS[1], 'seen', fn, fsince)
if not state[1] or now - tonumber(state[1]) >= tonumber(ARGV[2]) then return 0 end
local n = tonumber(state[2]) or 0
local since = tonumber(state[3])
if not since or now - since >= tonumber(ARGV[4]) then
  n = 0
  since = now
end
if n >= tonumber(ARGV[3]) then return 0 end
redis.call('HSET', KEYS[1], fn, n + 1, fsince, string.format('%.0f', since))
return 1
`;

const sha1 = (script: string) =>
  createHash('sha1').update(script).digest('hex');
export const RESERVE_SCRIPT_SHA = sha1(RESERVE_SCRIPT);
export const SETTLE_SUCCESS_SCRIPT_SHA = sha1(SETTLE_SUCCESS_SCRIPT);
export const REMEMBER_IP_SCRIPT_SHA = sha1(REMEMBER_IP_SCRIPT);
export const SKIP_WAIT_SCRIPT_SHA = sha1(SKIP_WAIT_SCRIPT);

/** The counter key of one counter (a factor, or the email codes) of one identifier in one realm. */
export function ladderCounterKey(
  realmId: string,
  identifierHmac: string,
  factor: LadderCounter
) {
  return `${LADDER_KEY_PREFIX}:{${realmId}:${identifierHmac}}:${factor}`;
}

/** The known-IP key of one identifier in one realm. */
export function ladderKnownIpsKey(realmId: string, identifierHmac: string) {
  return `${LADDER_KEY_PREFIX}:{${realmId}:${identifierHmac}}:known-ips`;
}

/** The key of what one end-user IP did in one realm, by the IP's keyed HMAC. */
export function ladderNetworkKey(realmId: string, endUserIpHmac: string) {
  return `${LADDER_KEY_PREFIX}:{${realmId}:ip:${endUserIpHmac}}:known`;
}

/** The counter key of one counter of one account (the recovery codes', #649) in one realm. */
export function ladderAccountCounterKey(
  realmId: string,
  userId: string,
  factor: LadderCounter
) {
  return ladderCounterKey(realmId, `user:${userId}`, factor);
}

/**
 * The counters keyed on the account rather than an identifier: the wrong
 * recovery codes (#649) and TOTP codes (#653), shared by every identifier of
 * the account.
 */
const ACCOUNT_COUNTERS: ReadonlySet<LadderCounter> = new Set<LadderCounter>([
  'recovery_code',
  'totp',
]);

/** What a key part may hold: a realm id or an HMAC, so no caller can splice another key. */
const KEY_PART = /^[A-Za-z0-9_-]{1,64}$/;

/** A Redis call bounded by `ms`: a call that takes longer rejects, and its late answer is dropped. */
async function bounded<T>(
  call: Promise<T>,
  ms: number,
  what: string
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`sign-in ladder: ${what} timed out`)),
      ms
    );
  });
  call.catch(() => undefined);
  try {
    return await Promise.race([call, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** Whether a Redis error says the script is not cached on the server. */
function isNoScript(error: unknown): boolean {
  return error instanceof Error && error.message.startsWith('NOSCRIPT');
}

/**
 * The failure ladder over Redis. A reservation is one script call, after a
 * read of its IP's last sign-in; one that skips a wait takes the skip and
 * reserves again. A failure of a factor with a hard ceiling makes one more
 * read, once the run has reached the ceiling.
 */
export function createRedisFailureLadder(
  redis: LadderRedis,
  options: RedisFailureLadderOptions
): RedisFailureLadder {
  const policies: Partial<Record<LadderCounter, LadderPolicy>> = Object.freeze({
    ...(options.policies ?? {
      password: PASSWORD_LADDER_POLICY,
      email_code: EMAIL_CODE_LADDER_POLICY,
      recovery_code: RECOVERY_CODE_LADDER_POLICY,
      totp: TOTP_LADDER_POLICY,
    }),
  });
  for (const policy of Object.values(policies))
    if (policy !== undefined) checkLadderPolicy(policy);
  const now = options.now ?? (() => Date.now());
  const timeoutMs = options.timeoutMs ?? LADDER_REDIS_TIMEOUT_MS;

  /** The rules of a counter in a realm, or `undefined` for a counter without a ladder. */
  const policyOf = async (
    realmId: string,
    factor: LadderCounter
  ): Promise<LadderPolicy | undefined> => {
    const policy = policies[factor];
    if (
      factor !== 'password' ||
      policy === undefined ||
      options.realmLadderPolicyOf === undefined
    ) {
      return policy;
    }
    return checkLadderPolicy(await options.realmLadderPolicyOf(realmId));
  };

  const run = async (
    script: string,
    sha: string,
    keys: readonly string[],
    args: readonly (string | number)[],
    what: string
  ): Promise<unknown> =>
    bounded(
      (async () => {
        try {
          return await redis.evalsha(sha, keys.length, ...keys, ...args);
        } catch (error) {
          // A Redis restarted or flushed since: load the script with the call.
          if (!isNoScript(error)) throw error;
          return redis.eval(script, keys.length, ...keys, ...args);
        }
      })(),
      timeoutMs,
      what
    );

  const keyParts = (realmId: string, identifierHmac: string) => {
    if (!KEY_PART.test(realmId) || !KEY_PART.test(identifierHmac)) {
      throw new Error(
        'sign-in ladder: a realm id or an identifier HMAC out of shape'
      );
    }
  };

  /**
   * The key part of a counter's subject: the identifier HMAC, or `user:` and
   * the user id for a counter of the account (#649). A counter is keyed on
   * the one its ladder names, never on the other (fail closed).
   */
  const subjectPart = (
    realmId: string,
    subject: LadderSubject,
    factor: LadderCounter
  ): string => {
    const { identifierHmac, userId } = subject;
    if (ACCOUNT_COUNTERS.has(factor)) {
      if (userId === undefined || identifierHmac !== undefined) {
        throw new Error(
          `sign-in ladder: the ${factor} counter is the account's`
        );
      }
      if (!KEY_PART.test(realmId) || !KEY_PART.test(userId)) {
        throw new Error('sign-in ladder: a realm id or a user id out of shape');
      }
      return `user:${userId}`;
    }
    if (identifierHmac === undefined || userId !== undefined) {
      throw new Error(
        `sign-in ladder: the ${factor} counter is an identifier's`
      );
    }
    keyParts(realmId, identifierHmac);
    return identifierHmac;
  };

  async function reserve(
    input: LadderSubject & {
      readonly realmId: string;
      readonly factor: LadderCounter;
      readonly endUserIp?: string;
    }
  ): Promise<LadderVerdict> {
    const { realmId, factor, endUserIp } = input;
    if (policies[factor] === undefined)
      throw new Error(`sign-in ladder: no ladder for ${factor}`);
    const part = subjectPart(realmId, input, factor);
    const policy = await policyOf(realmId, factor);
    if (policy === undefined)
      throw new Error(`sign-in ladder: no ladder for ${factor}`);
    const counter = ladderCounterKey(realmId, part, factor);
    const known = ladderKnownIpsKey(realmId, part);
    const ip =
      policy.knownIpMs > 0 && endUserIp !== undefined && endUserIp !== ''
        ? await options.ipDigest({ realmId, identifier: endUserIp })
        : '';
    const network = ip === '' ? undefined : ladderNetworkKey(realmId, ip);
    const knownIp =
      network !== undefined &&
      signedInLately(
        await bounded(redis.hget(network, 'seen'), timeoutMs, 'known IP'),
        now(),
        policy.knownIpMs
      );
    const newRun = randomBytes(12).toString('base64url');
    const reserveWith = async (skip: boolean): Promise<unknown[]> => {
      const reply = await run(
        RESERVE_SCRIPT,
        RESERVE_SCRIPT_SHA,
        [counter],
        [
          now(),
          policy.freeFailures,
          policy.firstWaitMs,
          policy.maxWaitMs,
          policy.retentionMs,
          policy.freeRetentionMs,
          knownIp ? 1 : 0,
          policy.knownIpFreeFailures,
          skip ? 1 : 0,
          newRun,
          policy.longRetentionFrom,
        ],
        'reserve'
      );
      if (!Array.isArray(reply))
        throw new Error('sign-in ladder: a reservation answered no list');
      return reply as unknown[];
    };
    let reply = await reserveWith(false);
    if (reply[0] === 2 && network !== undefined) {
      const skipped = await run(
        SKIP_WAIT_SCRIPT,
        SKIP_WAIT_SCRIPT_SHA,
        [network],
        [
          now(),
          policy.knownIpMs,
          policy.knownIpDailySkips,
          KNOWN_IP_SKIP_WINDOW_MS,
          factor,
        ],
        'skip a wait'
      );
      reply = skipped === 1 ? await reserveWith(true) : [0, reply[1]];
    }
    const [kind, value, runId] = reply;
    if (kind === 0 && typeof value === 'number' && value > 0) {
      return Object.freeze({
        kind: 'wait',
        retryAfterSeconds: Math.ceil(value / 1000),
      });
    }
    if (kind !== 1 || typeof value !== 'number' || typeof runId !== 'string') {
      throw new Error('sign-in ladder: a reservation answered out of shape');
    }
    const failures = value;
    let settled = false;
    const reservation: LadderReservation = {
      kind: 'reserved',
      async settle(outcome, options): Promise<LadderSettlement> {
        if (settled)
          throw new Error('sign-in ladder: a reservation settled twice');
        settled = true;
        if (outcome === 'success') {
          // An empty IP HMAC records no known IP: the script skips it.
          const remembered = options?.rememberIp === false ? '' : ip;
          // Known in the realm first: an IP an account knows is then always
          // known in its realm, for as long at least.
          if (remembered !== '' && network !== undefined) {
            await run(
              REMEMBER_IP_SCRIPT,
              REMEMBER_IP_SCRIPT_SHA,
              [network],
              [now(), policy.knownIpMs],
              'settle'
            );
          }
          await run(
            SETTLE_SUCCESS_SCRIPT,
            SETTLE_SUCCESS_SCRIPT_SHA,
            [counter, known],
            [
              now(),
              policy.onSuccess,
              runId,
              policy.knownIpMs,
              remembered,
              LADDER_MAX_KNOWN_IPS,
            ],
            'settle'
          );
          return NOTHING_DUE;
        }
        if (outcome === 'withdrawn') {
          // Taken back as a `withdraw` success is, with no IP made known. A
          // wait the reservation set stays.
          await run(
            SETTLE_SUCCESS_SCRIPT,
            SETTLE_SUCCESS_SCRIPT_SHA,
            [counter, known],
            [
              now(),
              'withdraw',
              runId,
              policy.knownIpMs,
              '',
              LADDER_MAX_KNOWN_IPS,
            ],
            'settle'
          );
          return NOTHING_DUE;
        }
        // A failure stays counted. The hard action is due only when this
        // failure counted at the ceiling, in a run no success has ended since.
        if (policy.hardCeiling === null || failures < policy.hardCeiling)
          return NOTHING_DUE;
        const current = await bounded(
          redis.hget(counter, 'run'),
          timeoutMs,
          'settle'
        );
        return current === runId
          ? Object.freeze({ ceilingReached: true })
          : NOTHING_DUE;
      },
    };
    return Object.freeze(reservation);
  }

  const ladder: RedisFailureLadder = {
    reserve,
    // A counter at or past its free failures makes its next attempt wait:
    // the soft threshold that asks for the bot challenge (#643). A counter
    // without a ladder counts nothing, so it never crosses one.
    async softThreshold(input) {
      const { realmId, counters } = input;
      const read = await Promise.all(
        counters.map(async (factor) => {
          if (policies[factor] === undefined)
            return { policy: undefined, value: null };
          const counter = ladderCounterKey(
            realmId,
            subjectPart(realmId, input, factor),
            factor
          );
          const [policy, value] = await Promise.all([
            policyOf(realmId, factor),
            bounded(redis.hget(counter, 'n'), timeoutMs, 'soft threshold'),
          ]);
          return { policy, value };
        })
      );
      let soft = false;
      for (const { policy, value } of read) {
        if (policy === undefined || value === null) continue;
        const failures = Number(value);
        if (!Number.isSafeInteger(failures) || failures < 0) {
          throw new Error('sign-in ladder: a counter answered out of shape');
        }
        if (failures >= policy.freeFailures) soft = true;
      }
      return soft;
    },
    async reset({ realmId, identifierHmac, factor }) {
      keyParts(realmId, identifierHmac);
      await bounded(
        redis.del(ladderCounterKey(realmId, identifierHmac, factor)),
        timeoutMs,
        'reset'
      );
    },
    async resetAccount({ realmId, userId, factor }) {
      const part = subjectPart(realmId, { userId }, factor);
      await bounded(
        redis.del(ladderCounterKey(realmId, part, factor)),
        timeoutMs,
        'reset'
      );
    },
  };
  return Object.freeze(ladder);
}

/** Whether a stored last sign-in (epoch ms) is within `knownIpMs` of `at`. */
function signedInLately(
  stored: string | null,
  at: number,
  knownIpMs: number
): boolean {
  if (stored === null || knownIpMs <= 0) return false;
  const lastSignIn = Number(stored);
  return Number.isFinite(lastSignIn) && lastSignIn > at - knownIpMs;
}

/** What {@link knownEndUserIp} needs of the Redis client (ioredis), by shape. */
export interface KnownIpRedis {
  zscore(key: string, member: string): Promise<string | null>;
  hget(key: string, field: string): Promise<string | null>;
}

/** What {@link knownEndUserIp} asks about. */
export interface KnownIpQuery {
  readonly realmId: string;
  readonly identifierHmac: string;
  /** The end-user IP's keyed HMAC, as the ladder keeps it (`END_USER_IP_HMAC_LABEL`). */
  readonly endUserIpHmac: string;
  /** How long a successful sign-in keeps an IP known. The password ladder's by default. */
  readonly knownIpMs?: number;
  /** The clock, in epoch ms. `Date.now` by default. */
  readonly now?: () => number;
  /** How long the Redis calls may take. {@link LADDER_REDIS_TIMEOUT_MS} by default. */
  readonly timeoutMs?: number;
}

/** Who signed in from an end-user IP lately. */
export interface KnownEndUserIp {
  /** Somebody of the realm: what an answer may depend on. */
  readonly inRealm: boolean;
  /**
   * The identifier's own account, never without `inRealm`: it may decide
   * what is mailed, and never what is answered.
   */
  readonly toAccount: boolean;
}

/**
 * Who signed in from an end-user IP within `knownIpMs` (ADR-017 Decision 7),
 * as the ladder's settle recorded it. The send caps (#637) read it. It reads
 * two values and writes nothing.
 *
 * Any error or timeout rejects, so the caller fails closed: a send cap that
 * cannot tell refuses no one an exemption it did not prove.
 */
export async function knownEndUserIp(
  redis: KnownIpRedis,
  query: KnownIpQuery
): Promise<KnownEndUserIp> {
  const { realmId, identifierHmac, endUserIpHmac } = query;
  if (
    !KEY_PART.test(realmId) ||
    !KEY_PART.test(identifierHmac) ||
    !KEY_PART.test(endUserIpHmac)
  ) {
    throw new Error('sign-in ladder: a realm id or an HMAC out of shape');
  }
  const knownIpMs = query.knownIpMs ?? PASSWORD_LADDER_POLICY.knownIpMs;
  if (knownIpMs <= 0) return { inRealm: false, toAccount: false };
  const [realmSeen, accountSeen] = await bounded(
    Promise.all([
      redis.hget(ladderNetworkKey(realmId, endUserIpHmac), 'seen'),
      redis.zscore(ladderKnownIpsKey(realmId, identifierHmac), endUserIpHmac),
    ]),
    query.timeoutMs ?? LADDER_REDIS_TIMEOUT_MS,
    'known IP'
  );
  const at = (query.now ?? Date.now)();
  const inRealm = signedInLately(realmSeen, at, knownIpMs);
  return {
    inRealm,
    toAccount: inRealm && signedInLately(accountSeen, at, knownIpMs),
  };
}
