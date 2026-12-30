import { asDpopKey, type DpopKey } from '../dpop.js';
import { randomToken } from '../encoding.js';
import {
  LOCK_SCRIPT,
  type SessionRedisClient,
  UNLOCK_SCRIPT,
} from '../session-store.js';
import { isStepName, type StepView } from './steps.js';

/**
 * Where first-party sign-ins and their tokens live (#717, ADR-017 Decisions 1
 * and 13): one record per `sessionKey`, on the backend and nowhere else. The
 * app never sees what is in it: not the `auth_session` handle, not the PKCE
 * verifier, not a token.
 */

/**
 * The format of a stored record. A breaking change raises the rc number (ADR-018 §5).
 *
 * @experimental
 */
export const FIRST_PARTY_RECORD_FORMAT = 'qauth-first-party/1-rc.0';

/**
 * What one authorization request keeps until its code is redeemed.
 *
 * @experimental
 */
export interface PendingRequest {
  /** The PKCE verifier of the request. */
  readonly codeVerifier: string;
  /** The OpenID Connect nonce, when the scope holds `openid`. */
  readonly nonce?: string;
  readonly scope: string;
  readonly resource?: string;
  /** Where a browser leg returns to. */
  readonly redirectUri: string;
  /** When it can no longer finish, in Unix seconds. */
  readonly expiresAt: number;
}

/**
 * A sign-in in progress at the authorization challenge endpoint.
 *
 * @experimental
 */
export interface PendingSignIn extends PendingRequest {
  /** The `auth_session` handle of the next round: good for one request, never sent to the app. */
  readonly authSession: string;
  /** The step the last answer asked for: the only answers sent are to it or its alternatives. */
  readonly step: StepView;
  /** Whether it is a registration: its browser leg starts one too. */
  readonly register: boolean;
  /** The DPoP key of its rounds, and of the code and the tokens. */
  readonly dpop?: DpopKey;
  /** The email address, once the app gave it. */
  readonly identifier?: string;
}

/**
 * A browser leg in progress.
 *
 * @experimental
 */
export interface PendingWebLeg extends PendingRequest {
  /** The `state` its response must carry. */
  readonly state: string;
}

/**
 * The tokens of a finished sign-in.
 *
 * @experimental
 */
export interface FirstPartyTokens {
  readonly accessToken: string;
  /** `Bearer`, or `DPoP` for tokens bound to the key in `dpop`. */
  readonly tokenType: string;
  readonly expiresAt?: number;
  readonly refreshToken?: string;
  readonly scope?: string;
  readonly dpop?: DpopKey;
}

/**
 * What the store keeps under one key.
 *
 * @experimental
 */
export interface FirstPartyRecord {
  /** {@link FIRST_PARTY_RECORD_FORMAT}. */
  readonly format: typeof FIRST_PARTY_RECORD_FORMAT;
  readonly issuer: string;
  readonly clientId: string;
  readonly signIn?: PendingSignIn;
  readonly webLeg?: PendingWebLeg;
  readonly tokens?: FirstPartyTokens;
  /**
   * The last handle of the sign-in the tokens came from. It is kept until
   * sign-out and presented to nothing (ADR-017 Decision 13).
   */
  readonly lastAuthSession?: string;
}

/**
 * Where records live. A deployment of several instances needs one they share,
 * such as {@link createRedisFirstPartyStore}. The key is a hash of the issuer,
 * the client and the app's `sessionKey`, one to one with it, so a store never
 * holds the app's own session ids. Each method may answer at once or with a
 * promise.
 *
 * @experimental
 */
export interface FirstPartyStore {
  /** The record under `key`, or `undefined` when there is none or it expired. */
  get(
    key: string
  ): Promise<FirstPartyRecord | undefined> | FirstPartyRecord | undefined;
  /** Keep `record` under `key` for `ttlSeconds`, in place of any record there. */
  set(
    key: string,
    record: FirstPartyRecord,
    ttlSeconds: number
  ): Promise<void> | void;
  /**
   * Replace the record under `key` only while one is there, in one step:
   * `true` when it wrote, `false` when it is gone. A round writes its result
   * with it, so it never brings back a session that was signed out meanwhile.
   */
  replace(
    key: string,
    record: FirstPartyRecord,
    ttlSeconds: number
  ): Promise<boolean> | boolean;
  /**
   * Remove the record under `key` and return it, in one step, so a sign-out
   * sees every token it drops; `undefined` when there was none.
   */
  delete(
    key: string
  ): Promise<FirstPartyRecord | undefined> | FirstPartyRecord | undefined;
  /**
   * Take the lock of `key` for `ttlMs`, unless another holder has it: a token
   * to release it with, or `undefined`. A round holds it, so one round at a
   * time presents a session's handle, on every instance.
   */
  lock(
    key: string,
    ttlMs: number
  ): Promise<string | undefined> | string | undefined;
  /** Release the lock of `key` if `token` still holds it. */
  unlock(key: string, token: string): Promise<void> | void;
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const isString = (value: unknown): value is string =>
  typeof value === 'string' && value !== '';
const isOptionalString = (value: unknown): boolean =>
  value === undefined || isString(value);
const isTime = (value: unknown): value is number =>
  typeof value === 'number' && Number.isFinite(value);

/** `value` with its DPoP key read, or `undefined` when the key is not one. */
function withKey(
  value: Record<string, unknown>
): Record<string, unknown> | undefined {
  if (value['dpop'] === undefined) return value;
  const dpop = asDpopKey(value['dpop']);
  return dpop === undefined ? undefined : { ...value, dpop };
}

function asPending(value: unknown): Record<string, unknown> | undefined {
  if (
    !isObject(value) ||
    !isString(value['codeVerifier']) ||
    !isOptionalString(value['nonce']) ||
    !isString(value['scope']) ||
    !isOptionalString(value['resource']) ||
    !isTime(value['expiresAt']) ||
    !isString(value['redirectUri'])
  ) {
    return undefined;
  }
  return value;
}

function asSignIn(value: unknown): PendingSignIn | undefined {
  const checked = asPending(value);
  const pending = checked === undefined ? undefined : withKey(checked);
  if (pending === undefined) return undefined;
  const { step } = pending;
  return isString(pending['authSession']) &&
    typeof pending['register'] === 'boolean' &&
    isOptionalString(pending['identifier']) &&
    isObject(step) &&
    isStepName(step['type']) &&
    Array.isArray(step['alternatives']) &&
    step['alternatives'].every(
      (entry) => isObject(entry) && isStepName(entry['type'])
    )
    ? (pending as unknown as PendingSignIn)
    : undefined;
}

function asWebLeg(value: unknown): PendingWebLeg | undefined {
  const pending = asPending(value);
  return pending !== undefined && isString(pending['state'])
    ? (pending as unknown as PendingWebLeg)
    : undefined;
}

function asTokens(value: unknown): FirstPartyTokens | undefined {
  if (
    !isObject(value) ||
    !isString(value['accessToken']) ||
    !isString(value['tokenType']) ||
    !isOptionalString(value['refreshToken']) ||
    (value['scope'] !== undefined && typeof value['scope'] !== 'string') ||
    (value['expiresAt'] !== undefined && !isTime(value['expiresAt'])) ||
    // Bound tokens with their key, and unbound ones without.
    (value['tokenType'].toLowerCase() === 'dpop') !==
      (value['dpop'] !== undefined)
  ) {
    return undefined;
  }
  return withKey(value) as FirstPartyTokens | undefined;
}

/**
 * `value` when it has the shape of a {@link FirstPartyRecord} of `issuer` and
 * `clientId`, otherwise `undefined`: what a shared store hands back is read
 * as untrusted.
 */
export function asFirstPartyRecord(
  value: unknown,
  issuer: string,
  clientId: string
): FirstPartyRecord | undefined {
  if (
    !isObject(value) ||
    value['format'] !== FIRST_PARTY_RECORD_FORMAT ||
    value['issuer'] !== issuer ||
    value['clientId'] !== clientId ||
    !isOptionalString(value['lastAuthSession'])
  ) {
    return undefined;
  }
  const signIn = asSignIn(value['signIn']);
  const webLeg = asWebLeg(value['webLeg']);
  const tokens = asTokens(value['tokens']);
  if (
    (value['signIn'] !== undefined && signIn === undefined) ||
    (value['webLeg'] !== undefined && webLeg === undefined) ||
    (value['tokens'] !== undefined && tokens === undefined)
  ) {
    return undefined;
  }
  return {
    format: FIRST_PARTY_RECORD_FORMAT,
    issuer,
    clientId,
    ...(signIn === undefined ? {} : { signIn }),
    ...(webLeg === undefined ? {} : { webLeg }),
    ...(tokens === undefined ? {} : { tokens }),
    ...(value['lastAuthSession'] === undefined
      ? {}
      : { lastAuthSession: value['lastAuthSession'] as string }),
  };
}

/**
 * Options of {@link createMemoryFirstPartyStore}.
 *
 * @experimental
 */
export interface MemoryFirstPartyStoreOptions {
  /**
   * The most records with tokens kept at once, and the most without: the two
   * have a limit each, as a sign-in starts without credentials. The oldest of
   * a kind go first. Default 100 000.
   */
  readonly maxEntries?: number;
}

/**
 * A store in this process's memory, bounded in size, for development and
 * single-instance backends. Its records do not survive a restart, and behind a
 * load balancer each instance would see only its own: use
 * {@link createRedisFirstPartyStore} there.
 *
 * @experimental
 */
export function createMemoryFirstPartyStore(
  options: MemoryFirstPartyStoreOptions = {}
): FirstPartyStore {
  const maxEntries = options.maxEntries ?? 100_000;
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new RangeError('maxEntries must be a positive integer');
  }
  type Entries = Map<string, { record: FirstPartyRecord; until: number }>;
  const signedIn: Entries = new Map();
  const pending: Entries = new Map();
  const locks = new Map<string, { token: string; until: number }>();
  const remove = (key: string) => {
    signedIn.delete(key);
    pending.delete(key);
  };
  const live = (key: string) => {
    const entry = signedIn.get(key) ?? pending.get(key);
    if (entry !== undefined && entry.until <= Date.now()) {
      remove(key);
      return undefined;
    }
    return entry;
  };
  /**
   * Make room for one more. Entries are in the order they were written, so
   * the first is the one written longest ago. Sign-ins in progress live
   * equally long, so theirs is also the first to expire; records with tokens
   * do not, so there every expired one goes before one that is live.
   */
  const makeRoom = (entries: Entries) => {
    if (entries.size < maxEntries) return;
    if (entries === signedIn) {
      const now = Date.now();
      for (const [key, entry] of entries)
        if (entry.until <= now) entries.delete(key);
    }
    while (entries.size >= maxEntries) {
      const oldest = entries.keys().next().value;
      if (oldest === undefined) break;
      entries.delete(oldest);
    }
  };
  const write = (key: string, record: FirstPartyRecord, ttlSeconds: number) => {
    const entries = record.tokens === undefined ? pending : signedIn;
    // Written last, and in one map only.
    remove(key);
    makeRoom(entries);
    entries.set(key, { record, until: Date.now() + ttlSeconds * 1000 });
  };
  return {
    get: (key) => live(key)?.record,
    set: write,
    replace(key, record, ttlSeconds) {
      if (live(key) === undefined) return false;
      write(key, record, ttlSeconds);
      return true;
    },
    delete(key) {
      const record = live(key)?.record;
      remove(key);
      return record;
    },
    lock(key, ttlMs) {
      const now = Date.now();
      const held = locks.get(key);
      if (held !== undefined && held.until > now) return undefined;
      const token = randomToken(16);
      locks.set(key, { token, until: now + ttlMs });
      return token;
    },
    unlock(key, token) {
      if (locks.get(key)?.token === token) locks.delete(key);
    },
  };
}

/**
 * Options of {@link createRedisFirstPartyStore}.
 *
 * @experimental
 */
export interface RedisFirstPartyStoreOptions {
  /** Prepended to every key. Default `qauth:`. */
  readonly keyPrefix?: string;
}

const SET_SCRIPT = `return redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])`;
const REPLACE_SCRIPT = `return redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2], 'XX')`;
const DELETE_SCRIPT = `local record = redis.call('GET', KEYS[1]) redis.call('DEL', KEYS[1]) return record`;

/** What Redis holds as a record; its shape is the caller's to check, as with any store. */
function parsed(stored: unknown): FirstPartyRecord | undefined {
  if (typeof stored !== 'string') return undefined;
  try {
    return JSON.parse(stored) as FirstPartyRecord;
  } catch {
    return undefined;
  }
}

/**
 * A store on Redis: `<prefix>first-party:<key>` holds the record as JSON with
 * an expiry, and `<prefix>first-party-lock:<key>` the lock of its round, taken
 * with `SET … NX PX` and released only by its holder. The client needs `get`
 * and `eval`, as {@link SessionRedisClient} has them. The records hold tokens
 * and private DPoP keys: give the store the protection you give a session
 * store.
 *
 * @experimental
 */
export function createRedisFirstPartyStore(
  client: SessionRedisClient,
  options: RedisFirstPartyStoreOptions = {}
): FirstPartyStore {
  const prefix = options.keyPrefix ?? 'qauth:';
  const recordKey = (key: string) => `${prefix}first-party:${key}`;
  const lockKey = (key: string) => `${prefix}first-party-lock:${key}`;
  const whole = (value: number) => String(Math.max(1, Math.ceil(value)));
  return {
    async get(key) {
      return parsed(await client.get(recordKey(key)));
    },
    async set(key, record, ttlSeconds) {
      await client.eval(
        SET_SCRIPT,
        1,
        recordKey(key),
        JSON.stringify(record),
        whole(ttlSeconds)
      );
    },
    async replace(key, record, ttlSeconds) {
      const reply = await client.eval(
        REPLACE_SCRIPT,
        1,
        recordKey(key),
        JSON.stringify(record),
        whole(ttlSeconds)
      );
      return reply === 'OK';
    },
    async delete(key) {
      return parsed(await client.eval(DELETE_SCRIPT, 1, recordKey(key)));
    },
    async lock(key, ttlMs) {
      const token = randomToken(16);
      const reply = await client.eval(
        LOCK_SCRIPT,
        1,
        lockKey(key),
        token,
        whole(ttlMs)
      );
      return reply === 'OK' ? token : undefined;
    },
    async unlock(key, token) {
      await client.eval(UNLOCK_SCRIPT, 1, lockKey(key), token);
    },
  };
}
