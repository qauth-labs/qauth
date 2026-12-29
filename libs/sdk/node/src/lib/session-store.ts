import { asDpopKey, type DpopKey } from './dpop.js';
import { randomToken } from './encoding.js';
import type { IdTokenClaims } from './id-token.js';

/**
 * The server-side session store (#676, ADR-019 Decision 3): the tokens of
 * each app session live here and nowhere else. The browser holds only the
 * session's random id, in the session cookie.
 */

/** The format of a stored session record. A breaking change raises the rc number (ADR-018 §5). */
export const SESSION_RECORD_FORMAT = 'qauth-session/1-rc.0';

/** The tokens of one session. */
export interface SessionTokens {
  readonly accessToken: string;
  /** `Bearer`, or `DPoP` for tokens bound to the session's key. */
  readonly tokenType: string;
  /** When the access token expires, in Unix seconds, if the server said. */
  readonly expiresAt?: number;
  readonly refreshToken?: string;
  /** The ID token of the sign-in, the `id_token_hint` of the logout. */
  readonly idToken?: string;
  readonly scope?: string;
}

/** What the store keeps for one session. */
export interface SessionRecord {
  /** {@link SESSION_RECORD_FORMAT}. */
  readonly format: typeof SESSION_RECORD_FORMAT;
  /**
   * The issuer the session signed in with. A manager reads only the records
   * of its own issuer and client, so apps that share a store never take each
   * other's sessions, and a `sid`, unique per issuer only, ends the sessions
   * of that issuer alone.
   */
  readonly issuer: string;
  /** The client the session signed in as. */
  readonly clientId: string;
  /** The user, the ID token's `sub`. */
  readonly sub?: string;
  /** The authorization server's session id, the ID token's `sid`: back-channel logout ends sessions by it. */
  readonly sid?: string;
  /** The verified ID token claims of the sign-in. */
  readonly claims?: IdTokenClaims;
  readonly tokens: SessionTokens;
  /** The DPoP key pair the tokens are bound to, when the client uses DPoP. */
  readonly dpop?: DpopKey;
  /** When the session started, in Unix seconds. */
  readonly createdAt: number;
  /** When it ends, whatever its tokens do, in Unix seconds. */
  readonly expiresAt: number;
}

/**
 * Where sessions live. A deployment of several instances needs one they
 * share, such as {@link createRedisSessionStore}. Each method may answer at
 * once or with a promise. `src/testing/session-store-contract.ts` holds the
 * checks every store passes.
 */
export interface SessionStore {
  /** The record kept under `id`, or `undefined` when there is none or it expired. */
  get(
    id: string
  ): Promise<SessionRecord | undefined> | SessionRecord | undefined;
  /** Keep `record` under `id` for `ttlSeconds`, in place of any record there; index it by its `sid`. */
  set(
    id: string,
    record: SessionRecord,
    ttlSeconds: number
  ): Promise<void> | void;
  /**
   * Replace the record under `id` only while one is there, in one step:
   * `true` when it wrote, `false` when the session is gone. A refresh writes
   * its tokens with it, so it never brings back a session that ended meanwhile.
   */
  replace(
    id: string,
    record: SessionRecord,
    ttlSeconds: number
  ): Promise<boolean> | boolean;
  /** Remove the record under `id` and its `sid` index entry. Removing nothing is no error. */
  delete(id: string): Promise<void> | void;
  /** The ids of the live sessions whose record has `sid`. */
  findBySid(sid: string): Promise<readonly string[]> | readonly string[];
  /**
   * Remember for `ttlSeconds` that the `sid` behind `key` ended at `at`, in
   * Unix seconds. The key is a hash of the issuer, the client and the `sid`.
   * With {@link endedAt}, it stops a sign-in that was still completing when a
   * back-channel logout arrived from starting a session. Optional: without
   * both, such a sign-in starts one.
   */
  markEnded?(key: string, at: number, ttlSeconds: number): Promise<void> | void;
  /** What {@link markEnded} was last given for `key`, or `undefined` when there is none or it expired. */
  endedAt?(key: string): Promise<number | undefined> | number | undefined;
  /**
   * Take the lock of session `id` for `ttlMs`, unless another holder has it:
   * a token to release it with, or `undefined`. Refreshes hold it, so only
   * one instance redeems a session's refresh token at a time.
   */
  lock(
    id: string,
    ttlMs: number
  ): Promise<string | undefined> | string | undefined;
  /** Release the lock of `id` if `token` still holds it. */
  unlock(id: string, token: string): Promise<void> | void;
}

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const isString = (value: unknown): value is string =>
  typeof value === 'string' && value !== '';

const isTime = (value: unknown): value is number =>
  typeof value === 'number' && Number.isFinite(value);

/**
 * The longest `sid` a record holds, in characters: the longest one
 * back-channel logout looks up, so a session it holds can always be ended.
 */
export const MAX_SID_LENGTH = 2048;

/**
 * `value` when it has the shape of a {@link SessionRecord}, otherwise
 * `undefined`: what a shared store hands back is read as untrusted.
 */
export function asSessionRecord(value: unknown): SessionRecord | undefined {
  if (!isObject(value) || value['format'] !== SESSION_RECORD_FORMAT)
    return undefined;
  const { tokens, claims, dpop } = value;
  if (!isTime(value['createdAt']) || !isTime(value['expiresAt']))
    return undefined;
  if (!isString(value['issuer']) || !isString(value['clientId']))
    return undefined;
  if (value['sub'] !== undefined && !isString(value['sub'])) return undefined;
  if (
    value['sid'] !== undefined &&
    (!isString(value['sid']) || value['sid'].length > MAX_SID_LENGTH)
  ) {
    return undefined;
  }
  if (claims !== undefined && !isObject(claims)) return undefined;
  if (
    !isObject(tokens) ||
    !isString(tokens['accessToken']) ||
    !isString(tokens['tokenType'])
  ) {
    return undefined;
  }
  for (const member of ['refreshToken', 'idToken', 'scope']) {
    if (tokens[member] !== undefined && typeof tokens[member] !== 'string')
      return undefined;
  }
  if (tokens['expiresAt'] !== undefined && !isTime(tokens['expiresAt']))
    return undefined;
  if (dpop !== undefined && asDpopKey(dpop) === undefined) return undefined;
  // DPoP-bound tokens with their key, and unbound ones without: a record that
  // pairs them otherwise could not present its tokens.
  if (
    (String(tokens['tokenType']).toLowerCase() === 'dpop') !==
    (dpop !== undefined)
  ) {
    return undefined;
  }
  return {
    ...(value as unknown as SessionRecord),
    ...(dpop === undefined ? {} : { dpop: asDpopKey(dpop) as DpopKey }),
  };
}

/** Options of {@link createMemorySessionStore}. */
export interface MemorySessionStoreOptions {
  /** The most sessions kept at once; the oldest go first. Default 100 000. */
  readonly maxEntries?: number;
}

/**
 * A session store in this process's memory, bounded in size, for development
 * and single-instance apps. Sessions do not survive a restart, and behind a
 * load balancer each instance would see only its own: use
 * {@link createRedisSessionStore} there.
 */
export function createMemorySessionStore(
  options: MemorySessionStoreOptions = {}
): SessionStore {
  const maxEntries = options.maxEntries ?? 100_000;
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new RangeError('maxEntries must be a positive integer');
  }
  const entries = new Map<string, { record: SessionRecord; until: number }>();
  const bySid = new Map<string, Set<string>>();
  const locks = new Map<string, { token: string; until: number }>();
  const ended = new Map<string, { at: number; until: number }>();

  const unindex = (id: string, sid: string | undefined) => {
    if (sid === undefined) return;
    const ids = bySid.get(sid);
    ids?.delete(id);
    if (ids?.size === 0) bySid.delete(sid);
  };
  const remove = (id: string) => {
    const entry = entries.get(id);
    entries.delete(id);
    unindex(id, entry?.record.sid);
  };
  const live = (id: string, now: number) => {
    const entry = entries.get(id);
    if (entry === undefined) return undefined;
    if (entry.until <= now) {
      remove(id);
      return undefined;
    }
    return entry;
  };
  const write = (id: string, record: SessionRecord, ttlSeconds: number) => {
    const previous = entries.get(id);
    unindex(id, previous?.record.sid);
    entries.set(id, { record, until: Date.now() + ttlSeconds * 1000 });
    if (record.sid !== undefined) {
      const ids = bySid.get(record.sid) ?? new Set<string>();
      ids.add(id);
      bySid.set(record.sid, ids);
    }
  };

  return {
    get(id) {
      return live(id, Date.now())?.record;
    },
    set(id, record, ttlSeconds) {
      const now = Date.now();
      // Entries are kept in the order they were first set; with one life per
      // manager, the expired ones are at the front.
      for (const [key, entry] of entries) {
        if (entry.until > now) break;
        remove(key);
      }
      if (!entries.has(id)) {
        while (entries.size >= maxEntries) {
          const oldest = entries.keys().next().value;
          if (oldest === undefined) break;
          remove(oldest);
        }
      }
      write(id, record, ttlSeconds);
    },
    replace(id, record, ttlSeconds) {
      if (live(id, Date.now()) === undefined) return false;
      write(id, record, ttlSeconds);
      return true;
    },
    delete(id) {
      remove(id);
    },
    findBySid(sid) {
      const now = Date.now();
      return [...(bySid.get(sid) ?? [])].filter(
        (id) => live(id, now) !== undefined
      );
    },
    markEnded(key, at, ttlSeconds) {
      const now = Date.now();
      // One life for every mark, so the expired ones are at the front.
      for (const [other, mark] of ended) {
        if (mark.until > now && ended.size < maxEntries) break;
        ended.delete(other);
      }
      ended.delete(key);
      ended.set(key, { at, until: now + ttlSeconds * 1000 });
    },
    endedAt(key) {
      const mark = ended.get(key);
      return mark === undefined || mark.until <= Date.now()
        ? undefined
        : mark.at;
    },
    lock(id, ttlMs) {
      const now = Date.now();
      const held = locks.get(id);
      if (held !== undefined && held.until > now) return undefined;
      const token = randomToken(16);
      locks.set(id, { token, until: now + ttlMs });
      return token;
    },
    unlock(id, token) {
      if (locks.get(id)?.token === token) locks.delete(id);
    },
  };
}

/**
 * The two commands the Redis store sends: `GET`, and `EVAL` for every write,
 * so each write and its index change are one atomic step. An `ioredis`
 * client fits as it is; the package does not depend on one. For
 * `node-redis`, pass
 * `{ get: (key) => client.get(key), eval: (script, n, ...args) => client.eval(script, { keys: args.slice(0, n), arguments: args.slice(n) }) }`.
 */
export interface SessionRedisClient {
  get(key: string): Promise<string | null>;
  eval(
    script: string,
    numberOfKeys: number,
    ...args: string[]
  ): Promise<unknown>;
}

/** Options of {@link createRedisSessionStore}. */
export interface RedisSessionStoreOptions {
  /**
   * Prepended to every key. Default `qauth:`. On Redis Cluster, a prefix with
   * a hash tag, such as `{qauth}:`, keeps a session and its `sid` index in one
   * slot, which the atomic writes need.
   */
  readonly keyPrefix?: string;
}

/** SET the record for ARGV[2] seconds, then add the id to the sid index and keep the index at least as long. */
const SET_SCRIPT = `
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
if #KEYS > 1 then
  redis.call('SADD', KEYS[2], ARGV[3])
  if redis.call('TTL', KEYS[2]) < tonumber(ARGV[2]) then
    redis.call('EXPIRE', KEYS[2], ARGV[2])
  end
end
return 1`;

/** The same, only when the record exists (SET … XX): 1 when it wrote, 0 when it did not. */
const REPLACE_SCRIPT = `
if not redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2], 'XX') then
  return 0
end
if #KEYS > 1 then
  redis.call('SADD', KEYS[2], ARGV[3])
  if redis.call('TTL', KEYS[2]) < tonumber(ARGV[2]) then
    redis.call('EXPIRE', KEYS[2], ARGV[2])
  end
end
return 1`;

/** DEL the record, and remove the id from the sid index. */
const DELETE_SCRIPT = `
redis.call('DEL', KEYS[1])
if #KEYS > 1 then
  redis.call('SREM', KEYS[2], ARGV[1])
end
return 1`;

const MEMBERS_SCRIPT = `return redis.call('SMEMBERS', KEYS[1])`;

/** The most ids one prune names: Lua's `unpack` fails at about 8 000 values. */
const PRUNE_BATCH = 1_000;

const PRUNE_SCRIPT = `return redis.call('SREM', KEYS[1], unpack(ARGV))`;

const MARK_SCRIPT = `return redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])`;

export const LOCK_SCRIPT = `return redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2], 'NX')`;

/** DEL the lock only while ARGV[1] holds it. */
export const UNLOCK_SCRIPT = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0`;

/** `text` parsed as a session record, or `undefined`. */
function parseRecord(text: string | null): SessionRecord | undefined {
  if (text === null) return undefined;
  try {
    return asSessionRecord(JSON.parse(text));
  } catch {
    return undefined;
  }
}

/** A whole number of seconds Redis accepts as an expiry: at least one. */
const seconds = (ttl: number): string => String(Math.max(1, Math.ceil(ttl)));

/**
 * A session store on Redis: `<prefix>session:<id>` holds the record as JSON
 * with an expiry, `<prefix>sid:<sid>` the set of ids of a `sid`, and
 * `<prefix>lock:<id>` a refresh lock, taken with `SET … NX PX` and released
 * only by its holder; `<prefix>ended:<key>` says for some minutes when a `sid`
 * ended. Every write is one `EVAL`.
 */
export function createRedisSessionStore(
  client: SessionRedisClient,
  options: RedisSessionStoreOptions = {}
): SessionStore {
  const prefix = options.keyPrefix ?? 'qauth:';
  const sessionKey = (id: string) => `${prefix}session:${id}`;
  const sidKey = (sid: string) => `${prefix}sid:${sid}`;
  const lockKey = (id: string) => `${prefix}lock:${id}`;
  const endedKey = (key: string) => `${prefix}ended:${key}`;
  const writeArgs = (
    id: string,
    record: SessionRecord,
    ttlSeconds: number
  ): string[] =>
    record.sid === undefined
      ? ['1', sessionKey(id), JSON.stringify(record), seconds(ttlSeconds)]
      : [
          '2',
          sessionKey(id),
          sidKey(record.sid),
          JSON.stringify(record),
          seconds(ttlSeconds),
          id,
        ];
  const run = (script: string, args: string[]) => {
    const [count, ...rest] = args;
    return client.eval(script, Number(count), ...rest);
  };

  return {
    async get(id) {
      return parseRecord(await client.get(sessionKey(id)));
    },
    async set(id, record, ttlSeconds) {
      // An index entry under a sid the record no longer has is removed first.
      const previous = parseRecord(await client.get(sessionKey(id)));
      if (previous?.sid !== undefined && previous.sid !== record.sid) {
        await client.eval(PRUNE_SCRIPT, 1, sidKey(previous.sid), id);
      }
      await run(SET_SCRIPT, writeArgs(id, record, ttlSeconds));
    },
    async replace(id, record, ttlSeconds) {
      return (
        Number(await run(REPLACE_SCRIPT, writeArgs(id, record, ttlSeconds))) ===
        1
      );
    },
    async delete(id) {
      const record = parseRecord(await client.get(sessionKey(id)));
      if (record?.sid === undefined) {
        await client.eval(DELETE_SCRIPT, 1, sessionKey(id));
      } else {
        await client.eval(
          DELETE_SCRIPT,
          2,
          sessionKey(id),
          sidKey(record.sid),
          id
        );
      }
    },
    async findBySid(sid) {
      const members = await client.eval(MEMBERS_SCRIPT, 1, sidKey(sid));
      if (!Array.isArray(members)) return [];
      const ids = members.filter(
        (member): member is string => typeof member === 'string'
      );
      const live: string[] = [];
      const gone: string[] = [];
      for (const id of ids) {
        const record = parseRecord(await client.get(sessionKey(id)));
        if (record?.sid === sid) live.push(id);
        else gone.push(id);
      }
      // Ids whose session expired, or now has another sid, leave the index.
      // The next call prunes what this one could not: a logout needs the live
      // ids whatever becomes of the rest.
      try {
        for (let from = 0; from < gone.length; from += PRUNE_BATCH) {
          const batch = gone.slice(from, from + PRUNE_BATCH);
          await client.eval(PRUNE_SCRIPT, 1, sidKey(sid), ...batch);
        }
      } catch {
        // They stay in the index until then, or until it expires.
      }
      return live;
    },
    async markEnded(key, at, ttlSeconds) {
      await client.eval(
        MARK_SCRIPT,
        1,
        endedKey(key),
        String(at),
        seconds(ttlSeconds)
      );
    },
    async endedAt(key) {
      const text = await client.get(endedKey(key));
      const at = text === null ? Number.NaN : Number(text);
      return Number.isFinite(at) ? at : undefined;
    },
    async lock(id, ttlMs) {
      const token = randomToken(16);
      const reply = await client.eval(
        LOCK_SCRIPT,
        1,
        lockKey(id),
        token,
        String(Math.max(1, Math.ceil(ttlMs)))
      );
      return reply === 'OK' ? token : undefined;
    },
    async unlock(id, token) {
      await client.eval(UNLOCK_SCRIPT, 1, lockKey(id), token);
    },
  };
}
