import {
  createRedisSessionCache,
  DEFAULT_SESSION_CACHE_TIMEOUT_MS,
  DEFAULT_SESSION_CACHE_TTL_SECONDS,
  type SessionRedisClient,
} from '@qauth-labs/server-sessions';

/** A session that ended in Postgres: its realm and its `sid`. */
export interface EndedSessionKey {
  readonly realmId: string;
  readonly sid: string;
}

/** How {@link tombstoneEndedSessions} writes. */
export interface SessionTombstoneOptions {
  /**
   * The session cache's time in seconds, as the session service of every
   * node runs with it: each tombstone lasts twice as long. Defaults to the
   * service's default.
   */
  readonly cacheTtlSeconds?: number;
  /**
   * How long one write may take, in milliseconds, before it counts as failed.
   * Defaults to the service's cache timeout.
   */
  readonly timeoutMs?: number;
}

/**
 * Write the session cache's revocation tombstone over each of `sessions`,
 * which a caller ended in Postgres without the session service (#699): the
 * admin listener, which runs no session service, ends a session through the
 * sessions repository in its audited transaction, and then, once that
 * committed, tells the cache, as the service does after its own revocations.
 * A node that holds an entry of the session in the cache answers it as absent
 * from then on, instead of serving it until the entry lapses.
 *
 * Each tombstone lasts twice the cache time, as the service writes it, so it
 * outlives any entry filled from a read made before the end. The writes run
 * at once, each bounded by `timeoutMs`; one that fails or times out is
 * counted, never thrown: the session has ended in Postgres either way, and a
 * node serves it at most until its entry lapses, within the cache time.
 *
 * @returns how many tombstones could not be written
 */
export async function tombstoneEndedSessions(
  redis: SessionRedisClient,
  sessions: readonly EndedSessionKey[],
  options: SessionTombstoneOptions = {}
): Promise<number> {
  if (sessions.length === 0) return 0;
  const cache = createRedisSessionCache(redis);
  const ttlMs =
    2 * (options.cacheTtlSeconds ?? DEFAULT_SESSION_CACHE_TTL_SECONDS) * 1000;
  const timeoutMs = options.timeoutMs ?? DEFAULT_SESSION_CACHE_TIMEOUT_MS;
  const written = await Promise.all(
    sessions.map(({ realmId, sid }) =>
      bounded(cache.markRevoked(realmId, sid, ttlMs), timeoutMs).then(
        () => true,
        () => false
      )
    )
  );
  return written.filter((ok) => !ok).length;
}

/** `work`, refused once `timeoutMs` passed without it settling. */
function bounded<T>(work: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new Error('The session cache did not answer')),
      timeoutMs
    );
  });
  return Promise.race([work, timeout]).finally(() => clearTimeout(timer));
}
