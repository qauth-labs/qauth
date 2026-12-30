import { createHash } from 'node:crypto';

import type { FastifyBaseLogger } from 'fastify';

import type { JobLease, JobLock } from './job-runner';

/**
 * The job lock as a Postgres advisory lock (ADR-019 Decision 8).
 *
 * All the locks one {@link JobLock} holds share one connection from the pool,
 * taken with the first lock and given back with the last. A run keeps its lock
 * for minutes after it ends, so a connection per lock would let the hourly jobs
 * hold a whole pool and leave none for requests.
 *
 * The lock is session-level, so it lasts until it is released, however long the
 * run takes; a transaction-level lock would end with the first transaction. And
 * Postgres drops a session's advisory locks when the session ends, so a node
 * that dies, or whose connection drops, frees its jobs without anyone releasing
 * them.
 *
 * A session-level lock needs a real session: behind a pooler in transaction
 * mode, two statements of one attempt may run on different server connections.
 */

/** The part of a `pg` pool client the lock uses. */
export interface AdvisoryLockClient {
  query(
    text: string,
    values: unknown[]
  ): Promise<{ rows: Array<Record<string, unknown>> }>;
  /** Back to the pool; with an error or `true`, the connection is closed instead. */
  release(destroy?: Error | boolean): void;
  on(event: 'error', listener: (error: Error) => void): unknown;
  on(event: 'end', listener: () => void): unknown;
  removeListener(event: 'error', listener: (error: Error) => void): unknown;
  removeListener(event: 'end', listener: () => void): unknown;
}

/** The part of a `pg` pool the lock uses; `fastify.dbPool` fits. */
export interface AdvisoryLockPool {
  connect(): Promise<AdvisoryLockClient>;
}

/**
 * How long a lock or unlock statement may take. The statements of all jobs wait
 * for each other on the one connection, so one that hangs is given up on.
 */
export const ADVISORY_LOCK_STATEMENT_TIMEOUT_MS = 5_000;

/**
 * The advisory lock key of a job: the first 64 bits of SHA-256 over a QAuth
 * prefix and the job name, as a signed `bigint` in decimal. Every node computes
 * the same key, and the prefix keeps it apart from keys other software on the
 * same database might choose.
 */
export function advisoryLockKey(jobName: string): string {
  return createHash('sha256')
    .update(`qauth:job:${jobName}`)
    .digest()
    .readBigInt64BE(0)
    .toString();
}

function asError(error: unknown): Error {
  return error instanceof Error ? error : new Error(String(error));
}

const STATEMENTS = {
  lock: 'SELECT pg_try_advisory_lock($1::bigint) AS done',
  unlock: 'SELECT pg_advisory_unlock($1::bigint) AS done',
} as const;

/** The connection the held locks share. */
interface LockSession {
  readonly client: AdvisoryLockClient;
  /** Aborted when the connection fails, and every lock on it with it. */
  readonly lost: AbortSignal;
  /** The attempts and leases that use it. The last one to leave gives it up. */
  users: number;
  /** Set once no new lock may be taken on it: the last user closes it. */
  retired: Error | true | undefined;
  /** Whether it still answers: not once it failed, or a statement on it hung. */
  usable: boolean;
  /** Settles when the statement before the next one has. */
  turn: Promise<unknown>;
  /** Stop listening for the connection's failure, before the pool does again. */
  unwatch(): void;
}

/**
 * A {@link JobLock} over Postgres advisory locks.
 *
 * @param pool - Where the locks' shared connection comes from.
 * @param log - Where a lost or unreleasable lock is reported.
 */
export function createAdvisoryJobLock(
  pool: AdvisoryLockPool,
  log: FastifyBaseLogger
): JobLock {
  /** The session new attempts join; `undefined` while no lock is held or tried. */
  let current: Promise<LockSession> | undefined;
  /**
   * The jobs tried or held here. Postgres grants a session a lock it already
   * holds, so a second attempt on the same job must be refused before it asks.
   */
  const taken = new Set<string>();

  /** Let the next attempt open a session of its own; the users of this one stay. */
  function retire(session: LockSession, reason: Error | true): void {
    if (session.retired !== undefined) return;
    session.retired = reason;
    current = undefined;
  }

  async function open(): Promise<LockSession> {
    const client = await pool.connect();
    const lost = new AbortController();
    // A pool client that is checked out has no error listener of its own, so an
    // unhandled connection error would crash the process. This one also tells
    // the runs that their locks are gone. It stays on a connection that is
    // being closed, which can still emit errors.
    const onError = (error: Error): void => {
      if (lost.signal.aborted || session.users === 0) return;
      log.warn(
        { err: error, jobs: [...taken] },
        'job lock connection failed; its locks are lost'
      );
      retire(session, true);
      session.usable = false;
      lost.abort(error);
    };
    const onEnd = (): void =>
      onError(new Error('The job lock connection ended'));
    const session: LockSession = {
      client,
      lost: lost.signal,
      users: 0,
      retired: undefined,
      usable: true,
      turn: Promise.resolve(),
      unwatch() {
        client.removeListener('error', onError);
        client.removeListener('end', onEnd);
      },
    };
    client.on('error', onError);
    client.on('end', onEnd);
    return session;
  }

  /** Use the shared session, opening one when there is none. */
  async function join(): Promise<LockSession> {
    for (;;) {
      const opening = (current ??= open());
      let session: LockSession;
      try {
        session = await opening;
      } catch (error) {
        if (current === opening) current = undefined;
        throw error;
      }
      // It may have been given up while this attempt waited for it.
      if (current === opening) {
        session.users += 1;
        return session;
      }
    }
  }

  /** The last user gives the connection back, or closes it, which drops any lock left on it. */
  function leave(session: LockSession): void {
    session.users -= 1;
    if (session.users > 0) return;
    if (session.retired !== undefined) {
      session.client.release(session.retired);
      return;
    }
    current = undefined;
    session.unwatch();
    session.client.release();
  }

  /**
   * Run one lock statement when the ones before it are done: `pg` takes one
   * statement at a time. `undefined` when it could not run: a lock on a session
   * retired meanwhile, or any statement on one that no longer answers. A lock
   * held on a retired session is still given back, or it would keep other nodes
   * from the job until the session's last lease ends.
   */
  function ask(
    session: LockSession,
    statement: keyof typeof STATEMENTS,
    key: string
  ): Promise<boolean | undefined> {
    const answer = session.turn.then(async () => {
      if (!session.usable) return undefined;
      if (statement === 'lock' && session.retired !== undefined)
        return undefined;
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const { rows } = await Promise.race([
          session.client.query(STATEMENTS[statement], [key]),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => {
              session.usable = false;
              reject(new Error('The job lock statement timed out'));
            }, ADVISORY_LOCK_STATEMENT_TIMEOUT_MS);
          }),
        ]);
        return rows[0]?.['done'] === true;
      } catch (error) {
        // Whether the lock is held is unknown now; the session's end settles it.
        retire(session, asError(error));
        throw error;
      } finally {
        clearTimeout(timer);
      }
    });
    session.turn = answer.catch(() => undefined);
    return answer;
  }

  async function acquire(key: string): Promise<LockSession | null> {
    for (;;) {
      const session = await join();
      let acquired: boolean | undefined;
      try {
        acquired = await ask(session, 'lock', key);
      } catch (error) {
        leave(session);
        throw error;
      }
      if (acquired === true) return session;
      leave(session);
      if (acquired === false) return null;
      // Another job's statement failed first: try again on a new session.
    }
  }

  async function unlock(
    session: LockSession,
    jobName: string,
    key: string
  ): Promise<void> {
    try {
      const released = await ask(session, 'unlock', key);
      if (released === false) {
        log.warn(
          { job: jobName },
          'job lock was not held at release; closing its connection'
        );
        retire(session, true);
      }
    } catch (error) {
      log.warn(
        { err: error, job: jobName },
        'job lock could not be released; closing its connection'
      );
    } finally {
      leave(session);
    }
  }

  return {
    async tryAcquire(jobName: string): Promise<JobLease | null> {
      if (taken.has(jobName)) return null;
      taken.add(jobName);
      const key = advisoryLockKey(jobName);
      let session: LockSession | null = null;
      try {
        session = await acquire(key);
      } finally {
        if (session === null) taken.delete(jobName);
      }
      if (session === null) return null;

      const held = session;
      let releasing: Promise<void> | undefined;
      return {
        lost: held.lost,
        release(): Promise<void> {
          releasing ??= unlock(held, jobName, key).finally(() =>
            taken.delete(jobName)
          );
          return releasing;
        },
      };
    },
  };
}
