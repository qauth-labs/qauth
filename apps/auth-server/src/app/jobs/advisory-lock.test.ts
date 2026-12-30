import { EventEmitter } from 'node:events';

import type { FastifyBaseLogger } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  ADVISORY_LOCK_STATEMENT_TIMEOUT_MS,
  type AdvisoryLockClient,
  advisoryLockKey,
  createAdvisoryJobLock,
} from './advisory-lock';

/** A pool client that answers each statement from `answers`, in order. */
class FakeClient extends EventEmitter {
  private readonly answers: Array<
    () => Promise<{ rows: Array<Record<string, unknown>> }>
  >;
  readonly statements: Array<{ text: string; values: unknown[] }> = [];
  readonly release = vi.fn<(destroy?: Error | boolean) => void>();

  constructor(
    answers: Array<() => Promise<{ rows: Array<Record<string, unknown>> }>>
  ) {
    super();
    this.answers = answers;
  }

  query(text: string, values: unknown[]) {
    this.statements.push({ text, values });
    const answer = this.answers.shift();
    if (!answer) throw new Error(`unexpected statement: ${text}`);
    return answer();
  }
}

const row = (value: Record<string, unknown>) => async () => ({ rows: [value] });

function setup(
  answers: Array<() => Promise<{ rows: Array<Record<string, unknown>> }>>
) {
  const client = new FakeClient(answers);
  const pool = {
    connect: vi.fn(async () => client as unknown as AdvisoryLockClient),
  };
  const log = { warn: vi.fn() } as unknown as FastifyBaseLogger & {
    warn: ReturnType<typeof vi.fn>;
  };
  return { client, pool, log, lock: createAdvisoryJobLock(pool, log) };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('advisoryLockKey', () => {
  it('is the same for one name on every node and differs between names', () => {
    expect(advisoryLockKey('purge-expired')).toBe(
      advisoryLockKey('purge-expired')
    );
    expect(advisoryLockKey('purge-expired')).not.toBe(
      advisoryLockKey('rotate-keys')
    );
  });

  it('fits a Postgres bigint', () => {
    for (const name of ['purge-expired', 'rotate-keys', 'a', 'session-purge']) {
      const key = BigInt(advisoryLockKey(name));
      expect(key >= -(2n ** 63n) && key < 2n ** 63n).toBe(true);
    }
  });
});

describe('createAdvisoryJobLock', () => {
  it('takes a session-level lock on a connection from the pool', async () => {
    const { client, pool, lock } = setup([row({ done: true })]);

    const lease = await lock.tryAcquire('purge-expired');

    expect(lease).not.toBeNull();
    expect(pool.connect).toHaveBeenCalledOnce();
    expect(client.statements).toEqual([
      {
        text: 'SELECT pg_try_advisory_lock($1::bigint) AS done',
        values: [advisoryLockKey('purge-expired')],
      },
    ]);
    // The connection stays out of the pool while the lock is held.
    expect(client.release).not.toHaveBeenCalled();
    expect(client.listenerCount('error')).toBe(1);
  });

  it('returns null and gives the connection back when another session holds the lock', async () => {
    const { client, lock } = setup([row({ done: false })]);

    await expect(lock.tryAcquire('purge-expired')).resolves.toBeNull();

    expect(client.release).toHaveBeenCalledWith();
    expect(client.listenerCount('error')).toBe(0);
    expect(client.listenerCount('end')).toBe(0);
  });

  it('unlocks and gives the connection back on release, once', async () => {
    const { client, lock } = setup([row({ done: true }), row({ done: true })]);
    const lease = await lock.tryAcquire('purge-expired');

    await Promise.all([lease?.release(), lease?.release()]);

    expect(client.statements[1]).toEqual({
      text: 'SELECT pg_advisory_unlock($1::bigint) AS done',
      values: [advisoryLockKey('purge-expired')],
    });
    expect(client.statements).toHaveLength(2);
    expect(client.release).toHaveBeenCalledOnce();
    expect(client.release).toHaveBeenCalledWith();
    expect(client.listenerCount('error')).toBe(0);
  });

  it('marks the lease lost when its connection fails, and closes the connection on release', async () => {
    const { client, lock, log } = setup([row({ done: true })]);
    const lease = await lock.tryAcquire('purge-expired');
    const failure = new Error(
      'terminating connection due to administrator command'
    );

    client.emit('error', failure);

    expect(lease?.lost.aborted).toBe(true);
    expect(lease?.lost.reason).toBe(failure);
    expect(log.warn).toHaveBeenCalledWith(
      { err: failure, jobs: ['purge-expired'] },
      'job lock connection failed; its locks are lost'
    );

    await lease?.release();
    expect(client.statements).toHaveLength(1);
    expect(client.release).toHaveBeenCalledWith(true);
    // Errors the closing connection still emits have a listener.
    expect(() => client.emit('error', new Error('again'))).not.toThrow();
  });

  it('marks the lease lost when its connection ends', async () => {
    const { client, lock } = setup([row({ done: true })]);
    const lease = await lock.tryAcquire('purge-expired');

    client.emit('end');

    expect(lease?.lost.aborted).toBe(true);
  });

  it('closes the connection when the unlock fails', async () => {
    const failure = new Error('connection reset');
    const { client, lock, log } = setup([
      row({ done: true }),
      () => Promise.reject(failure),
    ]);
    const lease = await lock.tryAcquire('purge-expired');

    await expect(lease?.release()).resolves.toBeUndefined();

    expect(client.release).toHaveBeenCalledWith(failure);
    expect(log.warn).toHaveBeenCalledWith(
      { err: failure, job: 'purge-expired' },
      'job lock could not be released; closing its connection'
    );
  });

  it('closes the connection when the lock was not held at release', async () => {
    const { client, lock } = setup([row({ done: true }), row({ done: false })]);
    const lease = await lock.tryAcquire('purge-expired');

    await lease?.release();

    expect(client.release).toHaveBeenCalledWith(true);
  });

  it('closes the connection when the unlock does not answer in time', async () => {
    vi.useFakeTimers();
    const { client, lock } = setup([
      row({ done: true }),
      () => new Promise(() => undefined),
    ]);
    const lease = await lock.tryAcquire('purge-expired');

    const releasing = lease?.release();
    await vi.advanceTimersByTimeAsync(ADVISORY_LOCK_STATEMENT_TIMEOUT_MS);
    await releasing;

    expect(client.release).toHaveBeenCalledWith(expect.any(Error));
  });

  it('closes the connection and rethrows when the lock query fails', async () => {
    const failure = new Error('relation does not exist');
    const { client, lock } = setup([() => Promise.reject(failure)]);

    await expect(lock.tryAcquire('purge-expired')).rejects.toBe(failure);

    expect(client.release).toHaveBeenCalledWith(failure);
  });

  it('rethrows when no connection can be had', async () => {
    const failure = new Error('timeout exceeded when trying to connect');
    const pool = { connect: vi.fn(async () => Promise.reject(failure)) };
    const lock = createAdvisoryJobLock(pool, {
      warn: vi.fn(),
    } as unknown as FastifyBaseLogger);

    await expect(lock.tryAcquire('purge-expired')).rejects.toBe(failure);
  });

  describe('with several jobs', () => {
    /** A Postgres with one session per connection: who holds each lock, by client. */
    function database() {
      const clients: FakeClient[] = [];
      const holders = new Map<unknown, FakeClient>();
      let busy = 0;
      const pool = {
        connect: vi.fn(async () => {
          const client = new FakeClient([]);
          client.query = async (text: string, values: unknown[]) => {
            client.statements.push({ text, values });
            // `pg` deprecates a statement sent while another runs.
            busy += 1;
            expect(busy).toBe(1);
            await new Promise((resolve) => setImmediate(resolve));
            busy -= 1;
            const [key] = values;
            if (text.includes('pg_try_advisory_lock')) {
              const free = !holders.has(key) || holders.get(key) === client;
              if (free) holders.set(key, client);
              return { rows: [{ done: free }] };
            }
            return {
              rows: [
                { done: holders.get(key) === client && holders.delete(key) },
              ],
            };
          };
          clients.push(client);
          return client as unknown as AdvisoryLockClient;
        }),
      };
      const log = { warn: vi.fn() } as unknown as FastifyBaseLogger;
      return { clients, pool, lock: createAdvisoryJobLock(pool, log) };
    }
    const JOBS = Array.from({ length: 11 }, (_, index) => `job-${index}`);

    it('holds every lock on one connection, and gives it back with the last', async () => {
      const { clients, pool, lock } = database();

      const leases = await Promise.all(JOBS.map((job) => lock.tryAcquire(job)));

      expect(leases.every((lease) => lease !== null)).toBe(true);
      expect(pool.connect).toHaveBeenCalledOnce();
      const [last, ...others] = leases;
      await Promise.all(others.map(async (lease) => lease?.release()));
      expect(clients[0]?.release).not.toHaveBeenCalled();
      await last?.release();
      expect(clients[0]?.release).toHaveBeenCalledExactlyOnceWith();

      // The next lock takes a connection again.
      expect(await lock.tryAcquire('job-0')).not.toBeNull();
      expect(pool.connect).toHaveBeenCalledTimes(2);
    });

    it('refuses a second lease of a job it holds, which Postgres would grant', async () => {
      const { lock } = database();
      const first = await lock.tryAcquire('job-0');

      expect(await lock.tryAcquire('job-0')).toBeNull();

      await first?.release();
      expect(await lock.tryAcquire('job-0')).not.toBeNull();
    });

    it('marks every lease lost when the connection fails, and opens a new one', async () => {
      const { clients, pool, lock } = database();
      const [one, two] = await Promise.all([
        lock.tryAcquire('job-1'),
        lock.tryAcquire('job-2'),
      ]);

      clients[0]?.emit('error', new Error('terminated'));

      expect([one?.lost.aborted, two?.lost.aborted]).toEqual([true, true]);
      expect((await lock.tryAcquire('job-3'))?.lost.aborted).toBe(false);
      expect(pool.connect).toHaveBeenCalledTimes(2);
      await one?.release();
      expect(clients[0]?.release).not.toHaveBeenCalled();
      await two?.release();
      expect(clients[0]?.release).toHaveBeenCalledExactlyOnceWith(true);
    });

    it('keeps the other leases when one unlock fails, and closes the connection after them', async () => {
      const { clients, pool, lock } = database();
      const [one, two, three] = await Promise.all(
        ['job-1', 'job-2', 'job-3'].map((job) => lock.tryAcquire(job))
      );
      const failure = new Error('canceling statement due to statement timeout');
      vi.spyOn(clients[0] as FakeClient, 'query').mockRejectedValueOnce(
        failure
      );

      await one?.release();

      expect(two?.lost.aborted).toBe(false);
      expect(clients[0]?.release).not.toHaveBeenCalled();
      // A job done meanwhile gives its lock back at once, for the other nodes.
      await two?.release();
      expect(await lock.tryAcquire('job-2')).not.toBeNull();
      expect(pool.connect).toHaveBeenCalledTimes(2);
      expect(clients[0]?.release).not.toHaveBeenCalled();
      await three?.release();
      expect(clients[0]?.release).toHaveBeenCalledExactlyOnceWith(failure);
    });

    it('tries again after a failed connection', async () => {
      const { pool, lock } = database();
      pool.connect.mockRejectedValueOnce(
        new Error('timeout exceeded when trying to connect')
      );

      const [one, two] = await Promise.allSettled([
        lock.tryAcquire('job-1'),
        lock.tryAcquire('job-2'),
      ]);

      expect([one.status, two.status]).toEqual(['rejected', 'rejected']);
      expect(await lock.tryAcquire('job-1')).not.toBeNull();
    });
  });
});
