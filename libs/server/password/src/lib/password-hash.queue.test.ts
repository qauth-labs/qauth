import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * The bounded Argon2 queue (#751, GHSA-7fxx-3c59-jx98).
 *
 * `@node-rs/argon2` is replaced by jobs the test finishes by hand, so a slot
 * stays busy for exactly as long as the test wants and every hash the hasher
 * starts is counted. The module is loaded fresh per test, with a 4-thread pool,
 * so its slot count (2) and its queue start empty. `node:crypto`'s `pbkdf2`,
 * which verifies an imported hash (#1342), is finished by hand the same way.
 */

/** One Argon2 job the hasher started and the test has not finished yet. */
interface PendingJob {
  finish(valid: boolean): void;
}

const started: PendingJob[] = [];

vi.mock('@node-rs/argon2', () => ({
  hash: vi.fn(async () => '$argon2id$stub'),
  verify: vi.fn(
    () =>
      new Promise<boolean>((resolve) => {
        started.push({ finish: resolve });
      })
  ),
}));

/** A PBKDF2 hash as an import stores it, whose key is 32 bytes of 7. */
const PBKDF2_KEY = Buffer.alloc(32, 7);
const PBKDF2_STORED = `$pbkdf2-sha256$i=600000$BwcHBwcHBwcHBwcHBwcHBw$${PBKDF2_KEY.toString('base64').replace('=', '')}`;

vi.mock('node:crypto', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:crypto')>()),
  pbkdf2: vi.fn(
    (
      _password: string,
      _salt: Buffer,
      _iterations: number,
      keyLength: number,
      _digest: string,
      done: (error: Error | null, key: Buffer) => void
    ) => {
      started.push({
        finish: (valid) =>
          done(null, valid ? PBKDF2_KEY : Buffer.alloc(keyLength)),
      });
    }
  ),
}));

type PasswordHashModule = typeof import('./password-hash');
type PasswordQueue = import('./password-hash').PasswordQueue;

/** Let every settled promise run its continuations. */
async function flush(): Promise<void> {
  for (let i = 0; i < 10; i++) await Promise.resolve();
}

describe('Argon2 queue limit', () => {
  let module: PasswordHashModule;

  beforeEach(async () => {
    started.length = 0;
    vi.clearAllMocks();
    vi.stubEnv('UV_THREADPOOL_SIZE', '4');
    vi.resetModules();
    module = await import('./password-hash');
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  /**
   * Fill both slots and put `waiting` verifications of `queue` in it. Returns
   * their results, in order.
   */
  async function occupy(
    hasher: ReturnType<PasswordHashModule['createPasswordHasher']>,
    waiting: number,
    queue?: PasswordQueue
  ): Promise<Promise<boolean>[]> {
    const results = Array.from({ length: 2 + waiting }, () =>
      hasher.verifyPassword(
        '$argon2id$stored',
        'presented',
        queue === undefined ? undefined : { queue }
      )
    );
    await flush();
    // Two slots: only two hashes started, the rest wait in the queue.
    expect(started).toHaveLength(2);
    return results;
  }

  /** Finish the job in the oldest slot and let the queue hand it over. */
  async function finishOldest(valid = false): Promise<void> {
    started.shift()?.finish(valid);
    await flush();
  }

  it('refuses a verification at once, with no hash computed, when the queue is full', async () => {
    const hasher = module.createPasswordHasher({ queueLimit: 3 });
    const queued = await occupy(hasher, 3, 'client_secret');

    const shed = hasher.verifyPassword('$argon2id$stored', 'presented', {
      queue: 'client_secret',
    });

    // Refused while both slots are still busy: nothing it could have waited
    // for has finished.
    await expect(shed).rejects.toBeInstanceOf(module.Argon2QueueFullError);
    await expect(shed).rejects.toMatchObject({ queued: 3, queueLimit: 3 });
    const { verify } = await import('@node-rs/argon2');
    expect(verify).toHaveBeenCalledTimes(2);
    expect(started).toHaveLength(2);

    // The refusal took neither a slot nor a place in the queue: the five
    // verifications in front of it all run, each in its turn.
    for (let i = 0; i < 5; i++) await finishOldest(true);
    expect(await Promise.all(queued)).toEqual(Array(5).fill(true));
    expect(verify).toHaveBeenCalledTimes(5);
    expect(started).toHaveLength(0);
  });

  it('admits a verification that asks to be shed while the queue is below the limit', async () => {
    const hasher = module.createPasswordHasher({ queueLimit: 3 });
    const queued = await occupy(hasher, 2, 'client_secret');

    const admitted = hasher.verifyPassword('$argon2id$stored', 'presented', {
      queue: 'client_secret',
    });
    for (let i = 0; i < 5; i++) await finishOldest(true);

    expect(await admitted).toBe(true);
    expect(await Promise.all(queued)).toEqual(Array(4).fill(true));
  });

  it('admits a shed verification again once the queue drains below the limit', async () => {
    const hasher = module.createPasswordHasher({ queueLimit: 1 });
    const queued = await occupy(hasher, 1, 'client_secret');

    await expect(
      hasher.verifyPassword('$argon2id$stored', 'presented', {
        queue: 'client_secret',
      })
    ).rejects.toBeInstanceOf(module.Argon2QueueFullError);

    // One slot finishes and the waiting job takes it: the queue is empty.
    await finishOldest();
    const admitted = hasher.verifyPassword('$argon2id$stored', 'presented', {
      queue: 'client_secret',
    });
    await flush();
    expect(started).toHaveLength(2);

    while (started.length > 0) await finishOldest(true);
    expect(await admitted).toBe(true);
    expect(await Promise.all(queued)).toEqual([false, true, true]);
  });

  it('queues a job that names no queue, however many wait', async () => {
    const hasher = module.createPasswordHasher({
      queueLimit: 0,
      signInQueueLimit: 0,
    });
    const queued = await occupy(hasher, 5);

    while (started.length > 0) await finishOldest(true);
    expect(await Promise.all(queued)).toEqual(Array(7).fill(true));
  });

  it('with a limit of 0, refuses a shed verification whenever every slot is busy', async () => {
    const hasher = module.createPasswordHasher({ queueLimit: 0 });
    const running = await occupy(hasher, 0);

    await expect(
      hasher.verifyPassword('$argon2id$stored', 'presented', {
        queue: 'client_secret',
      })
    ).rejects.toMatchObject({ queued: 0, queueLimit: 0 });

    await finishOldest(true);
    // A free slot: admitted, and started at once.
    const admitted = hasher.verifyPassword('$argon2id$stored', 'presented', {
      queue: 'client_secret',
    });
    await flush();
    expect(started).toHaveLength(2);
    while (started.length > 0) await finishOldest(false);
    expect(await admitted).toBe(false);
    expect(await Promise.all(running)).toEqual([true, false]);
  });

  it('counts the jobs of every hasher in the process against the limit', async () => {
    // The slots and the queue belong to the libuv pool, not to one hasher.
    const first = module.createPasswordHasher({ queueLimit: 32 });
    const second = module.createPasswordHasher({ queueLimit: 2 });
    const queued = await occupy(first, 2, 'client_secret');

    await expect(
      second.verifyPassword('$argon2id$stored', 'presented', {
        queue: 'client_secret',
      })
    ).rejects.toBeInstanceOf(module.Argon2QueueFullError);

    while (started.length > 0) await finishOldest(true);
    expect(await Promise.all(queued)).toEqual(Array(4).fill(true));
  });

  /** How a verification ended, or `waiting` while it has not. */
  async function outcomeOf(verification: Promise<boolean>): Promise<string> {
    const ended = verification.then(String, (error: Error) => error.name);
    await flush();
    return Promise.race([ended, Promise.resolve('waiting')]);
  }

  it('refuses a sign-in check at once when the sign-in queue is full', async () => {
    const hasher = module.createPasswordHasher({ signInQueueLimit: 3 });
    const queued = await occupy(hasher, 3, 'sign_in');

    const refused = hasher.verifyPassword('$argon2id$stored', 'presented', {
      queue: 'sign_in',
    });

    expect(await outcomeOf(refused)).toBe('Argon2QueueFullError');
    await expect(refused).rejects.toMatchObject({ queued: 3, queueLimit: 3 });
    while (started.length > 0) await finishOldest(true);
    expect(await Promise.all(queued)).toEqual(Array(5).fill(true));
  });

  it('refuses a registration at once when its queue is full, and keeps it off the others', async () => {
    const hasher = module.createPasswordHasher({ queueLimit: 2 });
    const { hash } = await import('@node-rs/argon2');
    const running = await occupy(hasher, 0);
    const waiting = [1, 2].map(() =>
      hasher.hashPassword('secret', { queue: 'registration' })
    );

    await expect(
      hasher.hashPassword('secret', { queue: 'registration' })
    ).rejects.toBeInstanceOf(module.Argon2QueueFullError);
    expect(hash).not.toHaveBeenCalled();
    // A client-secret check still finds its own queue empty.
    const secret = hasher.verifyPassword('$argon2id$secret', 'presented', {
      queue: 'client_secret',
    });
    expect(await outcomeOf(secret)).toBe('waiting');

    while (started.length > 0) await finishOldest(true);
    expect(await Promise.all(waiting)).toEqual(Array(2).fill('$argon2id$stub'));
    expect(await secret).toBe(true);
    await Promise.all(running);
  });

  it('gives a client-secret check the next slot while the sign-in queue is full', async () => {
    const hasher = module.createPasswordHasher({
      queueLimit: 1,
      signInQueueLimit: 3,
    });
    const { verify } = await import('@node-rs/argon2');
    const queued = await occupy(hasher, 3, 'sign_in');

    const secret = hasher.verifyPassword('$argon2id$secret', 'presented', {
      queue: 'client_secret',
    });
    expect(await outcomeOf(secret)).toBe('waiting');
    await finishOldest(true);

    expect(vi.mocked(verify).mock.calls.map(([hash]) => hash)).toEqual([
      '$argon2id$stored',
      '$argon2id$stored',
      '$argon2id$secret',
    ]);
    while (started.length > 0) await finishOldest(true);
    expect(await secret).toBe(true);
    expect(await Promise.all(queued)).toEqual(Array(5).fill(true));
  });

  it('hands the slots to the queues in turn, so none keeps another waiting', async () => {
    const hasher = module.createPasswordHasher();
    const { verify } = await import('@node-rs/argon2');
    const all = await occupy(hasher, 0);
    const check = (hash: string, queue?: PasswordQueue) =>
      all.push(
        hasher.verifyPassword(
          hash,
          'presented',
          queue === undefined ? {} : { queue }
        )
      );
    for (const n of [1, 2, 3]) check(`secret-${n}`, 'client_secret');
    for (const n of [1, 2]) check(`other-${n}`);
    check('sign-in-1', 'sign_in');

    while (started.length > 0) await finishOldest(true);

    expect(await Promise.all(all)).toEqual(Array(8).fill(true));
    const order = vi
      .mocked(verify)
      .mock.calls.slice(2)
      .map(([hash]) => String(hash));
    // Each queue is served within one turn of the others, in its own order.
    expect([...order.slice(0, 3)].sort()).toEqual([
      'other-1',
      'secret-1',
      'sign-in-1',
    ]);
    expect([...order.slice(3, 5)].sort()).toEqual(['other-2', 'secret-2']);
    expect(order[5]).toBe('secret-3');
  });

  it('sheds a PBKDF2 verification as it sheds an Argon2 one, with no key derived (#1342)', async () => {
    const hasher = module.createPasswordHasher({ queueLimit: 3 });
    const { pbkdf2 } = await import('node:crypto');
    const queued = await occupy(hasher, 3, 'client_secret');

    const shed = hasher.verifyPassword(PBKDF2_STORED, 'presented', {
      queue: 'client_secret',
    });

    await expect(shed).rejects.toBeInstanceOf(module.Argon2QueueFullError);
    await expect(shed).rejects.toMatchObject({ queued: 3, queueLimit: 3 });
    expect(pbkdf2).not.toHaveBeenCalled();

    while (started.length > 0) await finishOldest(true);
    expect(await Promise.all(queued)).toEqual(Array(5).fill(true));
    expect(pbkdf2).not.toHaveBeenCalled();
  });

  it('runs a PBKDF2 verification in the same slots and queue as Argon2 (#1342)', async () => {
    const hasher = module.createPasswordHasher({ queueLimit: 1 });
    const { pbkdf2 } = await import('node:crypto');
    // Three of them: two take the slots, the third waits.
    const running = Array.from({ length: 3 }, () =>
      hasher.verifyPassword(PBKDF2_STORED, 'presented', {
        queue: 'client_secret',
      })
    );
    await flush();
    expect(pbkdf2).toHaveBeenCalledTimes(2);

    // Every slot is busy and one job waits: an Argon2 verification is shed too.
    await expect(
      hasher.verifyPassword('$argon2id$stored', 'presented', {
        queue: 'client_secret',
      })
    ).rejects.toMatchObject({ queued: 1, queueLimit: 1 });

    await finishOldest(true);
    expect(pbkdf2).toHaveBeenCalledTimes(3);
    await finishOldest(false);
    await finishOldest(true);
    expect(await Promise.all(running)).toEqual([true, false, true]);
  });

  it('still answers false, not a refusal, for a shed verification Argon2 rejects', async () => {
    const hasher = module.createPasswordHasher();
    const { verify } = await import('@node-rs/argon2');
    vi.mocked(verify).mockRejectedValueOnce(new Error('invalid hash'));

    await expect(
      hasher.verifyPassword('not-a-hash', 'presented', {
        queue: 'client_secret',
      })
    ).resolves.toBe(false);
  });
});

describe('queueLimit configuration', () => {
  it('defaults to 32 client-secret checks and 64 sign-in checks', async () => {
    const { DEFAULT_PASSWORD_CONFIG } = await import('./password-hash');
    expect(DEFAULT_PASSWORD_CONFIG.queueLimit).toBe(32);
    expect(DEFAULT_PASSWORD_CONFIG.signInQueueLimit).toBe(64);
  });

  it('refuses a negative or fractional limit', async () => {
    const { createPasswordHasher } = await import('./password-hash');
    expect(() => createPasswordHasher({ queueLimit: -1 })).toThrow();
    expect(() => createPasswordHasher({ queueLimit: 1.5 })).toThrow();
    expect(() => createPasswordHasher({ signInQueueLimit: -1 })).toThrow();
  });
});
