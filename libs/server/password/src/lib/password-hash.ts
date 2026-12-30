import { randomBytes } from 'node:crypto';

import { hash, hashRaw, verify } from '@node-rs/argon2';
import { z } from 'zod';

import {
  type Pbkdf2HashFormat,
  readPbkdf2Hash,
  verifyPbkdf2,
} from './pbkdf2-hash';

/**
 * Password hashing configuration schema
 */
export const passwordHashConfigSchema = z.object({
  /**
   * Memory cost in KB (default: 65536 = 64MB)
   * Minimum: 1 KB, recommended: at least 8192 KB (8MB) for security
   */
  memoryCost: z.number().int().min(1, 'Memory cost must be at least 1 KB'),
  /**
   * Time cost / iterations (default: 3)
   * Minimum: 1, maximum: 10 (higher values may cause performance issues)
   */
  timeCost: z
    .number()
    .int()
    .min(1, 'Time cost must be at least 1')
    .max(10, 'Time cost must not exceed 10'),
  /**
   * Parallelism / threads (default: 4)
   * Minimum: 1, maximum: 255 (Argon2 specification limit)
   */
  parallelism: z
    .number()
    .int()
    .min(1, 'Parallelism must be at least 1')
    .max(255, 'Parallelism must not exceed 255'),
  /**
   * How many client-secret checks may wait for a free slot before a further
   * one is refused instead of queued (default: 32). `0` refuses one whenever
   * every slot is busy. The `client_secret` queue counts, and the
   * `registration` queue has the same limit, counted apart.
   */
  queueLimit: z.number().int().min(0, 'Queue limit must not be negative'),
  /** The same for the sign-in checks of the `sign_in` queue (default: 64). */
  signInQueueLimit: z
    .number()
    .int()
    .min(0, 'Sign-in queue limit must not be negative'),
});

/**
 * Password hashing configuration
 */
export type PasswordHashConfig = z.infer<typeof passwordHashConfigSchema>;

/**
 * The format of a stored password hash: QAuth's own, or one an import took
 * over from another identity provider (#1342).
 */
export type PasswordHashFormat = 'argon2id' | Pbkdf2HashFormat;

/**
 * Password hasher interface
 */
export interface PasswordHasher {
  /**
   * Hash a password using Argon2id, the only format QAuth writes
   *
   * @param password - Plain text password to hash
   * @param options - See {@link HashPasswordOptions}
   * @returns Hashed password string
   * @throws {Argon2QueueFullError} Only with `queue`, when that queue is full
   * @throws Error if hashing fails
   */
  hashPassword(
    password: string,
    options?: HashPasswordOptions
  ): Promise<string>;

  /**
   * Verify a password against a hash: an Argon2id one, or a PBKDF2 one an
   * import took over (`readPbkdf2Hash`). Both run in the same slots and wait
   * in the same queues.
   *
   * @param hashedPassword - Previously hashed password string
   * @param plainPassword - Plain text password to verify
   * @param options - See {@link VerifyPasswordOptions}
   * @returns True if password matches, false otherwise (including invalid hash format)
   * @throws {Argon2QueueFullError} Only with `queue`, when that queue is full
   */
  verifyPassword(
    hashedPassword: string,
    plainPassword: string,
    options?: VerifyPasswordOptions
  ): Promise<boolean>;

  /**
   * Whether a stored hash is weaker than what {@link PasswordHasher.hashPassword}
   * writes, so that the next successful verification should replace it (#1342):
   * every PBKDF2 hash, and an Argon2id hash whose memory, time or parallelism is
   * below this hasher's. A hash in no format the hasher reads is never verified,
   * and so never replaced.
   *
   * @param storedHash - The stored hash string
   */
  needsRehash(storedHash: string): boolean;

  /**
   * A well-formed Argon2id string, with this hasher's parameters, that no
   * password matches (#1342): a random salt, and a random digest that is the
   * hash of nothing. It takes the place of a hash that must stop working, and
   * verifying a password against it costs what a wrong password for any other
   * account costs. No hash is computed to make one.
   */
  unmatchableHash(): string;
}

/**
 * Options of {@link PasswordHasher.verifyPassword}.
 */
export interface VerifyPasswordOptions {
  /**
   * The bounded queue the verification waits in ({@link PasswordQueue}). It is
   * refused with {@link Argon2QueueFullError}, before any hash is computed,
   * when every Argon2 slot is busy and that queue holds its limit. Without it
   * the verification waits for its turn however many wait.
   */
  queue?: PasswordQueue;
}

/** Options of {@link PasswordHasher.hashPassword}. */
export interface HashPasswordOptions {
  /** The bounded queue the hash waits in, as {@link VerifyPasswordOptions.queue}. */
  queue?: PasswordQueue;
}

/**
 * The bounded queues of the Argon2 slots: `sign_in` for the password checks of
 * a sign-in, `client_secret` for those of a client, `registration` for the
 * secret of a client that registers itself. Each has its own limit, and none
 * can keep another from the slots.
 */
export type PasswordQueue = 'sign_in' | 'client_secret' | 'registration';

/**
 * Thrown by {@link PasswordHasher.verifyPassword} and
 * {@link PasswordHasher.hashPassword} for a job whose bounded queue
 * ({@link PasswordQueue}) was full. No
 * hash was computed and the job holds no slot: the caller may answer
 * at once, for example with `503 Service Unavailable`.
 */
export class Argon2QueueFullError extends Error {
  /** The jobs waiting in its queue when the job was refused. */
  readonly queued: number;
  /** That queue's configured limit. */
  readonly queueLimit: number;

  constructor(queued: number, queueLimit: number) {
    super('The Argon2 queue is full');
    this.name = 'Argon2QueueFullError';
    this.queued = queued;
    this.queueLimit = queueLimit;
    Object.setPrototypeOf(this, Argon2QueueFullError.prototype);
  }
}

/**
 * Default password hashing configuration
 * These values provide a good balance between security and performance
 */
export const DEFAULT_PASSWORD_CONFIG: PasswordHashConfig = {
  memoryCost: 65536, // 64MB
  timeCost: 3,
  parallelism: 4,
  queueLimit: 32,
  signInQueueLimit: 64,
};

/**
 * Upper bound on password-hash jobs run at once: Argon2 through
 * `@node-rs/argon2`, and the verification of an imported PBKDF2 hash through
 * `node:crypto` (#1342), which holds a thread as long as its iterations take;
 * the import limits them.
 *
 * Every job occupies one libuv thread-pool thread for the whole derivation
 * (~100 ms at the default cost). That pool, 4 threads unless
 * `UV_THREADPOOL_SIZE` says otherwise, is shared with WebCrypto, so with every
 * JWT signature and verification, and with pg's SCRAM handshake. Left
 * unbounded, a burst of client secrets or passwords that stays inside the
 * per-route rate limits fills the pool and stalls every token check on the
 * server for seconds. Half the pool is kept free for everything else; the
 * surplus waits in queues here instead of in libuv's. Sign-in checks,
 * client-secret checks and the secrets of dynamic registrations wait in bounded
 * queues of their own
 * ({@link PasswordQueue}), so a burst fails fast instead of waiting until its
 * callers time out; every other job waits in one more, unbounded. A free
 * slot goes to the queues in turn, so a burst in one never holds up another.
 *
 * The limit is process-wide, not per hasher, because the pool is. It reads
 * `UV_THREADPOOL_SIZE` directly because that is Node's own setting, which
 * libuv reads at startup, not application configuration.
 */
const LIBUV_THREADPOOL_SIZE = Number(process.env['UV_THREADPOOL_SIZE']) || 4;
const MAX_CONCURRENT_ARGON2_JOBS = Math.max(
  1,
  Math.floor(LIBUV_THREADPOOL_SIZE / 2)
);
let runningArgon2Jobs = 0;
type QueueName = PasswordQueue | 'other';
/** The waiting jobs, the queue whose turn is next first. */
const waitingArgon2Jobs: {
  readonly name: QueueName;
  readonly jobs: Array<() => void>;
}[] = [
  { name: 'client_secret', jobs: [] },
  { name: 'sign_in', jobs: [] },
  { name: 'registration', jobs: [] },
  { name: 'other', jobs: [] },
];

/** Take the next waiting job: the first of the queue whose turn it is, which goes last then. */
function nextWaitingJob(): (() => void) | undefined {
  const turn = waitingArgon2Jobs.findIndex(({ jobs }) => jobs.length > 0);
  if (turn < 0) return undefined;
  const [queue] = waitingArgon2Jobs.splice(turn, 1);
  if (queue === undefined) return undefined;
  waitingArgon2Jobs.push(queue);
  return queue.jobs.shift();
}

/**
 * Run `job` once an Argon2 slot is free. Each queue is served in FIFO order,
 * and the queues in turn.
 *
 * In a `bounded` queue, a job that would have to wait behind `limit` others of
 * it is refused with {@link Argon2QueueFullError} instead, before it runs and
 * without taking a slot or a place in the queue.
 */
async function withArgon2Slot<T>(
  job: () => Promise<T>,
  bounded?: { readonly queue: PasswordQueue; readonly limit: number }
): Promise<T> {
  if (runningArgon2Jobs < MAX_CONCURRENT_ARGON2_JOBS) {
    runningArgon2Jobs++;
  } else {
    const name: QueueName = bounded?.queue ?? 'other';
    const waiting = waitingArgon2Jobs.find(
      (queue) => queue.name === name
    )?.jobs;
    if (waiting === undefined) throw new Error('not an Argon2 queue');
    if (bounded !== undefined && waiting.length >= bounded.limit) {
      throw new Argon2QueueFullError(waiting.length, bounded.limit);
    }
    // The finishing job hands its slot straight over, so the count stays put.
    await new Promise<void>((resolve) => waiting.push(resolve));
  }
  try {
    return await job();
  } finally {
    const next = nextWaitingJob();
    if (next) {
      next();
    } else {
      runningArgon2Jobs--;
    }
  }
}

/** An Argon2id hash as `@node-rs/argon2` writes it, up to its salt: memory, time, parallelism. */
const ARGON2ID_PARAMETERS = /^\$argon2id\$v=\d+\$m=(\d+),t=(\d+),p=(\d+)\$/;

/**
 * The format of a stored password hash, or `undefined` for one QAuth does not
 * read. It says nothing about whether a password matches it.
 */
export function passwordHashFormat(
  storedHash: string
): PasswordHashFormat | undefined {
  if (ARGON2ID_PARAMETERS.test(storedHash)) return 'argon2id';
  return readPbkdf2Hash(storedHash)?.format;
}

/** Random bytes in the PHC string format's base64, which has no padding. */
function randomBase64(bytes: number): string {
  return randomBytes(bytes).toString('base64').replace(/=+$/, '');
}

/**
 * Create a password hasher with the given configuration
 *
 * @param config - Optional partial password hashing configuration. Missing values will use defaults.
 * @returns Password hasher object, see {@link PasswordHasher}
 * @throws {z.ZodError} If the configuration is invalid
 *
 * @example
 * ```typescript
 * // Use all defaults
 * const hasher = createPasswordHasher();
 *
 * // Override only specific values
 * const customHasher = createPasswordHasher({
 *   memoryCost: 32768,
 * });
 *
 * // Or provide full configuration
 * const fullHasher = createPasswordHasher({
 *   memoryCost: 65536,
 *   timeCost: 3,
 *   parallelism: 4,
 * });
 *
 * const hashed = await hasher.hashPassword('mySecurePassword123');
 * const isValid = await hasher.verifyPassword(hashed, 'mySecurePassword123');
 * ```
 */
export function createPasswordHasher(
  config?: Partial<PasswordHashConfig>
): PasswordHasher {
  // Merge with defaults and validate configuration
  const finalConfig = { ...DEFAULT_PASSWORD_CONFIG, ...config };
  const validatedConfig = passwordHashConfigSchema.parse(finalConfig);
  const limits: Record<PasswordQueue, number> = {
    client_secret: validatedConfig.queueLimit,
    sign_in: validatedConfig.signInQueueLimit,
    registration: validatedConfig.queueLimit,
  };
  const boundedBy = (queue: PasswordQueue | undefined) =>
    queue === undefined ? undefined : { queue, limit: limits[queue] };
  return {
    async hashPassword(
      password: string,
      options?: HashPasswordOptions
    ): Promise<string> {
      try {
        return await withArgon2Slot(
          () =>
            hash(password, {
              memoryCost: validatedConfig.memoryCost,
              timeCost: validatedConfig.timeCost,
              parallelism: validatedConfig.parallelism,
            }),
          boundedBy(options?.queue)
        );
      } catch (error) {
        if (error instanceof Argon2QueueFullError) throw error;
        throw new Error(
          `Failed to hash password: ${error instanceof Error ? error.message : 'Unknown error'}`,
          { cause: error }
        );
      }
    },

    async verifyPassword(
      hashedPassword: string,
      plainPassword: string,
      options?: VerifyPasswordOptions
    ): Promise<boolean> {
      try {
        const pbkdf2 = readPbkdf2Hash(hashedPassword);
        return await withArgon2Slot(
          () =>
            pbkdf2 === undefined
              ? verify(hashedPassword, plainPassword)
              : verifyPbkdf2(pbkdf2, plainPassword),
          boundedBy(options?.queue)
        );
      } catch (error) {
        // A shed verification is no answer about the password: the caller
        // must tell it apart from a wrong one.
        if (error instanceof Argon2QueueFullError) throw error;
        // Return false for all other errors (incorrect password, invalid hash format, etc.)
        return false;
      }
    },

    needsRehash(storedHash: string): boolean {
      const argon2id = ARGON2ID_PARAMETERS.exec(storedHash);
      if (argon2id === null) return readPbkdf2Hash(storedHash) !== undefined;
      const [memoryCost, timeCost, parallelism] = argon2id
        .slice(1)
        .map(Number) as [number, number, number];
      return (
        memoryCost < validatedConfig.memoryCost ||
        timeCost < validatedConfig.timeCost ||
        parallelism < validatedConfig.parallelism
      );
    },

    unmatchableHash(): string {
      const { memoryCost, timeCost, parallelism } = validatedConfig;
      const parameters = `m=${memoryCost},t=${timeCost},p=${parallelism}`;
      return `$argon2id$v=19$${parameters}$${randomBase64(16)}$${randomBase64(32)}`;
    },
  };
}

/**
 * The fixed parameters of {@link argon2idDigest} (#655): OWASP's minimum for
 * Argon2id (19 MiB, 2 passes, 1 lane) and a 32-byte output. They are part of
 * every digest's value, which must stay the same for the same secret: never
 * the deployment's `PASSWORD_*` costs, which an operator may change.
 */
export const ARGON2ID_DIGEST_PARAMS = Object.freeze({
  memoryCost: 19456,
  timeCost: 2,
  parallelism: 1,
  outputLen: 32,
});

/** The prefix of every {@link argon2idDigest}: the algorithm and its parameters, PHC-style. */
export const ARGON2ID_DIGEST_PREFIX = `argon2id$m=${ARGON2ID_DIGEST_PARAMS.memoryCost},t=${ARGON2ID_DIGEST_PARAMS.timeCost},p=${ARGON2ID_DIGEST_PARAMS.parallelism}$`;

/**
 * A deterministic Argon2id digest of `secret` under `salt` (#655): the same
 * value for the same secret and salt, so it can be looked up, and as slow to
 * guess as a password hash. For a secret with entropy of its own that must
 * be found by itself, such as a recovery code of an account with no other
 * identifier; never for a password, which needs a salt of its own
 * ({@link createPasswordHasher}). It runs in the same Argon2 slots as every
 * password hash, so a burst of them waits its turn.
 *
 * @param secret - The secret, in the form it is compared in.
 * @param salt - At least 16 bytes, the same for every secret one lookup may find.
 * @returns `argon2id$m=19456,t=2,p=1$` and the digest, base64url.
 */
export async function argon2idDigest(
  secret: string,
  salt: Uint8Array
): Promise<string> {
  if (salt.length < 16)
    throw new RangeError('an Argon2id digest needs a salt of 16 bytes or more');
  const raw = await withArgon2Slot(() =>
    hashRaw(secret, { ...ARGON2ID_DIGEST_PARAMS, salt })
  );
  return `${ARGON2ID_DIGEST_PREFIX}${Buffer.from(raw).toString('base64url')}`;
}
