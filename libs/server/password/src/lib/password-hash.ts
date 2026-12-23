import { randomBytes } from 'node:crypto';

import { hash, hashRaw, verify } from '@node-rs/argon2';
import { z } from 'zod';

import { type Pbkdf2HashFormat, readPbkdf2Hash, verifyPbkdf2 } from './pbkdf2-hash';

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
   * How many password-hash jobs may wait for a free slot before a verification that
   * asks to be shed (`shedWhenQueueFull`) is refused instead of queued
   * (default: 32). `0` refuses it whenever every slot is busy. Jobs that do not
   * ask to be shed always queue, and count toward the limit while they wait.
   */
  queueLimit: z.number().int().min(0, 'Queue limit must not be negative'),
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
   * @returns Hashed password string
   * @throws Error if hashing fails
   */
  hashPassword(password: string): Promise<string>;

  /**
   * Verify a password against a hash: an Argon2id one, or a PBKDF2 one an
   * import took over (`readPbkdf2Hash`). Both run in the same slots and wait
   * in the same queue.
   *
   * @param hashedPassword - Previously hashed password string
   * @param plainPassword - Plain text password to verify
   * @param options - See {@link VerifyPasswordOptions}
   * @returns True if password matches, false otherwise (including invalid hash format)
   * @throws {Argon2QueueFullError} Only with `shedWhenQueueFull`, when the queue is full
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
   * Refuse the verification with {@link Argon2QueueFullError}, before any hash
   * is computed, when every Argon2 slot is busy and `queueLimit` jobs already
   * wait for one. Without it the verification waits for its turn however long
   * the queue is.
   */
  shedWhenQueueFull?: boolean;
}

/**
 * Thrown by {@link PasswordHasher.verifyPassword} for a verification that
 * asked to be shed (`shedWhenQueueFull`) while the Argon2 queue was full. No
 * hash was computed and the verification holds no slot: the caller may answer
 * at once, for example with `503 Service Unavailable`.
 */
export class Argon2QueueFullError extends Error {
  /** The Argon2 jobs waiting for a slot when the verification was refused. */
  readonly queued: number;
  /** The configured `queueLimit`. */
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
 * surplus waits in a FIFO queue here instead of in libuv's. A verification
 * may ask to be refused rather than wait when that queue already holds
 * `queueLimit` jobs (`shedWhenQueueFull`), so a burst of client secrets fails
 * fast instead of waiting until its callers time out.
 *
 * The limit is process-wide, not per hasher, because the pool is. It reads
 * `UV_THREADPOOL_SIZE` directly because that is Node's own setting, which
 * libuv reads at startup, not application configuration.
 */
const LIBUV_THREADPOOL_SIZE = Number(process.env['UV_THREADPOOL_SIZE']) || 4;
const MAX_CONCURRENT_ARGON2_JOBS = Math.max(1, Math.floor(LIBUV_THREADPOOL_SIZE / 2));
let runningArgon2Jobs = 0;
const waitingArgon2Jobs: Array<() => void> = [];

/**
 * Run `job` once an Argon2 slot is free. Slots are handed over in FIFO order.
 *
 * With a `queueLimit`, a job that would have to wait behind that many others
 * is refused with {@link Argon2QueueFullError} instead, before it runs and
 * without taking a slot or a place in the queue.
 */
async function withArgon2Slot<T>(job: () => Promise<T>, queueLimit?: number): Promise<T> {
  if (runningArgon2Jobs < MAX_CONCURRENT_ARGON2_JOBS) {
    runningArgon2Jobs++;
  } else {
    if (queueLimit !== undefined && waitingArgon2Jobs.length >= queueLimit) {
      throw new Argon2QueueFullError(waitingArgon2Jobs.length, queueLimit);
    }
    // The finishing job hands its slot straight over, so the count stays put.
    await new Promise<void>((resolve) => waitingArgon2Jobs.push(resolve));
  }
  try {
    return await job();
  } finally {
    const next = waitingArgon2Jobs.shift();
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
export function passwordHashFormat(storedHash: string): PasswordHashFormat | undefined {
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
export function createPasswordHasher(config?: Partial<PasswordHashConfig>): PasswordHasher {
  // Merge with defaults and validate configuration
  const finalConfig = { ...DEFAULT_PASSWORD_CONFIG, ...config };
  const validatedConfig = passwordHashConfigSchema.parse(finalConfig);
  return {
    async hashPassword(password: string): Promise<string> {
      try {
        return await withArgon2Slot(() =>
          hash(password, {
            memoryCost: validatedConfig.memoryCost,
            timeCost: validatedConfig.timeCost,
            parallelism: validatedConfig.parallelism,
          })
        );
      } catch (error) {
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
          options?.shedWhenQueueFull ? validatedConfig.queueLimit : undefined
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
      const [memoryCost, timeCost, parallelism] = argon2id.slice(1).map(Number) as [
        number,
        number,
        number,
      ];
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
export async function argon2idDigest(secret: string, salt: Uint8Array): Promise<string> {
  if (salt.length < 16) throw new RangeError('an Argon2id digest needs a salt of 16 bytes or more');
  const raw = await withArgon2Slot(() => hashRaw(secret, { ...ARGON2ID_DIGEST_PARAMS, salt }));
  return `${ARGON2ID_DIGEST_PREFIX}${Buffer.from(raw).toString('base64url')}`;
}
