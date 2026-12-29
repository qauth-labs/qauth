import { randomBytes } from 'node:crypto';

import {
  PasswordCheckBusyError,
  type PasswordVerifier,
} from '@qauth-labs/server-sign-in-engine';

/** The Argon2id hasher of `@qauth-labs/server-password`, by shape. */
export interface Argon2Hasher {
  hashPassword(password: string): Promise<string>;
  verifyPassword(
    hashedPassword: string,
    plainPassword: string,
    options: { readonly queue: 'sign_in' }
  ): Promise<boolean>;
}

/** Where a failed dummy verification is reported. */
export interface PasswordVerifierLog {
  error(details: Record<string, unknown>, message: string): void;
}

/** The name of the error the hasher refuses a check with when its queue is full. */
const QUEUE_FULL = 'Argon2QueueFullError';

/**
 * The sign-in engine's password verifier over the auth server's Argon2id
 * hasher.
 *
 * The dummy verification (ADR-017 Decision 7) runs against the hash of a
 * random secret nobody holds, made once by the hasher itself, so its cost
 * parameters are the ones real hashes are stored with. Argon2id runs on the
 * libuv thread pool, and both paths wait in the hasher's one bounded queue of
 * sign-in checks, so a miss must queue for and cost what a hit does; while that
 * queue is full, both fail at once with a `PasswordCheckBusyError`. The dummy hash is made when the verifier is
 * built, so the first miss after a start costs no more than a hit.
 *
 * The two paths fail alike, so a failure tells no account from another: the
 * verification itself throws the same way on both (an outage the engine
 * refuses as `unavailable` for every identifier), while a failure to make the
 * dummy hash, which only misses meet, is logged and swallowed. A miss that
 * finds no dummy hash still spends one Argon2id computation, as a hit does:
 * it makes a new dummy hash in place of the verification, which costs the
 * same on the same thread pool, and keeps it for the next miss. The hasher
 * answers `false` for a hash it cannot read, as the engine's port asks.
 */
export function createArgon2PasswordVerifier(
  hasher: Argon2Hasher,
  log: PasswordVerifierLog
): PasswordVerifier {
  const makeDummyHash = (): Promise<string> => {
    const made = hasher.hashPassword(randomBytes(32).toString('hex'));
    // Awaited, and its failure handled, by the first miss.
    made.catch(() => undefined);
    return made;
  };
  // Made now, so the first miss after the server starts costs one
  // verification, as every other miss does, and not a hash on top.
  let dummyHash: Promise<string> | undefined = makeDummyHash();
  const check = async (hash: string, presented: string): Promise<boolean> => {
    try {
      return await hasher.verifyPassword(hash, presented, { queue: 'sign_in' });
    } catch (error) {
      if (error instanceof Error && error.name === QUEUE_FULL) {
        throw new PasswordCheckBusyError(error);
      }
      throw error;
    }
  };
  return Object.freeze({
    verify: check,
    async verifyDecoy(presented: string): Promise<void> {
      let hash: string;
      try {
        dummyHash ??= makeDummyHash();
        hash = await dummyHash;
      } catch (err) {
        log.error({ err }, 'could not make the dummy password hash');
        // The Argon2id computation this miss owes: a new dummy hash, made
        // now and kept for the next miss.
        dummyHash = makeDummyHash();
        try {
          await dummyHash;
        } catch (again) {
          dummyHash = undefined;
          log.error({ err: again }, 'could not make the dummy password hash');
        }
        return;
      }
      await check(hash, presented);
    },
  });
}
