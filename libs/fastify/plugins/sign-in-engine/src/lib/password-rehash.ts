import { buildReplacedPasswordHash } from '@qauth-labs/server-federation';
import type { PasswordRehash } from '@qauth-labs/server-sign-in-engine';
import {
  normalizePassword,
  PASSWORD_NORMALIZATION_NFC,
} from '@qauth-labs/shared-validation';

/** The server's password hasher, by shape: what it writes, and whether a stored hash is weaker. */
export interface RehashingHasher {
  hashPassword(password: string): Promise<string>;
  needsRehash(storedHash: string): boolean;
}

/** A replaced hash, as its event records it: the format's name, and neither hash. */
export interface ReplacedPasswordHash<Format extends string> {
  readonly realmId: string;
  readonly userId: string;
  /** The client of the sign-in that replaced it. */
  readonly clientId: string;
  readonly previousFormat: Format;
}

/**
 * What the rehash reads and writes through, by shape. `Tx` is the database
 * transaction its write and its record share.
 */
export interface PasswordRehashDependencies<Tx, Format extends string> {
  readonly hasher: RehashingHasher;
  /** The format of a stored hash, or `undefined` for one nothing reads. */
  readonly formatOf: (storedHash: string) => Format | undefined;
  readonly userCredentials: {
    /** Write the hash only while the stored one is still `expectedPasswordHash`; whether it did. */
    replacePasswordHash(
      realmId: string,
      userId: string,
      expectedPasswordHash: string,
      replacement: Readonly<Record<string, unknown>>,
      tx?: Tx
    ): Promise<boolean>;
  };
  /** One database transaction: `work` commits with it, and a throw rolls it back. */
  readonly transaction: <T>(work: (tx: Tx) => Promise<T>) => Promise<T>;
  /** Record the replacement, in its transaction. */
  readonly recorded: (
    input: ReplacedPasswordHash<Format>,
    tx: Tx
  ) => Promise<void>;
}

/**
 * The sign-in engine's rehash over the auth server's repositories (#1342;
 * ADR-017 F1d and question 5).
 *
 * A stored hash the hasher calls weaker than its own (every PBKDF2 hash an
 * import took over, and an Argon2id one below the server's cost) is replaced
 * with the Argon2id hash of the password's NFC form, and its normalisation
 * marker with it, so from then on the password verifies in either spelling
 * (ADR-017 Decision 8). The new hash is made first, outside the transaction
 * (Argon2id is slow). Then one transaction writes it, only while the stored
 * hash is still the one the sign-in verified, and records it: a sign-in that
 * lost the race to another, or to a reset, writes and records nothing.
 */
export function createRepositoryPasswordRehash<Tx, Format extends string>(
  deps: PasswordRehashDependencies<Tx, Format>
): PasswordRehash {
  return Object.freeze<PasswordRehash>({
    async passwordProved({ realmId, userId, clientId, hash, presented }) {
      if (!deps.hasher.needsRehash(hash)) return;
      const previousFormat = deps.formatOf(hash);
      // Nothing the hasher asks to replace is in a format nothing reads.
      if (previousFormat === undefined) return;
      const replacement = buildReplacedPasswordHash(
        await deps.hasher.hashPassword(normalizePassword(presented)),
        PASSWORD_NORMALIZATION_NFC
      );
      await deps.transaction(async (tx) => {
        const replaced = await deps.userCredentials.replacePasswordHash(
          realmId,
          userId,
          hash,
          { ...replacement },
          tx
        );
        if (replaced)
          await deps.recorded(
            { realmId, userId, clientId, previousFormat },
            tx
          );
      });
    },
  });
}
