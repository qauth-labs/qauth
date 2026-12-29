import {
  buildPasswordCredentialData,
  PASSWORD_PROVIDER_TYPE,
  passwordCredentialDataSchema,
  presentedPasswordFor,
} from '@qauth-labs/server-federation';
import type {
  NewPasswordCheck,
  PasswordReplacement,
  PasswordUpdates,
} from '@qauth-labs/server-sign-in-engine';

/**
 * The repositories the password update writes through, by shape, so this
 * library takes the auth server's decorated repositories as they are and
 * depends on no database library. `Tx` is the database transaction they share.
 */
export interface PasswordUpdateRepositories<Tx> {
  readonly userCredentials: {
    findByRealmProviderSub(
      realmId: string,
      providerType: string,
      externalSub: string,
      tx?: Tx
    ): Promise<
      | {
          readonly id: string;
          readonly userId: string;
          readonly credentialData: Record<string, unknown>;
        }
      | undefined
    >;
    /**
     * Replace the password's keys of the credential and clear its disabled
     * mark, only while its hash is `expectedPasswordHash`; `undefined` when it
     * is not, or the credential is gone.
     */
    updatePassword(
      realmId: string,
      id: string,
      passwordData: Readonly<Record<string, unknown>>,
      tx: Tx,
      options: { readonly expectedPasswordHash: string }
    ): Promise<unknown>;
  };
  readonly users: {
    /** End the account's unused set-up or reset link. */
    endSetupLink(realmId: string, userId: string, tx: Tx): Promise<unknown>;
    findById(
      realmId: string,
      id: string,
      tx?: Tx
    ): Promise<{ readonly id: string; readonly enabled: boolean } | undefined>;
  };
  readonly userRequiredActions: {
    remove(
      realmId: string,
      userId: string,
      action: 'update_password',
      tx?: Tx
    ): Promise<unknown>;
  };
}

/** One database transaction: `work` commits with it, and a throw rolls it back. */
export type PasswordUpdateTransaction<Tx> = <T>(
  work: (tx: Tx) => Promise<T>
) => Promise<T>;

/** What the update reads of the realm's password policy, and how it hashes. */
export interface PasswordUpdatePolicy {
  /** The realm's `password.minLength`. */
  minLength(realmId: string): Promise<number>;
  /** The realm's password policy for a new password, with the address as a context word. */
  check(input: {
    readonly realmId: string;
    readonly identifier: string;
    readonly password: string;
  }): Promise<NewPasswordCheck>;
  /** The Argon2id hash of a password already in its stored form. */
  hash(password: string): Promise<string>;
  /** Whether `password` is the one `hash` was made of. */
  verify(hash: string, password: string): Promise<boolean>;
}

/** A forced update that replaced a password: whose, and for which client's sign-in. */
export interface ReplacedPassword {
  readonly realmId: string;
  readonly clientId: string;
  readonly userId: string;
  /** When the sign-in that made it began, in epoch milliseconds. */
  readonly startedAt: number;
}

/** What records a replaced password, and what follows it. */
export interface PasswordUpdateHooks<Tx> {
  /**
   * Whether the sign-in still stands: no reset, password change or removal of
   * a credential ended it while its round ran. Asked once the hash that the
   * new one replaces was read: a change of the password leaves its mark
   * before it commits, so either this sees it or the write finds another hash.
   */
  signInStands(account: {
    readonly realmId: string;
    readonly userId: string;
  }): Promise<boolean>;
  /** In the replacement's transaction: a throw rolls it back. */
  recorded(replaced: ReplacedPassword, tx: Tx): Promise<void>;
  /**
   * Once it committed: end what the old password opened. The new password
   * stands, so this never rejects. `endedBefore` is the cutoff it left for the
   * account's other sign-ins in progress, absent when it could leave none or
   * took the place of one that ends this sign-in too.
   */
  committed(
    replaced: ReplacedPassword
  ): Promise<{ readonly endedBefore?: number }>;
}

/**
 * The sign-in engine's forced password update over the auth server's
 * repositories (#635; ADR-002: a password lives in its `user_credentials`
 * row's `credential_data`).
 *
 * `replace` reads the hash it is to replace and asks whether the sign-in still
 * stands (`hooks.signInStands`), hashes the new password outside the
 * transaction (Argon2id is slow), then in one database transaction reads the
 * `password` credential whose `external_sub` is the identifier in the realm
 * and the user behind it, and, only when that credential is the subject's, the
 * user is enabled and the hash is still the one read,
 * writes the new hash and its normalisation marker (keeping the credential's
 * `email_verified`), clears the failure ladder's disabled mark, removes
 * the account's `update_password` required action and its unused set-up or
 * reset link, and records the change
 * (`hooks.recorded`); `hooks.committed` follows the commit. Another user's
 * credential, or none, writes nothing (`subject_mismatch`); so does a
 * disabled user (`account_disabled`), and a password that changed while the
 * round ran (`reset_since`). A credential whose data cannot be read
 * throws, so the round is refused and nothing is written.
 */
export function createRepositoryPasswordUpdates<Tx>(
  stores: PasswordUpdateRepositories<Tx>,
  transaction: PasswordUpdateTransaction<Tx>,
  policy: PasswordUpdatePolicy,
  hooks: PasswordUpdateHooks<Tx>
): PasswordUpdates {
  const updates: PasswordUpdates = {
    minLength: (realmId) => policy.minLength(realmId),
    check: (input) => policy.check(input),
    async isCurrent({ realmId, userId, identifier, password }) {
      const credential = await stores.userCredentials.findByRealmProviderSub(
        realmId,
        PASSWORD_PROVIDER_TYPE,
        identifier
      );
      if (credential === undefined || credential.userId !== userId)
        return false;
      const data = passwordCredentialDataSchema.safeParse(
        credential.credentialData
      );
      if (!data.success) {
        // Never the data itself: it holds the hash.
        throw new Error(
          'malformed credential_data on the password credential to replace'
        );
      }
      return policy.verify(
        data.data.password_hash,
        presentedPasswordFor(data.data, password)
      );
    },
    async replace({
      realmId,
      clientId,
      userId,
      identifier,
      password,
      normalization,
      startedAt,
    }) {
      const before = await stores.userCredentials.findByRealmProviderSub(
        realmId,
        PASSWORD_PROVIDER_TYPE,
        identifier
      );
      if (before === undefined || before.userId !== userId) {
        return { kind: 'refused', reason: 'subject_mismatch' };
      }
      const held = passwordCredentialDataSchema.safeParse(
        before.credentialData
      );
      if (!held.success) {
        // Never the data itself: it holds the old hash.
        throw new Error(
          'malformed credential_data on the password credential to replace'
        );
      }
      if (!(await hooks.signInStands({ realmId, userId }))) {
        return { kind: 'refused', reason: 'reset_since' };
      }
      const passwordHash = await policy.hash(password);
      const replaced: ReplacedPassword = Object.freeze({
        realmId,
        clientId,
        userId,
        startedAt,
      });
      const outcome = await transaction(
        async (tx): Promise<PasswordReplacement> => {
          const credential =
            await stores.userCredentials.findByRealmProviderSub(
              realmId,
              PASSWORD_PROVIDER_TYPE,
              identifier,
              tx
            );
          if (credential === undefined || credential.userId !== userId) {
            return { kind: 'refused', reason: 'subject_mismatch' };
          }
          const user = await stores.users.findById(realmId, userId, tx);
          if (user === undefined)
            return { kind: 'refused', reason: 'subject_mismatch' };
          if (!user.enabled)
            return { kind: 'refused', reason: 'account_disabled' };
          const data = passwordCredentialDataSchema.safeParse(
            credential.credentialData
          );
          if (!data.success) {
            // Never the data itself: it holds the old hash.
            throw new Error(
              'malformed credential_data on the password credential to replace'
            );
          }
          const updated = await stores.userCredentials.updatePassword(
            realmId,
            credential.id,
            buildPasswordCredentialData(
              passwordHash,
              data.data.email_verified,
              normalization
            ),
            tx,
            { expectedPasswordHash: held.data.password_hash }
          );
          if (updated === undefined)
            return { kind: 'refused', reason: 'reset_since' };
          await stores.userRequiredActions.remove(
            realmId,
            userId,
            'update_password',
            tx
          );
          await stores.users.endSetupLink(realmId, userId, tx);
          await hooks.recorded(replaced, tx);
          return { kind: 'replaced' };
        }
      );
      if (outcome.kind !== 'replaced') return outcome;
      return { kind: 'replaced', ...(await hooks.committed(replaced)) };
    },
  };
  return Object.freeze(updates);
}
