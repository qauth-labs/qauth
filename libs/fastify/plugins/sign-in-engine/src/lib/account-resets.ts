import {
  buildPasswordCredentialData,
  EMAIL_ATTR_KEY,
  PASSWORD_PROVIDER_TYPE,
  passwordCredentialDataSchema,
  presentedPasswordFor,
  SELF_REPORTED_SOURCE,
} from '@qauth-labs/server-federation';
import type {
  AccountReset,
  AccountResetOutcome,
  AccountResets,
} from '@qauth-labs/server-sign-in-engine';
import type { PasswordNormalization } from '@qauth-labs/shared-validation';

/**
 * The repositories a reset writes through, by shape, so this library takes
 * the auth server's decorated repositories as they are and depends on no
 * database library. `Tx` is the database transaction they share.
 */
export interface AccountResetRepositories<Tx> {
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
     * Replace the password's keys of one `password` credential and clear its
     * disabled mark; `undefined` when the realm holds no such password row.
     */
    updatePassword(
      realmId: string,
      id: string,
      passwordData: Record<string, unknown>,
      tx?: Tx
    ): Promise<unknown>;
  };
  readonly users: {
    findById(
      realmId: string,
      id: string,
      tx?: Tx
    ): Promise<{ readonly id: string; readonly enabled: boolean } | undefined>;
    /** Delete the unused set-up or reset link of an account that holds a password. */
    endSetupLink(realmId: string, userId: string, tx: Tx): Promise<void>;
  };
  readonly userAttributes: {
    setVerified(
      userId: string,
      source: string,
      attrKey: string,
      verified: boolean,
      tx?: Tx
    ): Promise<unknown>;
  };
  readonly userRequiredActions: {
    remove(
      realmId: string,
      userId: string,
      action: 'update_password',
      tx?: Tx
    ): Promise<unknown>;
  };
  readonly refreshTokens: {
    revokeAllForUser(
      userId: string,
      reason: string,
      rule: { readonly trees: 'end' },
      tx?: Tx
    ): Promise<unknown>;
  };
  readonly authorizationCodes: {
    /** Mark every unredeemed code of the user used, so none is exchanged. */
    invalidateForUser(userId: string, tx?: Tx): Promise<number>;
  };
  readonly userSessionEpochs: {
    advance(
      input: {
        readonly realmId: string;
        readonly userId: string;
        readonly at: number;
      },
      tx?: Tx
    ): Promise<{ readonly epoch: number; readonly advancedAt: number }>;
  };
}

/** One database transaction: `work` commits with it, and a throw rolls it back. */
export type AccountResetTransaction<Tx> = <T>(
  work: (tx: Tx) => Promise<T>
) => Promise<T>;

/** A reset that committed: whose, and the session epoch it advanced to. */
export interface CommittedReset {
  readonly realmId: string;
  /** The client the reset ran for; `null` for a reset an admin's link opened, which has none. */
  readonly clientId: string | null;
  readonly userId: string;
  /** The normalised address: the password credential's `external_sub`. */
  readonly identifier: string;
  readonly epoch: number;
  /** When the epoch advanced, in epoch ms: no browser session created by then is kept. */
  readonly advancedAt: number;
}

/** What a reset reads of the realm and the client, and what it does around its transaction. */
export interface AccountResetPolicy<Tx> {
  /** Whether the realm and the client allow the reset flow (#642). */
  allowed(input: {
    readonly realmId: string;
    readonly clientId: string;
  }): Promise<boolean>;
  /** The Argon2id hash of a password already in its stored form. */
  hash(password: string): Promise<string>;
  /** Whether `password` is the one behind a stored hash: a reset to it keeps a required update. */
  verify(hash: string, password: string): Promise<boolean>;
  /** The time the epoch advances to, in epoch ms. `Date.now` by default. */
  now?(): number;
  /**
   * Record the reset's `user.password_reset` event in its transaction, so it
   * commits with the new password and a rolled-back reset leaves none
   * (ADR-019 Decision 8).
   */
  recorded(reset: CommittedReset, tx: Tx): Promise<void>;
  /**
   * What follows the commit, none of which can roll it back: end the user's
   * browser sessions, publish the new epoch to its cache, clear the
   * password's failure ladder and send the "password changed" notice. It
   * must not throw: a failure is the policy's to report. Every reader of
   * the epoch that goes to Postgres refuses every older session and
   * transaction at once; one that reads the cache does once the cached value
   * is replaced or expires.
   */
  committed(reset: CommittedReset): Promise<void>;
}

/**
 * A reset a one-time link an admin mailed or copied opens (#1388; ADR-019
 * Decision 7): the account's password replaced as a reset replaces it, with
 * the link spent in the same transaction. Whether the account may be reset
 * through the link (a mailed one: no factor beyond the password that is not
 * new) is the caller's to read first.
 */
export interface LinkReset<Tx> {
  readonly realmId: string;
  readonly userId: string;
  /** The normalised address the password signs in with: its `external_sub`. */
  readonly identifier: string;
  /** The new password, in the stored form the password policy's check returned. */
  readonly password: string;
  readonly normalization: PasswordNormalization;
  /**
   * Whether the link proved the address: one mailed to it did. A copied link
   * proves nothing, so the reset keeps whatever proof the address had and
   * marks nothing verified.
   */
  readonly addressProved: boolean;
  /**
   * Spend the link, in the reset's transaction, once the password is
   * written: `credentialId` is the password credential it replaced. A throw
   * rolls the whole reset back, so a link that could not be spent changes
   * nothing.
   */
  readonly redeem: (credentialId: string, tx: Tx) => Promise<void>;
}

/** The engine's resets, and the reset an admin's link opens, over one write. */
export interface RepositoryAccountResets<Tx> extends AccountResets {
  /**
   * Replace the password through a link (#1388): the same write as the
   * engine's reset (`reset`), the link spent in its transaction, the same
   * work after the commit. `subject_mismatch` when the address's password is
   * not the account's, `account_disabled` for a disabled account; nothing is
   * written then.
   */
  resetThroughLink(input: LinkReset<Tx>): Promise<AccountResetOutcome>;
}

/** Why a refresh family ends at a reset: the reason its rows record. */
export const RESET_REFRESH_REVOCATION_REASON = 'password_reset';

/**
 * The sign-in engine's password reset over the auth server's repositories
 * (#642; ADR-017 Decision 8; ADR-002: a password lives in its
 * `user_credentials` row's `credential_data`, the address in the
 * self-reported `email` attribute).
 *
 * `reset` hashes the new password first, outside the transaction (Argon2id
 * is slow). Then, in one database transaction, it reads the `password`
 * credential whose `external_sub` is the address in the realm and the user
 * behind it, and, only when that credential is the subject's and the user is
 * enabled:
 *
 * - replaces the password's keys of the credential (the new hash, its
 *   normalisation marker, `email_verified: true`) and clears its disabled
 *   mark, through `updatePassword`, which touches no other credential: a
 *   second factor keeps its own;
 * - marks the self-reported `email` attribute verified: the code proved the
 *   mailbox;
 * - for a reset through a link (`resetThroughLink`, #1388), spends the link.
 *   A copied link proved no mailbox, so the address keeps the proof it had:
 *   `email_verified` as it was, and the attribute untouched;
 * - removes the `update_password` required action, unless the new password is
 *   the one the account had: only another password meets it;
 * - deletes the account's unused reset link, which would replace the new
 *   password again; the link this reset came through is used by then;
 * - invalidates every authorization code of the user not yet exchanged: a
 *   code a sign-in with the old password minted would otherwise start a new
 *   refresh family after the reset;
 * - then revokes every refresh family of the user: a redemption in flight
 *   holds its code's row until its family is committed, so the revocation,
 *   coming after the codes, sees that family;
 * - advances the user's session epoch;
 * - records the reset's event.
 *
 * Another user's credential, or none, writes nothing (`subject_mismatch`);
 * so does a disabled user (`account_disabled`). A credential whose data
 * cannot be read throws, so the round is refused and nothing is written.
 * Once the transaction committed, `committed` ends the rest; its failure is
 * never the reset's.
 */
export function createRepositoryAccountResets<Tx>(
  stores: AccountResetRepositories<Tx>,
  transaction: AccountResetTransaction<Tx>,
  policy: AccountResetPolicy<Tx>
): RepositoryAccountResets<Tx> {
  const now = () => (policy.now === undefined ? Date.now() : policy.now());
  /**
   * The one write of a reset: the steps listed above, and `within` (a link's
   * redemption) after the password and before the epoch, all in one
   * transaction. `addressProved` false keeps the address's proof as it was.
   */
  const write = async (input: {
    readonly realmId: string;
    readonly clientId: string | null;
    readonly userId: string;
    readonly identifier: string;
    readonly password: string;
    readonly normalization: PasswordNormalization;
    readonly addressProved: boolean;
    readonly within?: (credentialId: string, tx: Tx) => Promise<void>;
  }): Promise<AccountResetOutcome> => {
    const { realmId, clientId, userId, identifier } = input;
    const before = await stores.userCredentials.findByRealmProviderSub(
      realmId,
      PASSWORD_PROVIDER_TYPE,
      identifier
    );
    const held = passwordCredentialDataSchema.safeParse(before?.credentialData);
    const unchanged =
      before?.userId === userId &&
      held.success &&
      (await policy.verify(
        held.data.password_hash,
        presentedPasswordFor(held.data, input.password)
      ));
    const passwordHash = await policy.hash(input.password);
    const outcome = await transaction(
      async (
        tx
      ): Promise<
        { refused: AccountResetOutcome } | { committed: CommittedReset }
      > => {
        const credential = await stores.userCredentials.findByRealmProviderSub(
          realmId,
          PASSWORD_PROVIDER_TYPE,
          identifier,
          tx
        );
        if (credential === undefined || credential.userId !== userId) {
          return { refused: { kind: 'refused', reason: 'subject_mismatch' } };
        }
        const user = await stores.users.findById(realmId, userId, tx);
        if (user === undefined) {
          return { refused: { kind: 'refused', reason: 'subject_mismatch' } };
        }
        if (!user.enabled)
          return { refused: { kind: 'refused', reason: 'account_disabled' } };
        const data = passwordCredentialDataSchema.safeParse(
          credential.credentialData
        );
        if (!data.success) {
          // Never the data itself: it holds the old hash.
          throw new Error(
            'malformed credential_data on the password credential to reset'
          );
        }
        const updated = await stores.userCredentials.updatePassword(
          realmId,
          credential.id,
          {
            ...buildPasswordCredentialData(
              passwordHash,
              input.addressProved || data.data.email_verified,
              input.normalization
            ),
          },
          tx
        );
        if (updated === undefined) {
          throw new Error('the password credential to reset is gone');
        }
        if (input.addressProved) {
          await stores.userAttributes.setVerified(
            userId,
            SELF_REPORTED_SOURCE,
            EMAIL_ATTR_KEY,
            true,
            tx
          );
        }
        if (input.within !== undefined) await input.within(credential.id, tx);
        if (!unchanged) {
          await stores.userRequiredActions.remove(
            realmId,
            userId,
            'update_password',
            tx
          );
        }
        await stores.users.endSetupLink(realmId, userId, tx);
        await stores.authorizationCodes.invalidateForUser(userId, tx);
        await stores.refreshTokens.revokeAllForUser(
          userId,
          RESET_REFRESH_REVOCATION_REASON,
          { trees: 'end' },
          tx
        );
        const { epoch, advancedAt } = await stores.userSessionEpochs.advance(
          { realmId, userId, at: now() },
          tx
        );
        const committed: CommittedReset = Object.freeze({
          realmId,
          clientId,
          userId,
          identifier,
          epoch,
          advancedAt,
        });
        await policy.recorded(committed, tx);
        return { committed };
      }
    );
    if ('refused' in outcome) return outcome.refused;
    await policy.committed(outcome.committed);
    return { kind: 'reset', epoch: outcome.committed.epoch };
  };
  const resets: RepositoryAccountResets<Tx> = {
    allowed: (input) => policy.allowed(input),
    // The engine's reset: an email code proved the mailbox.
    reset: ({
      realmId,
      clientId,
      userId,
      identifier,
      password,
      normalization,
    }: AccountReset) =>
      write({
        realmId,
        clientId,
        userId,
        identifier,
        password,
        normalization,
        addressProved: true,
      }),
    resetThroughLink: (input) =>
      write({
        realmId: input.realmId,
        clientId: null,
        userId: input.userId,
        identifier: input.identifier,
        password: input.password,
        normalization: input.normalization,
        addressProved: input.addressProved,
        within: input.redeem,
      }),
  };
  return Object.freeze(resets);
}
