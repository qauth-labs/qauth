import {
  type Clock,
  createTotpService,
  type StoredTotp,
  SYSTEM_CLOCK,
  TOTP_SEALED_MAX_LENGTH,
  type TotpAccount,
  type TotpBinding,
  type TotpCipher,
  type TotpCredentials,
  type TotpStore,
} from '@qauth-labs/server-sign-in-engine';

import { accountClaimed } from './account-claim';

/**
 * TOTP OVER THE AUTH SERVER'S REPOSITORY (#653; ADR-017 Decisions 7 and 8,
 * ADR-020 §3).
 *
 * The engine's `TotpCredentials` port over `user_credentials`: the engine
 * library's rules (`createTotpService`: the fixed parameters, a 160-bit
 * secret from a CSPRNG, a time step accepted once) over the repository, and
 * the hard action and notices around the writes.
 *
 * - **The row.** One per account and realm: `provider_type` `totp`,
 *   `external_sub` the user id, `credential_data` `{ secret, last_step }`.
 *   `secret` is the secret sealed under the realm's `data_at_rest` key, by
 *   the caller's {@link TotpCipher}, never the secret itself; `last_step`
 *   is the last time step the TOTP accepted. `disabled_at` is the hard
 *   action's mark.
 * - **A code** takes its step in one conditional UPDATE
 *   (`acceptTotpStep`): only an enabled TOTP whose last step is lower
 *   passes, so two rounds with the same code take it once.
 * - **A binding** is one transaction: the account is read (enabled, and
 *   claimed: every password credential's address and every upstream
 *   credential verified, ADR-017 Decision 8), then one INSERT binds the
 *   TOTP or rewrites the account's own row, clearing its mark, and
 *   `recorded` records it in the same transaction. After the commit,
 *   `bound` ends the TOTP counter's run and sends the "TOTP added" notice.
 * - **The hard action** at the ladder's ceiling: while `hardActionArmed`
 *   says so, the TOTP's mark is set in one statement that only an unmarked
 *   row passes, and once it is set the "second factor disabled" notice goes
 *   out. While it is not armed nothing changes: the ladder alone holds the
 *   guesses back.
 *
 * A realm switches none of these notices off: nothing here asks it.
 */

/** The `provider_type` of a TOTP credential. */
export const TOTP_PROVIDER_TYPE = 'totp';

/** A `user_credentials` row, as far as the TOTP reads it. */
interface TotpCredentialRow {
  readonly id: string;
  readonly userId: string;
  readonly realmId: string;
  readonly providerType: string;
  readonly credentialData: Record<string, unknown>;
  readonly disabledAt?: number | null;
}

/** The repositories the TOTP lives in, by shape, so this library depends on no database library. */
export interface TotpRepositories<Tx> {
  readonly userCredentials: {
    findByRealmProviderSub(
      realmId: string,
      providerType: string,
      externalSub: string,
      tx?: Tx
    ): Promise<TotpCredentialRow | undefined>;
    findAllByUserId(userId: string, tx?: Tx): Promise<TotpCredentialRow[]>;
    acceptTotpStep(
      realmId: string,
      userId: string,
      step: number,
      tx?: Tx
    ): Promise<boolean>;
    upsertTotp(
      input: {
        readonly realmId: string;
        readonly userId: string;
        readonly credentialData: Readonly<Record<string, unknown>>;
        readonly at: number;
        /** When the TOTP stops being new (#1064), `null` for one that never is. */
        readonly newUntil?: number | null;
      },
      tx?: Tx
    ): Promise<{ readonly id: string } | undefined>;
    setDisabledAt(
      realmId: string,
      providerType: string,
      externalSub: string,
      disabledAt: number,
      tx?: Tx
    ): Promise<unknown>;
  };
  readonly users: {
    findById(
      realmId: string,
      id: string,
      tx?: Tx
    ): Promise<
      | {
          readonly id: string;
          readonly enabled: boolean;
          /** When an operator verified the account (#1052); `null` when none did. */
          readonly operatorVerifiedAt?: number | null;
        }
      | undefined
    >;
  };
}

/** One database transaction: `work` commits with it, and a throw rolls it back. */
export type TotpTransaction<Tx> = <T>(
  work: (tx: Tx) => Promise<T>
) => Promise<T>;

/** Options of {@link createRepositoryTotp}. */
export interface RepositoryTotpOptions<Tx = unknown> {
  /** Seals and opens a secret under the realm's `data_at_rest` key. */
  readonly cipher: TotpCipher;
  /** The issuer an authenticator app shows beside the account: the realm's. */
  readonly issuerOf: (realmId: string) => Promise<string>;
  /**
   * Whether the TOTP's hard action is armed for the account, asked at the
   * ceiling (ADR-017 Decision 7): the hosted pages are on, and the account
   * keeps an unused recovery code or another usable second factor. A throw
   * is reported and disables nothing.
   */
  readonly hardActionArmed: (account: TotpAccount) => Promise<boolean>;
  /**
   * After a binding committed: end the TOTP counter's run (it counted the old
   * secret's codes) and send the "TOTP added" notice. A throw is reported and
   * the binding stands.
   */
  readonly bound: (
    input: TotpAccount & { readonly clientId: string }
  ) => Promise<void>;
  /**
   * In the binding's transaction, once the row is written: record the
   * binding (the auth server's `user.credential_added` event, #844), so a
   * binding always has its record and a rolled-back one leaves none. A throw
   * rolls the binding back. Absent, nothing is recorded.
   */
  readonly recorded?: (
    input: TotpAccount & {
      readonly credentialId: string;
      /** When the TOTP stops being new (#1064); absent for one that never is. */
      readonly newUntil?: number;
    },
    tx: Tx
  ) => Promise<void>;
  /**
   * How long, in milliseconds, a TOTP bound after a sign-in that proved only
   * the password stays new in the realm (#1064; ADR-017 Decision 8, amended
   * 2026-11-12): the realm's `accounts.newFactorWindowDays`. 0 is no window:
   * the TOTP counts at once. Read in the binding's transaction, only for a
   * new binding; a throw binds nothing.
   */
  readonly newFactorWindowMs: (realmId: string) => Promise<number>;
  /**
   * Whether the sign-in that binds the TOTP still stands, asked in the
   * binding's transaction before anything is read or written: it locks the
   * account's row first. `false` binds nothing (`reset_since`). Absent: every
   * binding is made.
   */
  readonly signInStands?: (account: TotpAccount, tx: Tx) => Promise<boolean>;
  /** After the hard action set the mark: the "second factor disabled" notice. */
  readonly disabled: (account: TotpAccount) => Promise<void>;
  /**
   * A wrong code after a correct password: the "wrong second factor" notice,
   * at most once per 24 hours per account (the caller holds the claim).
   */
  readonly failedAfterPassword: (
    input: TotpAccount & { readonly clientId: string }
  ) => Promise<void>;
  /** Where a step after a committed write that failed is reported. */
  readonly report: (error: unknown, what: string) => void;
  /** The clock a code is matched and a mark set by. The system's by default. */
  readonly clock?: Clock;
}

/** The stored TOTP a row holds, or `null` for a row whose data cannot be one. */
function storedOf(row: TotpCredentialRow): StoredTotp | null {
  const { secret, last_step: lastStep } = row.credentialData;
  if (
    typeof secret !== 'string' ||
    secret.length === 0 ||
    secret.length > TOTP_SEALED_MAX_LENGTH ||
    typeof lastStep !== 'number' ||
    !Number.isSafeInteger(lastStep) ||
    lastStep < 0
  ) {
    return null;
  }
  return Object.freeze({
    sealed: secret,
    lastStep,
    disabled: row.disabledAt !== undefined && row.disabledAt !== null,
  });
}

/**
 * The TOTPs over the auth server's `user_credentials`.
 *
 * @param repos - The decorated repositories.
 * @param transaction - The database's transaction.
 */
export function createRepositoryTotp<Tx>(
  repos: TotpRepositories<Tx>,
  transaction: TotpTransaction<Tx>,
  options: RepositoryTotpOptions<Tx>
): TotpCredentials {
  const credentials = repos.userCredentials;
  const clock = options.clock ?? SYSTEM_CLOCK;
  const after = async (
    what: string,
    work: () => Promise<void>
  ): Promise<void> => {
    try {
      await work();
    } catch (error) {
      options.report(error, what);
    }
  };

  const store: TotpStore = {
    async read({ realmId, userId }) {
      const row = await credentials.findByRealmProviderSub(
        realmId,
        TOTP_PROVIDER_TYPE,
        userId
      );
      if (row === undefined || row.realmId !== realmId || row.userId !== userId)
        return null;
      const stored = storedOf(row);
      // A row the TOTP cannot read is a store fault, never a code to refuse quietly.
      if (stored === null)
        throw new Error('a TOTP credential whose data is not one');
      return stored;
    },
    accept: ({ realmId, userId, step }) =>
      credentials.acceptTotpStep(realmId, userId, step),
    bind: ({ realmId, userId, sealed, step, isNew }) =>
      transaction(async (tx): Promise<TotpBinding> => {
        if ((await options.signInStands?.({ realmId, userId }, tx)) === false) {
          return { kind: 'refused', reason: 'reset_since' };
        }
        const user = await repos.users.findById(realmId, userId, tx);
        if (user === undefined || user.id !== userId) {
          return { kind: 'refused', reason: 'subject_mismatch' };
        }
        if (!user.enabled)
          return { kind: 'refused', reason: 'account_disabled' };
        const held = (await credentials.findAllByUserId(userId, tx)).filter(
          (row) => row.realmId === realmId
        );
        // An operator's verification (#1052) claims the account whatever
        // its credentials say (`accountClaimed`).
        if (!accountClaimed(user, held)) {
          return { kind: 'refused', reason: 'account_unclaimed' };
        }
        const at = clock.now();
        // A binding after a password-only sign-in is new (#1064): its window
        // replaces whatever the old secret's row held; any other clears it.
        // A realm with no window (#1143) binds it as not new.
        const windowMs =
          isNew === true ? await options.newFactorWindowMs(realmId) : 0;
        const newUntil = windowMs > 0 ? at + windowMs : null;
        const row = await credentials.upsertTotp(
          {
            realmId,
            userId,
            credentialData: { secret: sealed, last_step: step },
            at,
            newUntil,
          },
          tx
        );
        if (row === undefined)
          return { kind: 'refused', reason: 'subject_mismatch' };
        await options.recorded?.(
          {
            realmId,
            userId,
            credentialId: row.id,
            ...(newUntil === null ? {} : { newUntil }),
          },
          tx
        );
        return { kind: 'bound', credentialId: row.id };
      }),
  };

  return createTotpService({
    store,
    cipher: options.cipher,
    issuerOf: options.issuerOf,
    clock,
    notices: {
      bound: (input) =>
        after('the TOTP-added notice', () => options.bound(input)),
      async ceilingReached(account) {
        let armed: boolean;
        try {
          armed = await options.hardActionArmed(account);
        } catch (error) {
          options.report(error, 'the TOTP hard action');
          return;
        }
        if (!armed) return;
        const marked = await credentials.setDisabledAt(
          account.realmId,
          TOTP_PROVIDER_TYPE,
          account.userId,
          clock.now()
        );
        // Marked already, or none: the notice went out with the first mark.
        if (marked === undefined) return;
        await after('the second-factor-disabled notice', () =>
          options.disabled(account)
        );
      },
      failedAfterPassword: (input) => options.failedAfterPassword(input),
    },
    report: options.report,
  });
}
