import type {
  UnclaimedAccountEnd,
  UnclaimedAccountOutcome,
  UnclaimedAccounts,
} from '@qauth-labs/server-sign-in-engine';

/**
 * The repositories the end of an unclaimed account writes through, by shape,
 * so this library takes the auth server's decorated repositories as they are
 * and depends on no database library. `Tx` is the database transaction they
 * share.
 */
export interface UnclaimedAccountRepositories<Tx> {
  readonly users: {
    /**
     * Lock the account and its password credential for `identifier` while
     * the account is unclaimed and may be ended (`users_lock_unclaimed`,
     * migration 0104); `false` when it is not.
     */
    lockUnclaimed(
      realmId: string,
      id: string,
      identifier: string,
      tx: Tx
    ): Promise<boolean>;
    /**
     * Delete the account with the API keys and clients it owns as a
     * developer, the conditions read again (`users_end_unclaimed`,
     * migration 0104): the successor, a new account id the database allots,
     * or `null` when it deleted nothing.
     */
    endUnclaimed(
      realmId: string,
      id: string,
      identifier: string,
      tx: Tx
    ): Promise<string | null>;
  };
}

/** One database transaction: `work` commits with it, and a throw rolls it back. */
export type UnclaimedAccountTransaction<Tx> = <T>(
  work: (tx: Tx) => Promise<T>
) => Promise<T>;

/** An end done: what the engine asked for, and the id the address's new account takes. */
export interface UnclaimedAccountEnded extends UnclaimedAccountEnd {
  readonly successor: string;
}

/**
 * What the end does around its deletion. `Ending` is what {@link ending}
 * read under the lock, which {@link recorded} records.
 */
export interface UnclaimedAccountPolicy<Tx, Ending> {
  /**
   * Under the lock, before the deletion, in its transaction: end every
   * session of the account, each queuing the back-channel logout notices of
   * its clients, since the cascade removes the session rows and with them
   * what a later revocation would notify; and read what the events name
   * (the sessions ended, the clients the account owns as a developer).
   */
  ending(input: UnclaimedAccountEnd, tx: Tx): Promise<Ending>;
  /**
   * After the deletion, in its transaction: the end's events, so they commit
   * with it and a rolled-back end leaves none (ADR-019 Decision 8).
   */
  recorded(ended: UnclaimedAccountEnded, read: Ending, tx: Tx): Promise<void>;
  /**
   * What follows the commit, none of which can roll it back: the caches of
   * what the account held. It must not throw: a failure is the policy's to
   * report.
   */
  committed(ended: UnclaimedAccountEnded, read: Ending): Promise<void>;
}

/** Thrown inside the transaction when the end deleted nothing, so the sessions it ended roll back. */
class Kept extends Error {
  constructor() {
    super('the unclaimed account was kept');
    this.name = 'Kept';
  }
}

/**
 * The sign-in engine's end of an unclaimed account over the auth server's
 * repositories (#641; ADR-017 Decision 8, PRO-17).
 *
 * In one database transaction, in this order:
 *
 * 1. **The lock**: the account and its password credential, while the
 *    account is unclaimed and may be ended. From here to the commit nothing
 *    adds a row that refers to the account and nothing verifies it. An
 *    account that is no longer unclaimed (its address proved, an operator's
 *    verification) or may not be ended by a mailbox locks nothing: `kept`,
 *    with nothing written.
 * 2. **Every session ends** (`policy.ending`), each queuing the back-channel
 *    logout notices for the account's `sub` to every client it signed in to.
 * 3. **The account is deleted**, and with it the API keys and clients it
 *    owns as a developer and, through the schema's cascades, everything keyed
 *    to it; the database allots the successor's id, as it does every
 *    account's. The function reads the conditions of step 1 again; should it
 *    delete nothing, the transaction rolls back and the account is `kept`.
 * 4. **The events** (`policy.recorded`), the end event naming the ended
 *    account and its successor.
 *
 * Once it commits, `policy.committed` tidies the caches.
 */
export function createRepositoryUnclaimedAccounts<Tx, Ending>(
  stores: UnclaimedAccountRepositories<Tx>,
  transaction: UnclaimedAccountTransaction<Tx>,
  policy: UnclaimedAccountPolicy<Tx, Ending>
): UnclaimedAccounts {
  return Object.freeze({
    async end(input: UnclaimedAccountEnd): Promise<UnclaimedAccountOutcome> {
      const { realmId, userId, identifier } = input;
      let done: {
        readonly ended: UnclaimedAccountEnded;
        readonly read: Ending;
      } | null;
      try {
        done = await transaction(async (tx) => {
          if (
            !(await stores.users.lockUnclaimed(realmId, userId, identifier, tx))
          )
            return null;
          const read = await policy.ending(input, tx);
          const successor = await stores.users.endUnclaimed(
            realmId,
            userId,
            identifier,
            tx
          );
          if (successor === null) throw new Kept();
          if (successor === userId)
            throw new Error('an unclaimed account’s successor is itself');
          const ended: UnclaimedAccountEnded = Object.freeze({
            ...input,
            successor,
          });
          await policy.recorded(ended, read, tx);
          return { ended, read };
        });
      } catch (error) {
        if (error instanceof Kept) return { kind: 'kept' };
        throw error;
      }
      if (done === null) return { kind: 'kept' };
      await policy.committed(done.ended, done.read);
      return { kind: 'ended', successor: done.ended.successor };
    },
  });
}
