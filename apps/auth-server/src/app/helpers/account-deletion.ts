import { PASSWORD_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-federation';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { env } from '../../config/env';
import { accountPoliciesOf } from './account-policies';
import {
  type AccountRemovalRead,
  endAccountForRemoval,
  recordRemovedClients,
  tidyRemovedAccount,
} from './account-removal';
import { readSignInMethods } from './account-sign-in-methods';
import type { EngineMailer } from './engine-mail';
import type { RealmRow } from './request-realm';
import { countUnsentNotice } from './security-notice';
import { emitUserEvent } from './user-events';

/**
 * A PERSON DELETES THEIR OWN ACCOUNT (#692; ADR-020 §3, ADR-018 §3, ADR-019
 * Decision 7), as the account API's `account.deletion.*` operations make it.
 *
 * **Who may.** The realm's `accounts.allowSelfDeletion` lets a person delete
 * their account, unless it is off. Whatever it says, an account that holds an
 * admin grant is not deleted this way: removing an admin is the
 * administration's own operation, under the two-admin rule (ADR-019 Decision
 * 7, #521), and a deletion here would go past it. Nor is one that owns a
 * client a service account is bound to, which would go with it. The rule is
 * the database's (`users_self_deletion_allowed`, migration 0120). An account
 * that owns an agent is not deleted either, by its person or by an admin
 * (#1664): the database keeps the owner while the agent is there, and what a
 * deletion does with the agents is #1715's.
 *
 * **From a session that is still live.** An access token outlives the browser
 * session it came through, so a person who signs out everywhere, or changes
 * their password, does not stop the tokens already issued. Other operations
 * accept that; one that cannot be undone does not. The session the token
 * names (`sid`) must be live when the account goes, and a token that names
 * none, as a refreshed one, asks for a fresh sign-in too.
 *
 * **What it does**, in one transaction (`account-removal.ts` holds the steps
 * it shares with the end of an unclaimed account):
 *
 * 1. The account is locked `FOR UPDATE`, as an admin's deletion locks it: from
 *    here to the commit nothing adds a session, a token, a credential or an
 *    admin grant of it. Then the session behind the token and the rule are
 *    read, and the address its last mail goes to.
 * 2. Every session ends, each queuing its back-channel logouts.
 * 3. The account is deleted (`users_delete_own_account`), with the clients and
 *    API keys it owns as a developer and everything keyed to it: credentials,
 *    recovery codes, consents, attributes, refresh tokens, codes, devices.
 *    The resource servers it registered stay, with no owner, for the operator
 *    (`protected_resources.owner_user_id`). The function reads the rule again.
 * 4. The events, their actor the person: `user.signed_out`, when a session
 *    ended, one `client.deleted` per client, and `user.deleted`. Audit rows
 *    and events keep the account's id (ADR-018 §3).
 *
 * After the commit, what the account held in Redis goes, and the "your
 * account was deleted" mail goes to its address, if it had one.
 */

/** The most the contract's `DeletionPreview` counts, by member. */
export const DELETION_PREVIEW_MAXIMA = Object.freeze({
  sessions: 10_000,
  consents: 10_000,
  credentials: 1_000,
  clients: 10_000,
  apiKeys: 10_000,
});

/** What a deletion removes, by member of the contract's `DeletionPreview`. */
export type AccountDeletionCounts = Readonly<
  Record<keyof typeof DELETION_PREVIEW_MAXIMA, number>
>;

/** What deleting the account would remove, and whether its person may. */
export interface AccountDeletionPreview extends AccountDeletionCounts {
  readonly allowed: boolean;
}

/**
 * Whether the person may delete the account, and how much would go: its live
 * sessions, its active consents, the ways it signs in (the password, each
 * passkey, the authenticator app, the recovery codes as one, each linked
 * account or wallet), and the clients and working API keys it owns as a
 * developer.
 *
 * An account that signs in only through an upstream provider or a wallet has
 * no factor a fresh sign-in can prove: such a sign-in adds no `amr` value
 * (ADR-017 Decision 3), so the operation's guard refuses every one of them.
 * The answer says so before anyone tries, and an admin deletes the account.
 */
export async function previewAccountDeletion(
  fastify: FastifyInstance,
  realm: RealmRow,
  userId: string,
  now: number = Date.now()
): Promise<AccountDeletionPreview> {
  const { repositories } = fastify;
  const [
    mayBeDeleted,
    ownsAgent,
    sessions,
    consents,
    methods,
    clients,
    apiKeys,
  ] = await Promise.all([
    repositories.users.selfDeletionAllowed(realm.id, userId),
    repositories.agents.ownsAny(realm.id, userId),
    repositories.sessions.countLiveForUser(realm.id, userId, {
      now,
      defaultMaxLifespanMs: env.SESSION_COOKIE_TTL * 1000,
    }),
    repositories.oauthConsents.countActiveForUser(realm.id, userId),
    readSignInMethods(fastify, realm.id, userId, now),
    repositories.oauthClients.countByDeveloper(realm.id, userId),
    repositories.apiKeys.countActiveByDeveloper(realm.id, userId),
  ]);
  // `pwd` is also what the guard asks of an account that holds no factor.
  const canProveFactor =
    methods.requiredFactor !== 'pwd' || methods.password.set;
  const credentials =
    Number(methods.password.set) +
    methods.passkeys.length +
    Number(methods.totp.set) +
    Number(methods.recoveryCodes.issued) +
    methods.linkedCount;
  const upTo = (member: keyof typeof DELETION_PREVIEW_MAXIMA, value: number) =>
    Math.min(value, DELETION_PREVIEW_MAXIMA[member]);
  return {
    allowed:
      mayBeDeleted &&
      !ownsAgent &&
      canProveFactor &&
      accountPoliciesOf(fastify, realm).allowSelfDeletion,
    sessions: upTo('sessions', sessions),
    consents: upTo('consents', consents),
    credentials: upTo('credentials', credentials),
    clients: upTo('clients', clients),
    apiKeys: upTo('apiKeys', apiKeys),
  };
}

/** Whose account a call deletes, and the client it came through. */
export interface AccountDeletionOwner {
  readonly realm: RealmRow;
  readonly userId: string;
  /** The OAuth client of the token: the account API's caller. */
  readonly clientId: string | null;
  /** The browser session the token came through (`sid`); `null` for a token that names none. */
  readonly sessionId: string | null;
}

/** What the deletion uses beside the process's repositories. */
export interface AccountDeletionDependencies {
  readonly mailer: Pick<EngineMailer, 'sendUncounted'>;
  /** Clear the password failures of an address in the realm (the failure ladder's). */
  readonly clearPasswordFailures: (
    realmId: string,
    identifier: string
  ) => Promise<void>;
}

/** What a deletion did. */
export type AccountDeletionResult =
  | { readonly kind: 'deleted' }
  /** The realm keeps deletions for an admin: nothing was read or changed. */
  | { readonly kind: 'blocked' }
  /** An admin's account, or one a service account rests on: only an admin deletes it. */
  | { readonly kind: 'conflict' }
  /** The account owns an agent: nobody deletes it (#1664). */
  | { readonly kind: 'owns_agent' }
  /** The session behind the token has ended, or the token names none: a fresh sign-in is needed. */
  | { readonly kind: 'signed_out' }
  /** Another call deleted the account first: the token names none any more. */
  | { readonly kind: 'absent' };

/** What the transaction read, for what follows the commit. */
interface Deleted extends AccountRemovalRead {
  readonly kind: 'deleted';
  readonly contactAddress: string | null;
  /** The address its password signed in with, which its failures were counted under. */
  readonly passwordAddress: string | undefined;
}

/** Whether `sessionId` is a live session of the account, as the transaction sees it. */
async function sessionIsLive(
  fastify: FastifyInstance,
  account: { readonly realmId: string; readonly userId: string },
  sessionId: string | null,
  tx: Parameters<FastifyInstance['repositories']['sessions']['findById']>[2]
): Promise<boolean> {
  if (sessionId === null) return false;
  const session = await fastify.repositories.sessions.findById(
    account.realmId,
    sessionId,
    tx
  );
  return (
    session !== undefined &&
    session.userId === account.userId &&
    session.revokedAt === null &&
    session.expiresAt > Date.now()
  );
}

/**
 * Delete the account of `owner` at its person's own request. The caller has
 * checked a fresh sign-in with the account's strongest factor, refused an
 * act-chain token, and read the typed confirmation.
 */
export async function deleteOwnAccount(
  fastify: FastifyInstance,
  request: FastifyRequest,
  deps: AccountDeletionDependencies,
  owner: AccountDeletionOwner
): Promise<AccountDeletionResult> {
  const { realm, userId, clientId, sessionId } = owner;
  if (!accountPoliciesOf(fastify, realm).allowSelfDeletion)
    return { kind: 'blocked' };
  const { repositories } = fastify;
  const account = { realmId: realm.id, userId };

  const outcome = await fastify.db.transaction(
    async (
      tx
    ): Promise<
      | Deleted
      | {
          readonly kind: 'absent' | 'signed_out' | 'conflict' | 'owns_agent';
        }
    > => {
      if (!(await repositories.users.lockForDeletion(realm.id, userId, tx))) {
        return { kind: 'absent' };
      }
      if (!(await sessionIsLive(fastify, account, sessionId, tx)))
        return { kind: 'signed_out' };
      if (
        !(await repositories.users.selfDeletionAllowed(realm.id, userId, tx))
      ) {
        return { kind: 'conflict' };
      }
      // Under the lock, which an agent's creation waits for.
      if (await repositories.agents.ownsAny(realm.id, userId, tx))
        return { kind: 'owns_agent' };
      const contactAddress = await repositories.users.ownContactAddress(
        realm.id,
        userId,
        tx
      );
      const credentials = await repositories.userCredentials.findAllByUserId(
        userId,
        tx
      );

      const read = await endAccountForRemoval(fastify, account, tx);
      if (!(await repositories.users.deleteOwnAccount(realm.id, userId, tx))) {
        // The rule held under this lock, so the function's own reading of it
        // cannot differ. Should it, nothing commits: no session ended.
        throw new Error('a deletion its rule allowed deleted no account');
      }

      const events = {
        tx,
        realmId: realm.id,
        userId,
        clientId,
        actor: 'user',
      } as const;
      if (read.sessions.length > 0) {
        // Every session at once, as "sign out everywhere" records it.
        await emitUserEvent(
          request,
          'urn:qauth:event:user.signed_out:v1-rc.0',
          {},
          events
        );
      }
      await recordRemovedClients(
        request,
        read,
        { type: 'user', id: userId },
        tx
      );
      await emitUserEvent(
        request,
        'urn:qauth:event:user.deleted:v1-rc.0',
        {},
        events
      );
      return {
        kind: 'deleted',
        ...read,
        contactAddress,
        passwordAddress: credentials.find(
          (row) =>
            row.realmId === realm.id &&
            row.providerType === PASSWORD_PROVIDER_TYPE
        )?.externalSub,
      };
    }
  );
  if (outcome.kind !== 'deleted') return outcome;

  const { contactAddress, passwordAddress } = outcome;
  await tidyRemovedAccount(fastify, account, outcome, {
    ...(passwordAddress === undefined
      ? {}
      : {
          clearPasswordFailures: () =>
            deps.clearPasswordFailures(realm.id, passwordAddress),
        }),
  });
  if (contactAddress !== null) {
    // Sent after the answer: a mail that fails is logged, and undoes nothing.
    deps.mailer.sendUncounted(realm, contactAddress, {
      template: 'account_deleted',
    });
  } else {
    countUnsentNotice(fastify, 'account_deleted', 'no_address');
  }
  return { kind: 'deleted' };
}
