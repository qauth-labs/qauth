import { createHash, randomBytes } from 'node:crypto';

import {
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import {
  emitUserEvent,
  type UserEventOptions,
} from '../../helpers/user-events';
import { changeProfile } from '../../helpers/user-profile';
import {
  accountStateVersion,
  type ReadAccount,
  readAccount,
  refuseUnchangeableAccount,
} from './accounts';

/**
 * THE CHANGES AN ADMIN MAKES TO AN ACCOUNT (ADR-020 §3, issue #1322), apart
 * from the routes that call them (`./account-routes.ts`), so each step can be
 * tested against fakes of the repositories: invite, edit, disable, enable.
 *
 * Every read and write passes the handler's transaction and the realm the
 * authority stage resolved. A change locks the account first
 * (`users_lock_for_change`, FOR NO KEY UPDATE: a refresh rotation's
 * key-share lock on the account does not wait on it), reads it again under
 * the lock and holds it to the version the call was classified, and for an
 * enable approved, against: 412 when it moved.
 */

/** The handler's transaction: `adminTransaction(request)`. */
type Transaction = NonNullable<UserEventOptions['tx']>;

/** Who an admin event names as its actor. */
export interface AccountEventActor {
  readonly type: 'user' | 'client';
  readonly id: string;
}

/**
 * How long an invitation's set-up link works: 72 hours, inside the 7 days
 * migration 0098 and the mail template hold it to.
 */
export const INVITATION_LIFETIME_MS = 72 * 60 * 60 * 1000;

/** The `revoked_reason` of what a disablement ends (#913), as `db:disable-user` records it. */
export const DISABLED_ACCOUNT_REVOKE_REASON = 'account_disabled';

/** A change's account before and after it. */
export interface AccountChange {
  readonly before: ReadAccount;
  readonly after: ReadAccount;
}

/** What the account changes need of the call. */
export interface ChangeContext {
  readonly realmId: string;
  readonly userId: string;
  /** The operation's id, which a 412 names. */
  readonly operation: string;
  /** The version the call was classified against: the pipeline's `stateVersion`. */
  readonly stateVersion: string | null;
  readonly tx: Transaction;
}

/**
 * Lock the account, read it again and hold it to the version the call was
 * classified against.
 *
 * @throws NotFoundError when the realm holds no such account
 * @throws PreconditionFailedError when the account moved since
 */
export async function lockedAccount(
  request: FastifyRequest,
  context: ChangeContext
): Promise<ReadAccount> {
  const { realmId, userId, tx } = context;
  if (
    !(await request.server.repositories.users.lockForChange(
      realmId,
      userId,
      tx
    ))
  ) {
    throw new NotFoundError('User', userId);
  }
  const read = await readAccount(request.server, realmId, userId, tx);
  if (accountStateVersion(read.state) !== context.stateVersion) {
    throw new PreconditionFailedError({ operation: context.operation });
  }
  return read;
}

/** A new account an admin invited, and the set-up token its mail carries. */
export interface InvitedAccount {
  readonly account: ReadAccount;
  /**
   * The set-up token, base64url: for the invitation mail alone. Never in an
   * answer, an event, the audit row or a log line. `null` with no address.
   */
  readonly setupToken: string | null;
}

/**
 * Create an account by invitation (`users.create`): no password and no
 * credential. With an address, an invitation that holds the SHA-256 of a
 * fresh 32-byte token, which the caller mails to that address alone.
 */
export async function inviteAccount(
  request: FastifyRequest,
  input: {
    readonly realmId: string;
    readonly firstName: string | null;
    readonly lastName: string | null;
    /** The contact address, already normalized; `null` for none. */
    readonly address: string | null;
    readonly now: number;
    readonly tx: Transaction;
  }
): Promise<InvitedAccount> {
  const { realmId, address, now, tx } = input;
  // 32 CSPRNG bytes: the token the mail carries. The database keeps its
  // SHA-256 alone, so a read of it gives no working link.
  const token = address === null ? null : randomBytes(32);
  const created = await request.server.repositories.users.invite(
    realmId,
    {
      firstName: input.firstName,
      lastName: input.lastName,
      createdAt: now,
      invitation:
        address === null || token === null
          ? null
          : {
              address,
              tokenHash: createHash('sha256').update(token).digest(),
              expiresAt: now + INVITATION_LIFETIME_MS,
            },
    },
    tx
  );
  return {
    account: await readAccount(request.server, realmId, created.id, tx),
    setupToken: token === null ? null : token.toString('base64url'),
  };
}

/**
 * Change an account's first and last name and the profile values an admin
 * edits (`users.update`, #697): a member of the patch sets the name, `null`
 * clears it, an absent member keeps it; a member of `profile` sets the
 * field's value the same way. The profile is checked against the realm's
 * user profile schema before anything is written: a field the schema does
 * not hold, one the person edits, or a value the field refuses, refuses the
 * whole patch (422) and nothing changes. A name no field could take never
 * gets here: the body's schema refuses it (400).
 *
 * @throws AccountAdministrationConflictError for a service account's account
 * @throws UnprocessableContentError naming each refused profile member
 */
export async function editAccount(
  request: FastifyRequest,
  context: ChangeContext & {
    readonly patch: {
      readonly firstName?: string | null;
      readonly lastName?: string | null;
      readonly profile?: Readonly<Record<string, string | null>>;
    };
  }
): Promise<AccountChange> {
  const before = await lockedAccount(request, context);
  refuseUnchangeableAccount(before.state, 'profile');
  const { patch, realmId, tx } = context;
  const userId = before.state.userId;
  const profileChanged = await changeProfile(request.server, {
    realmId,
    userId,
    editor: 'admin',
    change: patch.profile ?? {},
    tx,
  });
  const firstName =
    patch.firstName === undefined ? before.state.firstName : patch.firstName;
  const lastName =
    patch.lastName === undefined ? before.state.lastName : patch.lastName;
  const namesChanged =
    firstName !== before.state.firstName || lastName !== before.state.lastName;
  if (!namesChanged && profileChanged.length === 0)
    return { before, after: before };
  if (
    namesChanged &&
    !(await request.server.repositories.users.updateProfile(
      realmId,
      userId,
      { firstName, lastName },
      tx
    ))
  ) {
    throw new PreconditionFailedError({ operation: context.operation });
  }
  return {
    before,
    after: await readAccount(request.server, realmId, userId, tx),
  };
}

/**
 * Disable or enable an account (`users.disable`, `users.enable`). An account
 * already as asked is answered as it is, with no write and no event.
 *
 * A disablement ends what the account holds in the same transaction, as
 * `db:disable-user` does (#893): its unredeemed codes first, so none redeemed
 * meanwhile opens a refresh family the revocation misses, then its refresh
 * tokens, then its browser sessions, each with its back-channel logout
 * notices. Its events are `user.disabled` and a `user.session_revoked` for
 * each session ended; an enablement's is `user.enabled`. What was issued
 * before stays refused after an enable: the account's `not_valid_before`
 * (migration 0044) moves with the switch.
 *
 * @throws AccountAdministrationConflictError for a service account's account
 *   or one that holds an admin grant
 */
export async function switchAccount(
  request: FastifyRequest,
  context: ChangeContext & {
    readonly enabled: boolean;
    readonly actor: AccountEventActor;
  }
): Promise<AccountChange> {
  const before = await lockedAccount(request, context);
  refuseUnchangeableAccount(before.state, 'switch');
  if (before.state.enabled === context.enabled)
    return { before, after: before };
  const { realmId, tx, enabled, actor } = context;
  const userId = before.state.userId;
  const { repositories } = request.server;
  if (!(await repositories.users.setEnabled(realmId, userId, enabled, tx))) {
    throw new PreconditionFailedError({ operation: context.operation });
  }
  const events = { tx, realmId, userId, actor };
  if (enabled) {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.enabled:v1-rc.0',
      {},
      events
    );
  } else {
    await repositories.authorizationCodes.invalidateForUser(userId, tx);
    await repositories.refreshTokens.revokeAllForUser(
      userId,
      DISABLED_ACCOUNT_REVOKE_REASON,
      { trees: 'end' },
      tx
    );
    const ended = await repositories.sessions.revokeForUser(
      realmId,
      userId,
      DISABLED_ACCOUNT_REVOKE_REASON,
      {},
      tx
    );
    await emitUserEvent(
      request,
      'urn:qauth:event:user.disabled:v1-rc.0',
      {},
      events
    );
    for (const { session } of ended) {
      await emitUserEvent(
        request,
        'urn:qauth:event:user.session_revoked:v1-rc.0',
        { sid: session.id, reason: DISABLED_ACCOUNT_REVOKE_REASON },
        events
      );
    }
  }
  return {
    before,
    after: await readAccount(request.server, realmId, userId, tx),
  };
}
