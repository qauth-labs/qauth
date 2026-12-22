import { BadRequestError, NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { readPage } from '../api-conventions/cursor';
import type { Page } from '../api-conventions/paging';
import { emitUserEvent, type UserEventOptions } from './user-events';

/**
 * Consent listing and revocation, shared by the surfaces that expose it
 * (issue #150, issue #366):
 *
 *   - `/account/v1-rc.1/consents` and `/developer/v1-rc.0/consents` (#524):
 *     a token for the account or the developer API family, and the API
 *     conventions' representation and paging (`helpers/family-consents.ts`).
 *     The account console's connected apps call the first (#691).
 *   - the admin API's consents of an account (#699), in its audited
 *     transaction, for an account the route has resolved.
 *   - `GET /consents` (`routes/consents`), the deprecated list a browser
 *     session reads, kept for the CSRF token it carries. It revokes nothing
 *     since #691.
 *
 * What must NOT differ between them is the authorization: a caller may only
 * ever see and revoke consents whose `user_id` is their own (an admin, those
 * of the account they act on), and every revocation is recorded as a
 * `consent.revoked` event. That is why both halves live here rather than
 * being written twice — the ownership check below is the security boundary,
 * and a second copy of it is a second chance to get it wrong.
 */

/** One row as the deprecated `GET /consents` renders it. */
export interface ConsentView {
  id: string;
  clientId: string;
  clientName: string;
  scopes: string[];
  grantedAt: number;
}

/**
 * The active consents belonging to `userId` in the request's realm, in the
 * response shape the deprecated `GET /consents` publishes.
 */
export async function listConsentsForUser(
  fastify: FastifyInstance,
  realmId: string,
  userId: string
): Promise<ConsentView[]> {
  const rows = await fastify.repositories.oauthConsents.listActiveForUserWithClient(
    realmId,
    userId
  );
  return rows.map((row) => ({
    id: row.id,
    clientId: row.clientClientId,
    clientName: row.clientName,
    scopes: row.scopes,
    grantedAt: row.grantedAt,
  }));
}

/** One active consent with its client, as the repository reads it. */
export type ConsentWithClient = Awaited<
  ReturnType<FastifyInstance['repositories']['oauthConsents']['listActiveForUserWithClient']>
>[number];

/**
 * One page of the active consents of `userId` in the realm (#524), by when
 * each was first given, newest first: by id, a UUIDv7 the row keeps, since a
 * re-grant rewrites `grantedAt`. `list` names the list in its cursors, so a
 * cursor of another list is refused (`invalid_cursor`).
 */
export async function pageConsentsForUser<Item>(
  fastify: FastifyInstance,
  realmId: string,
  userId: string,
  page: {
    readonly list: string;
    readonly limit: number;
    readonly cursor: string | undefined;
    readonly item: (row: ConsentWithClient) => Item;
    /** The transaction to read in: the admin API's audited one (#699). */
    readonly tx?: ConsentTransaction;
  }
): Promise<Page<Item>> {
  return readPage(
    {
      list: page.list,
      limit: page.limit,
      cursor: page.cursor,
      // The repository keys on the id alone; the time rides along unread.
      position: (row) => ({ at: row.grantedAt, id: row.id }),
      item: page.item,
    },
    (keyset) =>
      page.tx === undefined
        ? fastify.repositories.oauthConsents.pageActiveForUserWithClient(realmId, userId, keyset)
        : fastify.repositories.oauthConsents.pageActiveForUserWithClient(
            realmId,
            userId,
            keyset,
            page.tx
          )
  );
}

/** A transaction of `fastify.db`. */
export type ConsentTransaction = Parameters<Parameters<FastifyInstance['db']['transaction']>[0]>[0];

/**
 * Who revokes a consent, and in which transaction. The owner's own call
 * (the default) runs in a transaction of its own and records the user as the
 * event's actor, or the agent its delegated token names. An admin's call
 * (`users.consents.delete`, #699) runs in the admin API's audited
 * transaction and records the admin.
 */
export interface ConsentRevocationCaller {
  /** The RFC 8693 `act` claim of the owner's delegated call. */
  readonly act?: UserEventOptions['act'];
  /** The transaction to revoke in; one of its own when absent. */
  readonly tx?: ConsentTransaction;
  /** The event's actor; the user when absent. */
  readonly actor?: UserEventOptions['actor'];
}

/**
 * Revoke one consent row on behalf of `userId`, with the ownership check and
 * the event every surface owes. Every unredeemed authorization code and every
 * refresh token the user holds for that client is revoked in the same
 * transaction, and the `consent.revoked` event commits with them.
 *
 * Throws `NotFoundError` when the row does not exist, belongs to another
 * user OR to another realm (#489) — deliberately the same outcome, so the API
 * never reveals that someone else's consent id exists. Mirrors how
 * `/api/clients` reports a client owned by another developer as 404 rather
 * than 403.
 *
 * A row that vanishes between the ownership check and the delete (a second tab
 * revoking the same grant) is treated as idempotent success: the caller's
 * intent — "this grant should not exist" — already holds.
 */
export async function revokeConsentForUser(
  fastify: FastifyInstance,
  request: FastifyRequest,
  realmId: string,
  userId: string,
  consentId: string,
  options: ConsentRevocationCaller = {}
): Promise<ConsentWithClient> {
  // Joined to the client in the same query: the event names the client by its
  // public `client_id`.
  const rows =
    options.tx === undefined
      ? await fastify.repositories.oauthConsents.listActiveForUserWithClient(realmId, userId)
      : await fastify.repositories.oauthConsents.listActiveForUserWithClient(
          realmId,
          userId,
          options.tx
        );
  const owned = rows.find((row) => row.id === consentId);
  if (!owned) {
    throw new NotFoundError('OAuthConsent', consentId);
  }

  // Withdrawing a grant also ends the refresh tokens minted under it, in the
  // same transaction: otherwise the client keeps refreshing on a grant that no
  // longer exists, and a failure between the two steps could leave the
  // consent gone (so a retry 404s) with its refresh tokens still live.
  const revoke = async (tx: ConsentTransaction) => {
    try {
      await fastify.repositories.oauthConsents.revoke(realmId, consentId, tx);
    } catch (err) {
      if (err instanceof NotFoundError) {
        // Raced with another tab — idempotent success. The refresh tokens are
        // still revoked below and the intent is still recorded.
      } else if (err instanceof BadRequestError) {
        throw err;
      } else {
        throw err;
      }
    }
    // Unredeemed codes for this client go first, as in logout: one redeemed
    // after the sweep would mint a refresh token the withdrawn grant no longer
    // covers, and a redemption in flight holds its code row locked until its
    // refresh token is committed, so the sweep below sees it.
    await fastify.repositories.authorizationCodes.invalidateForUserAndClient(
      userId,
      owned.oauthClientId,
      tx
    );
    const revokedRefreshCount = await fastify.repositories.refreshTokens.revokeAllForUserAndClient(
      userId,
      owned.oauthClientId,
      'consent_revoked',
      tx
    );

    // In the same transaction: the event commits with the revocation, or
    // neither does.
    await emitUserEvent(
      request,
      'urn:qauth:event:consent.revoked:v1-rc.0',
      { consentId, revokedRefreshCount },
      {
        tx,
        realmId: owned.realmId,
        userId,
        clientId: owned.clientClientId,
        actor: options.actor ?? 'user',
        // An agent revoking for the user through the account API (a delegated
        // token, RFC 8693): the event names the agent as its actor, with the
        // whole chain (#524).
        ...(options.act === undefined ? {} : { act: options.act }),
      }
    );
  };
  if (options.tx === undefined) {
    await fastify.db.transaction(revoke);
  } else {
    await revoke(options.tx);
  }
  return owned;
}
