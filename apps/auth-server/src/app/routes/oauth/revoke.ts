import {
  JWTExpiredError,
  JWTInvalidError,
  JWTKeyUncheckedError,
  TemporarilyUnavailableError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { env } from '../../../config/env';
import {
  MIN_RESPONSE_TIME_MS,
  OAUTH_FORM_BODY_LIMIT_BYTES,
} from '../../constants';
import {
  denylistTree,
  endTree,
  TREE_END_TRANSACTION,
} from '../../helpers/agent-tree-end';
import { endBrowserSession } from '../../helpers/browser-session';
import { withoutClientAuthenticationReason } from '../../helpers/client-auth';
import { authenticateClientRequest } from '../../helpers/client-authentication';
import { withFirstPartyBackendPeerCap } from '../../helpers/first-party-peer-rate-limit';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { tokenRealm } from '../../helpers/realm-url';
import { countRefusedBody } from '../../helpers/refused-body';
import { type RealmRow, requestRealm } from '../../helpers/request-realm';
import { ensureMinimumResponseTime } from '../../helpers/timing';
import { revokeJti } from '../../helpers/token-revocation';
import {
  authenticatedRequestMax,
  createUnauthenticatedRequests,
} from '../../helpers/unauthenticated-requests';
import {
  emitUserEvent,
  type EventTransaction,
  failureData,
} from '../../helpers/user-events';
import { type RevokeRequest, revokeRequestSchema } from '../../schemas/oauth';

/**
 * POST /oauth/revoke
 * RFC 7009 OAuth 2.0 Token Revocation.
 *
 * - Accepts a `token` (access or refresh) in an
 *   `application/x-www-form-urlencoded` body, with an advisory
 *   `token_type_hint`.
 * - Authenticates the client by the token endpoint's path and rules (#626). A
 *   public client (`token_endpoint_auth_method` `none`) names itself with
 *   `client_id` alone, and revokes its own tokens so. Any other client proves
 *   itself: `client_secret_basic`, `client_secret_post` or a
 *   `private_key_jwt` assertion (RFC 7523 §2.2) whose `aud` is the issuer
 *   alone and whose `jti` is burned, one mechanism per request, each only for
 *   a client registered for it. Introspection does the same, but takes no
 *   public client.
 * - Only the client that owns a token may revoke it. A token belonging to a
 *   different client (or an unknown/invalid token) is a NO-OP — never an error,
 *   per RFC 7009 §2.2, so the endpoint cannot be used to probe token existence
 *   or ownership.
 * - ALWAYS returns HTTP 200 with an empty body on success (RFC 7009 §2.2),
 *   regardless of whether anything was actually revoked. A caller is refused
 *   only when its client authentication fails (`invalid_client`, §2.2.1),
 *   matching the introspection endpoint. A store that does not answer is a 503
 *   with `Retry-After` (§2.2.1).
 *
 * Revocation mechanics:
 * - Refresh token: looked up by hash; if owned by the authenticated client, the
 *   whole token family is revoked (consistent with the rotation/replay model in
 *   the token endpoint) so no descendant can be exchanged. The revocation and
 *   its `token.revoked` event commit in one transaction (ADR-019 Decision 8).
 *   A family of an Authority Tree ends the tree with it, in the same
 *   transaction (ADR-015 Decision 1, #1711), and the denylist follows.
 *   A native app's sign-in (ADR-017) has a session only for logout, which no
 *   cookie holds: it ends with the last refresh token linked to it, so the
 *   other clients it signed in to are told by back-channel logout.
 * - Access token (stateless JWT): verified, and if it was issued to the
 *   authenticated client its `jti` is added to the Redis denylist with a TTL of
 *   its remaining lifetime. The `requireJwt` preHandler and the introspection
 *   endpoint both consult that denylist. The denylist is Redis, so the event
 *   is recorded after it.
 * - Access token of an Authority Tree (`tree_id`), while `AUTHORITY_TREE_ENABLED`
 *   is on (ADR-014 §6, #1702): its node ends with everything below it, and with
 *   the root's node the whole tree and its refresh tokens. The marks in the
 *   ledger and the event commit in one transaction, and the denylist follows.
 */
export default async function (fastify: FastifyInstance) {
  // Consistent with introspection, whose cap it takes (#211 follow-up): it
  // counts the requests that prove no client credential; the others count
  // under the route's wide limit alone (`unauthenticated-requests.ts`).
  const unauthenticated = createUnauthenticatedRequests(fastify, {
    route: 'revoke',
    max: () => env.INTROSPECT_RATE_LIMIT,
    timeWindow: env.INTROSPECT_RATE_WINDOW * 1000,
  });

  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/revoke',
    {
      bodyLimit: OAUTH_FORM_BODY_LIMIT_BYTES,
      schema: {
        description:
          'RFC 7009 token revocation. Send the token and the client credentials, or the client_id alone for a public client, in an application/x-www-form-urlencoded body. A client revokes only its own tokens. While the Authority Tree is on, an access token that carries tree_id ends with every token of its node and of each node below it, and a token of the root node with the whole tree and its refresh token. A refresh token of such a tree ends the whole tree too. Revoking the last refresh token of a native app sign-in also ends its logout-only session. Always returns 200 with an empty body on success.',
        tags: ['OAuth', 'Revocation'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 401, 503],
        body: revokeRequestSchema,
      },
      // A body the schema refuses reaches the handler, which refuses it with the
      // same error once it has counted who sent it.
      attachValidation: true,
      config: {
        surface: 'api',
        // An OAuth protocol endpoint: errors answer the RFC 6749 §5.2 body
        // (ADR-019 Decision 7, #513).
        errorFormat: 'oauth',
        // A first-party backend listed in FIRST_PARTY_BACKEND_PEERS counts
        // under its own per-minute cap here (ADR-017 Decision 7, #646); every
        // other request keeps the route's cap.
        rateLimit: withFirstPartyBackendPeerCap({
          // Runs before the client is authenticated, so it is the wide limit.
          max: authenticatedRequestMax(env.INTROSPECT_RATE_LIMIT),
          timeWindow: env.INTROSPECT_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        }),
      },
      onRequest: (request, reply) => unauthenticated.admit(request, reply),
      onError: (request, _reply, error) =>
        unauthenticated.refused(request, error),
    },
    async (request, reply) => {
      const startTime = Date.now();
      if (request.validationError !== undefined) {
        try {
          await countRefusedBody(
            fastify,
            request as FastifyRequest,
            reply,
            unauthenticated,
            async (err) => {
              await emitUserEvent(
                request,
                'urn:qauth:event:token.revocation_failed:v1-rc.0',
                failureData(err, 'client_authentication_failed'),
                { realmId: requestRealm(request).id, actor: 'client' }
              );
            }
          );
        } finally {
          await ensureMinimumResponseTime(
            startTime,
            MIN_RESPONSE_TIME_MS.INTROSPECT
          );
        }
        throw request.validationError;
      }
      const body = request.body as RevokeRequest;
      const { token, token_type_hint } = body;

      const realm = requestRealm(request);

      // Client authentication (RFC 7009 §2.1), a public client by its
      // `client_id`. A failure here is the only refusal of a caller
      // (`invalid_client`, §2.2.1). A secret or an assertion, as at the token endpoint (#626): a request that presents
      // both, or neither, is refused, and so is a mechanism the client is not
      // registered for.
      let client;
      try {
        client = await authenticateClientRequest(
          fastify,
          realm,
          request,
          body,
          {
            allowPublic: true,
            // Other requests of the address may have been refused meanwhile.
            beforeUnprovenClient: () => unauthenticated.count(request, reply),
            beforeCredentialCheck: (found) =>
              unauthenticated.beforeCredentialCheck(request, reply, found),
          }
        );
        await unauthenticated.authenticated(request, reply, client);
      } catch (err) {
        if (err instanceof TooManyRequestsError) throw err;
        // The caller did not authenticate: its claimed `client_id` is not
        // recorded as the event's client.
        await emitUserEvent(
          request,
          'urn:qauth:event:token.revocation_failed:v1-rc.0',
          failureData(err, 'client_authentication_failed'),
          { realmId: realm.id, actor: 'client' }
        );
        await ensureMinimumResponseTime(
          startTime,
          MIN_RESPONSE_TIME_MS.INTROSPECT
        );
        throw withoutClientAuthenticationReason(
          fastify.log,
          request,
          '/oauth/revoke',
          err
        );
      }

      // No token material is recorded; only the (advisory) hint. The user
      // whose token it was is the subject, so the SSF stream of this client
      // that added the user learns of it (#540); a revocation that matched no
      // token of the client, a family revoked already, or a client's own token
      // names no one.
      const record: RecordRevocation = async (userId, tx) => {
        await emitUserEvent(
          request,
          'urn:qauth:event:token.revoked:v1-rc.0',
          token_type_hint === undefined ? {} : { typeHint: token_type_hint },
          {
            ...(tx === undefined ? {} : { tx }),
            realmId: realm.id,
            userId,
            clientId: client.clientId,
            actor: 'client',
          }
        );
      };

      // RFC 7009 §2.1: the hint is advisory. It only picks which type is tried
      // first (refresh token by default); if the token is not found as that type
      // we still attempt the other. Either way the response is an empty 200.
      let revoked: Revoked | null;
      if (token_type_hint === 'access_token') {
        revoked =
          (await tryRevokeAccessToken(
            fastify,
            realm,
            client.clientId,
            token,
            record
          )) ??
          (await tryRevokeRefreshToken(
            fastify,
            realm,
            client.id,
            token,
            record
          ));
      } else {
        revoked =
          (await tryRevokeRefreshToken(
            fastify,
            realm,
            client.id,
            token,
            record
          )) ??
          (await tryRevokeAccessToken(
            fastify,
            realm,
            client.clientId,
            token,
            record
          ));
      }
      // What is revoked in the database recorded its event with it.
      if (revoked?.recorded !== true) await record(revoked?.userId ?? null);
      if (revoked?.familyId !== undefined) {
        await endLogoutOnlySession(
          fastify,
          request,
          realm,
          client.clientId,
          revoked.familyId
        );
      }
      // Last, since it answers 503 with all the rest done. Also where nothing was
      // left to end: that is a client's retry after the 503.
      if (revoked?.treeId !== undefined)
        await denylistTree(fastify, {
          realmId: realm.id,
          treeId: revoked.treeId,
        });

      await ensureMinimumResponseTime(
        startTime,
        MIN_RESPONSE_TIME_MS.INTROSPECT
      );

      // RFC 7009 §2.2: empty body, HTTP 200.
      return reply.code(200).send();
    }
  );
}

/**
 * What a revocation found: the user whose token it was, or `null` for none;
 * `recorded` when the revocation recorded its `token.revoked` event itself.
 */
interface Revoked {
  readonly userId: string | null;
  readonly recorded: boolean;
  /** The refresh family it was a token of. */
  readonly familyId?: string;
  /** The Authority Tree something ended in, whose ended tokens belong on the denylist. */
  readonly treeId?: string;
}

/** Record the request's `token.revoked` event about `userId`, in `tx` when given. */
type RecordRevocation = (
  userId: string | null,
  tx?: EventTransaction
) => Promise<void>;

/**
 * Revoke a refresh token (and its whole family) IFF it hashes to a stored row
 * owned by the authenticated client, and record the revocation in the same
 * transaction (ADR-019 Decision 8): the family is never revoked without its
 * event, so an SSF receiver is never left unaware of it. Returns `null` when
 * no owned token was found. A token owned by a DIFFERENT client is a no-op
 * (returns `null`) so cross-client revocation is impossible; so is a token of
 * another realm, which the realm-scoped lookup does not find (#489).
 *
 * The family of an Authority Tree ends the tree at the commit, by a trigger of the
 * database (ADR-015 Decision 1, #1711): where the walk fails, the family stays.
 *
 * Re-revocation is idempotent (RFC 7009 §2.2): a family revoked already
 * revokes nothing, and its event names no user, so a receiver gets no second
 * SET for it.
 */
async function tryRevokeRefreshToken(
  fastify: FastifyInstance,
  realm: RealmRow,
  clientRowId: string,
  token: string,
  record: RecordRevocation
): Promise<Revoked | null> {
  const hash = fastify.jwtUtils.hashRefreshToken(token);
  const stored =
    await fastify.repositories.refreshTokens.findByTokenHashIncludingRevoked(
      realm.id,
      hash
    );
  if (!stored) return null;
  // Ownership: only the owning client may revoke. A mismatch is a silent no-op.
  if (stored.oauthClientId !== clientRowId) return null;
  // Revoke the entire family so no rotated descendant remains exchangeable
  // (consistent with the replay-revocation model in the token endpoint).
  const userId = await fastify.db.transaction(async (tx) => {
    const revokedCount = await fastify.repositories.refreshTokens.revokeFamily(
      stored.familyId,
      'client_revocation',
      tx
    );
    const revokedFor = revokedCount > 0 ? stored.userId : null;
    await record(revokedFor, tx);
    return revokedFor;
  }, TREE_END_TRANSACTION);
  return {
    userId,
    recorded: true,
    familyId: stored.familyId,
    treeId: stored.treeId ?? undefined,
  };
}

/**
 * End the logout-only session the revoked family leaves with no refresh token
 * (#1144), as a sign-out by its user: its codes are spent, its clients are
 * queued a back-channel logout, and `user.signed_out` is recorded. A browser's
 * session stays. Asked for a family revoked already too, so a client's retry
 * finishes what a failure here left.
 */
async function endLogoutOnlySession(
  fastify: FastifyInstance,
  request: FastifyRequest,
  realm: RealmRow,
  clientId: string,
  familyId: string
): Promise<void> {
  const session =
    await fastify.repositories.refreshTokens.findLogoutOnlySessionLeftBy(
      realm.id,
      familyId
    );
  if (session === undefined) return;
  const { id: sid, userId } = session;
  const outcome = await endBrowserSession(
    fastify,
    realm.id,
    sid,
    'sign_out',
    { type: 'user', id: userId },
    userId
  );
  // Another request ended it first, and recorded it.
  if (outcome !== 'ended') return;
  await emitUserEvent(
    request,
    'urn:qauth:event:user.signed_out:v1-rc.0',
    { sid },
    { realmId: realm.id, userId, clientId, actor: 'user' }
  );
}

/** `Retry-After`, in seconds, while a node reads the denylist of signing keys again. */
const KEY_UNCHECKED_RETRY_AFTER_SECONDS = 5;

/**
 * Revoke an access token by denylisting its `jti` IFF it is a valid JWT issued
 * to the authenticated client. Returns the token's user when such a token was
 * denylisted, `null` otherwise. A token belonging to another client, an
 * invalid token, or one already expired is a silent no-op (RFC 7009 §2.2).
 * A token of an Authority Tree ends its node instead ({@link endNodeOfToken}).
 */
async function tryRevokeAccessToken(
  fastify: FastifyInstance,
  realm: RealmRow,
  clientId: string,
  token: string,
  record: RecordRevocation
): Promise<Revoked | null> {
  let payload;
  try {
    // RFC 9700 mix-up defence: only a token this realm issued, under its
    // keys and its issuer (#490, #491). With hybrid signing on, its
    // ML-DSA-65 half must verify too (#1187).
    payload = await fastify.jwtUtils.verifyOwnAccessToken(
      tokenRealm(realm),
      token
    );
  } catch (error) {
    // Invalid/expired/foreign-issuer token — nothing to revoke. Any other
    // failure (the key store or the ML-DSA-65 signature store unreachable) is
    // the server's: it propagates, as a 503 for the signature store, so a
    // token is never reported revoked when it was not checked (#491, #1187).
    // So is a signing key this node cannot check against the denylist now: the
    // token may be a live one.
    if (error instanceof JWTKeyUncheckedError) {
      throw new TemporarilyUnavailableError(KEY_UNCHECKED_RETRY_AFTER_SECONDS, {
        reason: 'signing_key_unchecked',
      });
    }
    if (error instanceof JWTInvalidError || error instanceof JWTExpiredError)
      return null;
    throw error;
  }
  // Ownership: only the client the token was issued for may revoke it.
  if (payload.clientId !== clientId) return null;
  if (!payload.jti || payload.exp === undefined) return null;
  // A client's own token (client_credentials) has the client as `sub`; any
  // other `sub` names a user, recorded only when it is one of the realm's.
  // Looked up before the denylist: a lookup that fails then leaves the token
  // as it was, rather than revoked with no event recorded.
  const user =
    !payload.sub || payload.sub === payload.clientId
      ? undefined
      : await fastify.repositories.users.findById(realm.id, payload.sub);
  if (env.AUTHORITY_TREE_ENABLED && payload.treeId !== undefined) {
    const ended = await endNodeOfToken(
      fastify,
      realm,
      { jti: payload.jti, clientId, userId: user?.id ?? null },
      record
    );
    if (ended !== null) return ended;
  }
  const remainingSeconds = payload.exp - Math.floor(Date.now() / 1000);
  await revokeJti(fastify, payload.jti, remainingSeconds, {
    realmId: realm.id,
    clientId,
  });
  return { userId: user?.id ?? null, recorded: false };
}

/**
 * End the node of a token of an Authority Tree with everything below it, or the
 * whole tree when it is the root's (ADR-014 §6, #1702), and record the event in the
 * same transaction (ADR-019 Decision 8). A node is the holder of a key, so the
 * tokens it held before and after a renewal or a narrow end together, whichever of
 * them is named. `null` when the ledger has no row of the token: nothing hangs on
 * it, and its `jti` goes on the denylist like that of a token in no tree.
 *
 * Re-revocation is idempotent, as for a refresh family: it ends nothing, and its
 * event names no user.
 */
async function endNodeOfToken(
  fastify: FastifyInstance,
  realm: RealmRow,
  token: {
    readonly jti: string;
    readonly clientId: string;
    readonly userId: string | null;
  },
  record: RecordRevocation
): Promise<Revoked | null> {
  const row = await fastify.repositories.agentTokenLedger.findByJti(
    realm.id,
    token.jti
  );
  if (row === undefined) return null;
  const { treeId, nodeId, userId } = row;
  const endedFor = await fastify.db.transaction(async (tx) => {
    const marked = await endTree(
      fastify,
      {
        realmId: realm.id,
        userId,
        treeId,
        nodeId,
        jti: token.jti,
        endedBy: `client:${token.clientId}`,
        reason: 'client_revocation',
      },
      tx
    );
    const subject = marked > 0 ? token.userId : null;
    await record(subject, tx);
    return subject;
  }, TREE_END_TRANSACTION);
  return { userId: endedFor, recorded: true, treeId };
}
