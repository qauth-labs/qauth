import {
  PQC_HBS_HEADER_ALG_MEMBER,
  PQC_HBS_SIGNATURE_MEMBER,
  PQC_HEADER_ALG_MEMBER,
  PQC_SIGNATURE_MEMBER,
} from '@qauth-labs/core-crypto';
import {
  InvalidClientError,
  JWTExpiredError,
  JWTInvalidError,
  PqcSignatureUnavailableError,
  ResourceRegistrationsUnavailableError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import { isReservedAudience } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { env } from '../../../config/env';
import {
  MIN_RESPONSE_TIME_MS,
  OAUTH_FORM_BODY_LIMIT_BYTES,
  REDIS_KEYS,
} from '../../constants';
import {
  accessTokenIssuedAt,
  accountCredentialRefusal,
} from '../../helpers/account-validity';
import { withoutClientAuthenticationReason } from '../../helpers/client-auth';
import { authenticateClientRequest } from '../../helpers/client-authentication';
import { tokenClientRefusal } from '../../helpers/client-validity';
import { getPqcSignature } from '../../helpers/hybrid-token';
import {
  countsByAddress,
  introspectionBudgetOf,
  introspectionCallerOf,
  introspectionClientRateLimitKey,
  introspectionOverBudgetRateLimitKey,
  introspectionRefusalRateLimitKey,
  introspectionSelfRegisteredRateLimitKey,
  rememberIntrospectionCaller,
} from '../../helpers/introspection-budget';
import {
  asksAsNode,
  authenticateNodeOf,
} from '../../helpers/node-authentication';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { tokenRealm } from '../../helpers/realm-url';
import { requestRealm } from '../../helpers/request-realm';
import { ensureMinimumResponseTime } from '../../helpers/timing';
import { isJtiRevoked } from '../../helpers/token-revocation';
import { treeTokenStanding } from '../../helpers/tree-introspection';
import { refusesCaller } from '../../helpers/unauthenticated-requests';
import { emitUserEvent, failureData } from '../../helpers/user-events';
import {
  type IntrospectRequest,
  introspectRequestSchema,
  introspectResponseSchema,
} from '../../schemas/oauth';

/**
 * POST /oauth/introspect
 * RFC 7662 token introspection endpoint.
 *
 * - Accepts access token in application/x-www-form-urlencoded body.
 * - Requires confidential client authentication, checked before the
 *   handler, in the route's `preHandler`, by the token endpoint's path and
 *   rules (#626): `client_secret_basic`, `client_secret_post` or a
 *   `private_key_jwt` assertion (RFC 7523 §2.2), one mechanism per request,
 *   each only for a client registered for it.
 * - Counts each authenticated client's requests against its own budget
 *   (#750): the client's `introspection_rate_limit`, or
 *   `INTROSPECT_CLIENT_RATE_LIMIT`, per `INTROSPECT_RATE_WINDOW`; a client
 *   past it is refused before its secret is hashed or its assertion's
 *   signature verified. Per realm and address it
 *   counts only the requests whose client authentication fails
 *   (`INTROSPECT_RATE_LIMIT`), or that are refused before it, and past that
 *   count refuses every request from the address before reading its body.
 *   The secret checks of clients that registered themselves share one more
 *   count per address (`helpers/introspection-budget.ts`).
 * - Returns token activity and selected claims for valid tokens.
 * - Returns active: false for invalid, expired, or cross-client tokens.
 * - For a token of an Authority Tree (`tree_id`), while
 *   `AUTHORITY_TREE_ENABLED` is on, reads the agent token ledger (ADR-014 §2,
 *   #1690): a token whose row is revoked or missing is inactive, and an active
 *   one is answered with its place in the tree.
 * - An agent may prove which node of a tree it is, beside its client (ADR-014 §2,
 *   #1724): by one of its own access tokens under `Authorization: DPoP` and a
 *   proof of that token's key. A node of the token's tree is then answered with the
 *   key and the scope of each token above it too. One that fails to prove itself is
 *   refused (401), and learns nothing of the token. What a caller may introspect
 *   stays what it is for its client.
 *
 * Authorization model (who may introspect what):
 *   1. Same-client: a client may always introspect tokens it itself issued
 *      (`payload.client_id === client.client_id`).
 *   2. Audience-bound: a resource server holds a confidential introspection
 *      client whose `audience` column lists the audiences it is authoritative
 *      for. If the token's `aud` is a member of the client's `audience`, the
 *      introspection is allowed. This is what lets a single resource server
 *      validate tokens minted by many distinct callers, without giving the
 *      resource server the ability to mint tokens for those audiences itself.
 *      A QAuth API audience (`urn:qauth:aud:`, #509) never makes a client
 *      authoritative: QAuth itself is the only resource server for those.
 *   Any other cross-client introspection returns `active: false`.
 */

/**
 * Canonical hex UUID shape (8-4-4-4-12). Used to gate the user lookup:
 * `users.id` is strictly a uuid column, so non-UUID subjects
 * (client_credentials client slugs, future service-account identifiers)
 * are never looked up as users.
 */
const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Returns true if the introspecting client is authoritative for the token's
 * audience: every token-aud value appears in the client's configured audience
 * list. Undefined/null/empty on either side returns false. Accepts both string
 * and string[] shapes for `payload.aud` per RFC 7519.
 *
 * A QAuth API audience (`urn:qauth:aud:`) in the client's list is ignored
 * (#509): a client an operator gave a family audience may hold a token for
 * that family, but it is not a resource server for it, and introspecting
 * another client's family token would read that token's claims.
 */
function isClientAuthoritativeForAudience(
  payloadAud: string | string[] | undefined,
  clientAudience: string[] | null
): boolean {
  const authoritative = (clientAudience ?? []).filter(
    (audience) => !isReservedAudience(audience)
  );
  if (
    !payloadAud ||
    (Array.isArray(payloadAud) && payloadAud.length === 0) ||
    authoritative.length === 0
  ) {
    return false;
  }
  const tokenAuds = Array.isArray(payloadAud) ? payloadAud : [payloadAud];
  return tokenAuds.every((a) => authoritative.includes(a));
}

/**
 * Whether a successful introspection is recorded as a `token.introspected`
 * event, and the marker that says so.
 *
 * The event is recorded once per token and introspecting client: the first
 * introspection of a token by a caller writes {@link REDIS_KEYS.INTROSPECTED}
 * with `SET NX` and records the event; a repeat finds the marker and records
 * nothing, since it says nothing the first did not. The marker lives as long
 * as the token, so a token's introspections by one resource server are one
 * row, however often it asks.
 *
 * The event is recorded without a marker when there is none to set: a token
 * with no `jti`, which cannot be told from another, or no `exp`, which gives
 * the marker no end, or a Redis that does not answer. A Redis failure is logged and never fails the introspection: the
 * revocation check before it read the same Redis, and the event is a record,
 * not a control.
 */
async function introspectionRecord(
  fastify: FastifyInstance,
  realmId: string,
  callerClientId: string,
  payload: { jti?: string; exp?: number }
): Promise<{ record: false } | { record: true; marker?: string }> {
  if (!payload.jti || payload.exp === undefined) return { record: true };
  const marker = REDIS_KEYS.INTROSPECTED(realmId, payload.jti, callerClientId);
  // At least one second, so a token in its last second still gets a marker.
  const ttlSeconds = Math.max(1, payload.exp - Math.floor(Date.now() / 1000));
  try {
    const set = await fastify.redis.set(marker, '1', 'EX', ttlSeconds, 'NX');
    return set === 'OK' ? { record: true, marker } : { record: false };
  } catch (error) {
    fastify.log.warn(
      { err: error },
      'introspection marker could not be set; recording the event anyway'
    );
    return { record: true };
  }
}

/** Refuse with 429, telling the caller when its count resets. */
function tooManyRequests(
  reply: FastifyReply,
  count: { ttlInSeconds: number }
): never {
  reply.header('retry-after', String(count.ttlInSeconds));
  throw new TooManyRequestsError();
}

/**
 * How many introspection requests of one address may have their body read at
 * once, in one process: far above what a resource server's calls hold, whose
 * bodies arrive with their headers.
 */
const INTROSPECT_READING_LIMIT = 500;

export default async function (fastify: FastifyInstance) {
  // The route's counts (#750), made in its first step rather than by a
  // route-level limit, as each is read before the client's secret is hashed
  // and counted after the check. None where no rate limiter is registered
  // (RATE_LIMIT_ENABLED=false).
  const counting = typeof fastify.createRateLimit === 'function';
  // Per realm and client address, the requests whose client authentication
  // failed. A request that authenticates is never counted here, so a
  // resource server's traffic never fills its address's count.
  const refusalsByAddress = counting
    ? fastify.createRateLimit({
        max: env.INTROSPECT_RATE_LIMIT,
        timeWindow: env.INTROSPECT_RATE_WINDOW * 1000,
        keyGenerator: introspectionRefusalRateLimitKey,
      })
    : undefined;
  // Per realm and client, the requests the client authenticated: its own
  // budget or the deployment's, whatever address it calls from, so one
  // resource server's calls never spend another's, and a caller without the
  // client's secret cannot spend it.
  const callsByClient = counting
    ? fastify.createRateLimit({
        max: (request: FastifyRequest) =>
          introspectionBudgetOf(request, env.INTROSPECT_CLIENT_RATE_LIMIT),
        timeWindow: env.INTROSPECT_RATE_WINDOW * 1000,
        keyGenerator: introspectionClientRateLimitKey,
      })
    : undefined;

  // Per realm and client address, the secret checks of clients that registered
  // themselves and that no operator gave a budget (`countsByAddress`).
  const selfRegisteredByAddress = counting
    ? fastify.createRateLimit({
        max: env.INTROSPECT_RATE_LIMIT,
        timeWindow: env.INTROSPECT_RATE_WINDOW * 1000,
        keyGenerator: introspectionSelfRegisteredRateLimitKey,
      })
    : undefined;

  // Per realm and client address, the requests refused for a budget once their
  // body was read. As large as a client's budget, so a client a little past
  // its own never costs another client behind the same address.
  const overBudgetByAddress = counting
    ? fastify.createRateLimit({
        max: env.INTROSPECT_CLIENT_RATE_LIMIT,
        timeWindow: env.INTROSPECT_RATE_WINDOW * 1000,
        keyGenerator: introspectionOverBudgetRateLimitKey,
      })
    : undefined;

  /**
   * The requests of each address whose body is being read, in this process
   * ({@link INTROSPECT_READING_LIMIT}), and the requests that hold a place.
   */
  const readingByAddress = new Map<string, number>();
  const reading = new WeakMap<FastifyRequest, string>();

  /** Take a place for `request` while its body is read, or refuse it (429). */
  function startReading(request: FastifyRequest, reply: FastifyReply): void {
    if (!counting) return;
    const key = realmRateLimitKey(request);
    const held = readingByAddress.get(key) ?? 0;
    if (held >= INTROSPECT_READING_LIMIT) {
      settled.add(request);
      tooManyRequests(reply, { ttlInSeconds: 1 });
    }
    readingByAddress.set(key, held + 1);
    reading.set(request, key);
  }

  /** Give the place back, once: the body was read, or the request is over. */
  function stopReading(request: FastifyRequest): void {
    const key = reading.get(request);
    if (key === undefined) return;
    reading.delete(request);
    const held = (readingByAddress.get(key) ?? 1) - 1;
    if (held > 0) readingByAddress.set(key, held);
    else readingByAddress.delete(key);
  }

  /**
   * The requests whose refusal is decided and, where it counts, counted: past
   * the edge, where `authenticateCaller` counts, or counted there already.
   */
  const settled = new WeakSet<FastifyRequest>();

  /** Refuse (429) a request from an address past its count of refusals. */
  async function refuseSpentAddress(
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> {
    if (refusalsByAddress === undefined) return;
    const count = await refusalsByAddress(request, { increment: false });
    if (!count.isAllowed && count.remaining === 0) {
      settled.add(request);
      tooManyRequests(reply, count);
    }
  }

  /**
   * Before the body is read: refuse an address past its count of refusals or
   * of requests over a budget, or with too many bodies still arriving.
   */
  async function admitBody(
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> {
    await refuseSpentAddress(request, reply);
    if (overBudgetByAddress !== undefined) {
      const count = await overBudgetByAddress(request, { increment: false });
      if (!count.isAllowed && count.remaining === 0) {
        settled.add(request);
        tooManyRequests(reply, count);
      }
    }
    // A sender that is already gone gets no place: its abort hook has run.
    if (!request.raw.destroyed) startReading(request, reply);
  }

  /** Count, once, a request that ended before its client could be checked. */
  async function countEdgeRefusal(request: FastifyRequest): Promise<void> {
    if (refusalsByAddress === undefined || settled.has(request)) return;
    settled.add(request);
    try {
      await refusalsByAddress(request);
    } catch (err) {
      request.log.error(
        { err },
        'Could not count a refused introspection request'
      );
    }
  }

  /**
   * The route's first step: authenticate the calling client (RFC 7662 §2.1),
   * count it, and remember it for the handler.
   *
   * Nothing is checked for a request that would be refused anyway: an
   * address past its count of refusals is refused (429) before its
   * credentials are read, and a client past its budget before its secret is
   * hashed or its assertion's signature verified, so neither a stranger nor a
   * client's own flood makes the server check credentials without end. Past
   * its budget the 429 answers whoever names the client; only a request that
   * authenticates spends the budget.
   */
  async function authenticateCaller(
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> {
    const startTime = Date.now();
    const body = request.body as IntrospectRequest;
    const realm = requestRealm(request);

    stopReading(request);
    settled.add(request);
    // Read again: other requests of the address may have been refused while
    // this one's body arrived.
    await refuseSpentAddress(request, reply);

    // `client_secret_post` (body), `client_secret_basic` (Authorization
    // header) or a `private_key_jwt` assertion, one per request (RFC 6749
    // §2.3), as at the token endpoint (#626). Only a client stored by
    // registration or by the operator: a CIMD client is refused without its
    // document being fetched. The route counts an address only for its
    // failed authentications, so nothing would bound the fetches a caller
    // could make it run, and a CIMD client never could introspect.
    try {
      await authenticateClientRequest(fastify, realm, request, body, {
        allowPublic: false,
        storedClientsOnly: true,
        beforeCredentialCheck: async (found) => {
          rememberIntrospectionCaller(request, {
            realmId: realm.id,
            client: found,
            startedAt: startTime,
          });
          if (callsByClient === undefined) return;
          const count = await callsByClient(request, { increment: false });
          if (!count.isAllowed && count.remaining === 0)
            tooManyRequests(reply, count);
          if (selfRegisteredByAddress === undefined || !countsByAddress(found))
            return;
          const shared = await selfRegisteredByAddress(request);
          if (!shared.isAllowed && shared.isExceeded)
            tooManyRequests(reply, shared);
        },
      });
    } catch (err) {
      // A client or an address past its budget: not a failed authentication,
      // and no refusal of the address, which has a wider count for it.
      if (err instanceof TooManyRequestsError) {
        await overBudgetByAddress?.(request);
        throw err;
      }
      // Counted at once, before the event and the response-time floor, so a
      // burst from one address meets its count as soon as possible. Only a
      // refusal of the credentials counts: a secret check shed under load
      // (#751) or an outage says nothing of the caller.
      const refusals =
        err instanceof InvalidClientError && refusalsByAddress !== undefined
          ? await refusalsByAddress(request)
          : undefined;
      // The caller did not authenticate: its claimed `client_id` is not
      // recorded as the event's client.
      await emitUserEvent(
        request,
        'urn:qauth:event:token.introspection_failed:v1-rc.0',
        failureData(err, 'client_authentication_failed'),
        { realmId: realm.id, actor: 'client' }
      );
      await ensureMinimumResponseTime(
        startTime,
        MIN_RESPONSE_TIME_MS.INTROSPECT
      );
      if (
        refusals !== undefined &&
        !refusals.isAllowed &&
        refusals.isExceeded
      ) {
        tooManyRequests(reply, refusals);
      }
      throw withoutClientAuthenticationReason(
        fastify.log,
        request,
        '/oauth/introspect',
        err
      );
    }

    if (callsByClient !== undefined) {
      const count = await callsByClient(request);
      if (!count.isAllowed && count.isExceeded) {
        await overBudgetByAddress?.(request);
        tooManyRequests(reply, count);
      }
    }
  }

  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/introspect',
    {
      bodyLimit: OAUTH_FORM_BODY_LIMIT_BYTES,
      schema: {
        description:
          'RFC 7662 token introspection. Send access token and client credentials in application/x-www-form-urlencoded body. Returns active and claims when token is valid for the client. While the Authority Tree is on, an agent may also prove which node of a tree it is, with one of its own DPoP-bound access tokens under `Authorization: DPoP` and a DPoP proof for this request. About a token of its own tree, the answer then has the key and the scope of each token above it. An agent whose proof fails is answered 401.',
        tags: ['OAuth', 'Introspection'],
        'x-qauth-stability': 'stable',
        // 429: the route's counts, made in its first step (#750).
        'x-qauth-errors': [400, 401, 429, 503],
        body: introspectRequestSchema,
        response: {
          200: introspectResponseSchema,
        },
      },
      config: {
        surface: 'api',
        // An OAuth protocol endpoint: errors answer the RFC 6749 §5.2 body
        // (ADR-019 Decision 7, #513).
        errorFormat: 'oauth',
        // Of a node alone (#1724), whose token is always bound to a key.
        dpopOnly: true,
        // Not the deployment's limit per address (#750): the route counts
        // each authenticated client against its own budget, and each address
        // for its refused requests and for the clients that registered
        // themselves. The address's refusals are read before the body is
        // (`onRequest`), and the rest before a secret is hashed.
        rateLimit: false,
      },
      onRequest: admitBody,
      // A body too large, unreadable or refused by the schema, and one its
      // sender never completed, are refusals of the address too.
      // A fault of the server says nothing of the caller, and is not counted.
      onError: async (request, _reply, error) => {
        stopReading(request);
        if (refusesCaller(request, error)) await countEdgeRefusal(request);
      },
      onRequestAbort: async (request) => {
        stopReading(request);
        if (!request.raw.complete) await countEdgeRefusal(request);
      },
      preHandler: [authenticateCaller],
    },
    async (request, reply) => {
      const { client, startedAt: startTime } = introspectionCallerOf(request);
      const body = request.body as IntrospectRequest;
      const { token } = body;
      // The realm and the authenticated caller, for the catch-all failure
      // event below.
      let realmId: string | undefined;
      const callerClientId = client.clientId;

      try {
        const realm = requestRealm(request);
        realmId = realm.id;
        // The caller is the authenticated resource server or client.
        const caller = {
          realmId: realm.id,
          clientId: client.clientId,
          actor: 'client',
        } as const;

        // Before anything is read of the token it asks about.
        const node = asksAsNode(request, client)
          ? await authenticateNodeOf(fastify, realm, request, client)
          : undefined;

        let payload;
        try {
          // RFC 9700 mix-up defence: only the realm's keys verify, and the
          // issuer is pinned, so a token minted by a different AS or by
          // another realm (#490, #491) is reported inactive rather than
          // introspected as ours. With hybrid signing on, the token's
          // ML-DSA-65 half must verify too (#1187): a token signed with
          // Ed25519 alone, or whose stored signature is missing or does not
          // verify, is inactive. So is a plain ML-DSA token once an audience
          // of it does not ask for its algorithm (#1850).
          payload = await fastify.jwtUtils.verifyOwnAccessToken(
            tokenRealm(realm),
            token
          );
        } catch (error) {
          // A store that cannot be read fails closed: the token's
          // post-quantum half (#1187), or whether a plain ML-DSA token's
          // audiences asked for it (#1850), is unchecked, so it is not active.
          const outage =
            error instanceof PqcSignatureUnavailableError
              ? 'pqc_signature_unavailable'
              : error instanceof ResourceRegistrationsUnavailableError
                ? 'resource_registrations_unavailable'
                : undefined;
          if (
            outage !== undefined ||
            error instanceof JWTExpiredError ||
            error instanceof JWTInvalidError
          ) {
            await emitUserEvent(
              request,
              'urn:qauth:event:token.introspection_failed:v1-rc.0',
              outage !== undefined
                ? { error: 'invalid_token', reason: outage }
                : failureData(
                    error,
                    error instanceof JWTExpiredError
                      ? 'token_expired'
                      : 'token_invalid'
                  ),
              caller
            );

            await ensureMinimumResponseTime(
              startTime,
              MIN_RESPONSE_TIME_MS.INTROSPECT
            );

            return reply.send({
              active: false as const,
            });
          }

          throw error;
        }

        // RFC 7009 revocation: a signature-valid, unexpired token that has been
        // explicitly revoked MUST be reported inactive. Checked before the
        // authorization branch so a revoked token is never surfaced as active.
        if (await isJtiRevoked(fastify, payload.jti)) {
          await emitUserEvent(
            request,
            'urn:qauth:event:token.introspection_failed:v1-rc.0',
            { error: 'invalid_token', reason: 'token_revoked' },
            caller
          );

          await ensureMinimumResponseTime(
            startTime,
            MIN_RESPONSE_TIME_MS.INTROSPECT
          );

          return reply.send({
            active: false as const,
          });
        }

        // Authorize the introspection: same-client OR audience-authoritative.
        const sameClient = payload.clientId === client.clientId;
        const audAuthoritative = isClientAuthoritativeForAudience(
          payload.aud,
          client.audience
        );
        if (!sameClient && !audAuthoritative) {
          await emitUserEvent(
            request,
            'urn:qauth:event:token.introspection_failed:v1-rc.0',
            { error: 'invalid_token', reason: 'client_not_authorized' },
            caller
          );

          await ensureMinimumResponseTime(
            startTime,
            MIN_RESPONSE_TIME_MS.INTROSPECT
          );

          return reply.send({
            active: false as const,
          });
        }

        // A token's `sub` is a user UUID for authorization_code flows but a
        // client slug for client_credentials flows — and future grant types
        // could introduce service-account or prefixed subjects. Rather than
        // couple this to qauth's current emission convention, gate on the
        // `users.id` schema invariant itself: only a UUID-shaped `sub` is
        // looked up as a user.
        const subIsUuid =
          payload.sub !== undefined && UUID_REGEX.test(payload.sub);

        // A user's token is active only while the user exists and is enabled:
        // disabling an account must end the access it already holds at every
        // resource server that asks, as `/oauth/userinfo` and every grant
        // refuse it. A token minted before the account was last disabled stays
        // inactive after it is enabled again (#748). A `client_credentials`
        // token carries `sub = client_id`, and a dynamically registered
        // client's id is a random UUID, so the UUID shape alone does not mark a
        // user subject.
        const hasUserSubject = subIsUuid && payload.sub !== payload.clientId;
        if (hasUserSubject) {
          // Looked up in the request's realm (#489): another realm's user is
          // `subject_unknown` here, as a random id is.
          const user = await fastify.repositories.users.findById(
            realm.id,
            payload.sub as string
          );
          const refusal = user
            ? accountCredentialRefusal(user, accessTokenIssuedAt(payload))
            : 'subject_unknown';
          if (refusal !== null) {
            // Only a subject the lookup confirmed is the event's subject: an
            // unknown one names no user.
            await emitUserEvent(
              request,
              'urn:qauth:event:token.introspection_failed:v1-rc.0',
              { error: 'invalid_token', reason: refusal },
              { ...caller, userId: user ? user.id : null }
            );

            await ensureMinimumResponseTime(
              startTime,
              MIN_RESPONSE_TIME_MS.INTROSPECT
            );

            return reply.send({
              active: false as const,
            });
          }
        }

        // A token issued to a client before that client was last suspended is
        // inactive, also once the suspension is lifted (#1111), whatever its
        // subject: a client_credentials token too. The caller's own token is
        // read from the caller.
        const clientRefusal = await tokenClientRefusal(
          fastify.repositories.oauthClients,
          realm.id,
          payload,
          client
        );
        if (clientRefusal !== null) {
          await emitUserEvent(
            request,
            'urn:qauth:event:token.introspection_failed:v1-rc.0',
            { error: 'invalid_token', reason: clientRefusal },
            {
              ...caller,
              userId: hasUserSubject ? (payload.sub as string) : null,
            }
          );

          await ensureMinimumResponseTime(
            startTime,
            MIN_RESPONSE_TIME_MS.INTROSPECT
          );

          return reply.send({
            active: false as const,
          });
        }

        // A token of an Authority Tree is active only by its row in the ledger
        // (ADR-014 §6, #1690). Read last: a caller refused above never learns
        // that the token is in a tree, nor how long the read took.
        const tree =
          env.AUTHORITY_TREE_ENABLED && payload.treeId !== undefined
            ? await treeTokenStanding(fastify, realm.id, payload, node)
            : undefined;
        if (tree !== undefined && 'refusal' in tree) {
          await emitUserEvent(
            request,
            'urn:qauth:event:token.introspection_failed:v1-rc.0',
            { error: 'invalid_token', reason: tree.refusal },
            {
              ...caller,
              userId: hasUserSubject ? (payload.sub as string) : null,
            }
          );

          await ensureMinimumResponseTime(
            startTime,
            MIN_RESPONSE_TIME_MS.INTROSPECT
          );

          return reply.send({
            active: false as const,
          });
        }

        // The token's user, confirmed above, is the subject. A token with no
        // user subject (a client_credentials token, whose subject is its own
        // client) has none. Recorded once per token and caller: a repeat
        // records nothing.
        const introspection = await introspectionRecord(
          fastify,
          realm.id,
          client.clientId,
          payload
        );
        if (introspection.record) {
          try {
            await emitUserEvent(
              request,
              'urn:qauth:event:token.introspected:v1-rc.0',
              payload.clientId ? { tokenClientId: payload.clientId } : {},
              { ...caller, userId: hasUserSubject ? payload.sub : null }
            );
          } catch (error) {
            // An introspection whose event was not written leaves no marker,
            // so the next one records it.
            if (introspection.marker !== undefined) {
              await fastify.redis
                .del(introspection.marker)
                .catch((delError: unknown) => {
                  fastify.log.warn(
                    { err: delError },
                    'introspection marker could not be taken back; repeats of this token by this client go unrecorded until it expires'
                  );
                });
            }
            throw error;
          }
        }

        // ADR-005 / #275 reference delivery: hand the resource server the
        // detached ML-DSA-65 signature it cannot receive in the bearer token
        // itself. Only reached AFTER the token verified AND the client was
        // authorized for it, so the PQC material is never disclosed to a caller
        // that is not already entitled to the token's claims. With hybrid
        // signing on, `active` above was decided with this signature verified
        // (#1187); this read only hands it out, and a miss here omits the
        // fields. With hybrid signing off, a token issued while it was on
        // still gets its signature, for as long as it lives.
        const pqc = await getPqcSignature(fastify, token, payload.jti);

        await ensureMinimumResponseTime(
          startTime,
          MIN_RESPONSE_TIME_MS.INTROSPECT
        );

        return reply.send({
          active: true as const,
          ...(pqc
            ? {
                [PQC_SIGNATURE_MEMBER]: pqc.pqcSignature,
                [PQC_HEADER_ALG_MEMBER]: pqc.pqcAlg,
              }
            : {}),
          // The hash-based signature of a token whose set has an SLH-DSA key
          // (ADR-022, the 2026-12-05 amendment; #1248), under the same rule.
          ...(pqc?.pqcHbsSignature !== undefined && pqc.pqcHbsAlg !== undefined
            ? {
                [PQC_HBS_SIGNATURE_MEMBER]: pqc.pqcHbsSignature,
                [PQC_HBS_HEADER_ALG_MEMBER]: pqc.pqcHbsAlg,
              }
            : {}),
          sub: payload.sub,
          client_id: payload.clientId,
          exp: payload.exp,
          iat: payload.iat,
          iss: payload.iss,
          aud: payload.aud,
          scope: payload.scope,
          // RFC 9449 §6.2 (#480): a DPoP-bound token is reported as such, with
          // the key's thumbprint for the resource server to check the request's
          // proof against. A Bearer token's response is unchanged.
          ...(payload.cnf === undefined
            ? { token_type: 'Bearer' as const }
            : { token_type: 'DPoP' as const, cnf: { jkt: payload.cnf.jkt } }),
          // ADR-014 §2 (#1690): what names the token and its tree, its actors,
          // and its place among the tree's tokens.
          ...(tree === undefined
            ? {}
            : {
                jti: payload.jti,
                tree_id: payload.treeId,
                token_use: payload.token_use,
                ...(payload.act === undefined
                  ? {}
                  : { act: { ...payload.act } }),
                qauth_delegation: tree.delegation,
                // rfc9396@rfc9396 §9.2 (#1695): what the agent may do and where,
                // as the token carries it.
                ...(payload.authorizationDetails === undefined
                  ? {}
                  : { authorization_details: payload.authorizationDetails }),
              }),
        });
      } catch (error) {
        await emitUserEvent(
          request,
          'urn:qauth:event:token.introspection_failed:v1-rc.0',
          failureData(error),
          { realmId, clientId: callerClientId, actor: 'client' }
        );

        await ensureMinimumResponseTime(
          startTime,
          MIN_RESPONSE_TIME_MS.INTROSPECT
        );

        throw error;
      }
    }
  );
}
