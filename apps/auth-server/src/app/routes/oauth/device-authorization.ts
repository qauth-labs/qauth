import {
  InvalidClientError,
  InvalidScopeError,
  InvalidTargetError,
  TooManyRequestsError,
  UnauthorizedClientError,
} from '@qauth-labs/shared-errors';
import { DEVICE_VERIFICATION_PATH } from '@qauth-labs/shared-interaction-contract';
import { isAgentTypeGrant } from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyReply } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { env } from '../../../config/env';
import {
  MIN_RESPONSE_TIME_MS,
  OAUTH_FORM_BODY_LIMIT_BYTES,
} from '../../constants';
import {
  accessTokenAlgorithmOf,
  AUDIENCE_ALGORITHM_CONFLICT_DESCRIPTION,
  AUDIENCE_ALGORITHM_CONFLICT_REASON,
  needsRegisteredResources,
  RESOURCE_NOT_LISTED_DESCRIPTION,
  RESOURCE_NOT_LISTED_REASON,
  unlistedAlgorithmResources,
} from '../../helpers/access-token-algorithm';
import { isTreeAgentType } from '../../helpers/agent-type';
import {
  findExceedingAgentScopesForClient,
  type OAuthClientLike,
  unlistedReservedAudiences,
  withoutClientAuthenticationReason,
} from '../../helpers/client-auth';
import { authenticateClientRequest } from '../../helpers/client-authentication';
import {
  startDeviceAuthorization,
  withoutEmptyParameters,
} from '../../helpers/device-authorization';
import {
  grantRequestedScopes,
  registeredResourcesOf,
  RESOURCE_NOT_APPROVED_DESCRIPTION,
  RESOURCE_NOT_APPROVED_REASON,
  scopesOfParameter,
  withheldResources,
} from '../../helpers/protected-resources';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import { buildRealmUrl } from '../../helpers/realm-url';
import { requestRealm } from '../../helpers/request-realm';
import {
  scopeCatalogOf,
  withCatalogCeiling,
} from '../../helpers/scope-catalog';
import { ensureMinimumResponseTime } from '../../helpers/timing';
import {
  emitUserEvent,
  oauthErrorCode,
  type UserEventOptions,
} from '../../helpers/user-events';
import {
  DEVICE_CODE_GRANT_TYPE,
  type DeviceAuthorizationRequest,
  deviceAuthorizationRequestSchema,
  deviceAuthorizationResponseSchema,
} from '../../schemas/oauth';

/** The event of a refused device authorization request, as of a refused authorization request. */
const AUTHORIZATION_FAILED = 'urn:qauth:event:authorization.failed:v1-rc.0';

/** The bucket key of the client a request authenticated as, set once it has. */
const clientBuckets = new WeakMap<object, string>();

/**
 * The bucket key of the device authorization requests of one client: the
 * realm and the client's row id, whatever address it calls from. Read once
 * the client has authenticated.
 *
 * @throws {Error} before the handler found the client
 */
function deviceAuthorizationClientRateLimitKey(request: object): string {
  const key = clientBuckets.get(request);
  if (key === undefined)
    throw new Error('the device authorization client is not known');
  return key;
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
 * POST /oauth/device_authorization
 *
 * The RFC 8628 §3.1 device authorization endpoint (#659; ADR-018 §3,
 * ADR-020 §3). A device that has no browser, or one hard to type on, starts
 * here: it gets a `device_code` to poll the token endpoint with, and a
 * `user_code` with the `verification_uri` to show the person, who enters the
 * code on a second device, signs in and approves or denies the request.
 *
 * - The client authenticates as at the token endpoint (RFC 8628 §3.1): a
 *   public client with its `client_id` alone (RFC 8628 §3.1 allows it, and a
 *   television has no secret to keep), a confidential one as it registered.
 *   Only a client the operator or its developer stored: a Client ID Metadata
 *   Document client is refused without its document being fetched.
 * - A client whose `grant_types` do not list the device grant is refused,
 *   `unauthorized_client`: the grant is a capability, never a default. So is
 *   an agent type while the Authority Tree is on, whatever its row lists
 *   (ADR-014 §1, #1673).
 * - The scope and the resources are checked as at the authorization
 *   endpoint: an agent's scope beyond its mode is `invalid_scope`, a QAuth
 *   API audience the client does not list or resources that take different
 *   algorithms are `invalid_target`, and scopes the client may not have are
 *   dropped (RFC 6749 §3.3).
 * - Counted per realm and client address (`DEVICE_AUTHORIZATION_RATE_LIMIT`),
 *   and per realm and confidential client
 *   (`DEVICE_AUTHORIZATION_CLIENT_RATE_LIMIT`), each per
 *   `DEVICE_AUTHORIZATION_RATE_WINDOW`. A public client has no count of its
 *   own: its `client_id` is no secret, so anyone could spend it and shut the
 *   client's devices out.
 * - A parameter sent without a value is treated as omitted (RFC 8628 §3.1).
 *
 * Both codes live `DEVICE_CODE_LIFETIME` seconds and are stored only as
 * hashes, with the request's address, user agent and start time, which the
 * code-entry page shows the person (`helpers/device-authorization.ts`). The
 * user code is never put in a ceremony URL: `verification_uri_complete`
 * carries it to the code-entry page, which asks the person to confirm it.
 */
export default async function (fastify: FastifyInstance) {
  // Per realm and client, counted once the client has authenticated. None
  // where no rate limiter is registered (RATE_LIMIT_ENABLED=false).
  const callsByClient =
    typeof fastify.createRateLimit === 'function'
      ? fastify.createRateLimit({
          max: env.DEVICE_AUTHORIZATION_CLIENT_RATE_LIMIT,
          timeWindow: env.DEVICE_AUTHORIZATION_RATE_WINDOW * 1000,
          keyGenerator: deviceAuthorizationClientRateLimitKey,
        })
      : undefined;

  fastify.withTypeProvider<ZodTypeProvider>().post(
    '/device_authorization',
    {
      bodyLimit: OAUTH_FORM_BODY_LIMIT_BYTES,
      schema: {
        description:
          'RFC 8628 device authorization endpoint. A client allowed the device grant gets a device code to poll the token endpoint with, and a user code the user enters at the verification URI on another device. Client authentication as at the token endpoint; public clients send their client_id alone.',
        tags: ['OAuth', 'Device'],
        'x-qauth-stability': 'stable',
        // 429: the per-client count, made in the handler.
        'x-qauth-errors': [400, 401, 429, 503],
        body: deviceAuthorizationRequestSchema,
        response: {
          200: deviceAuthorizationResponseSchema,
        },
      },
      config: {
        surface: 'api',
        // An OAuth protocol endpoint: errors answer the RFC 6749 §5.2 body
        // (RFC 8628 §3.2; ADR-019 Decision 7).
        errorFormat: 'oauth',
        // Per realm and client address: what one address may start, whatever
        // client it names.
        rateLimit: {
          max: env.DEVICE_AUTHORIZATION_RATE_LIMIT,
          timeWindow: env.DEVICE_AUTHORIZATION_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        },
      },
      // RFC 8628 §3.1: "Parameters sent without a value MUST be treated as if
      // they were omitted from the request." Before the body is validated, so
      // an empty member never reaches a schema that would refuse it.
      preValidation: async (request) => {
        request.body = withoutEmptyParameters(request.body);
      },
    },
    async (request, reply) => {
      const startTime = Date.now();
      const body = request.body as DeviceAuthorizationRequest;
      const realm = requestRealm(request);

      let client: OAuthClientLike;
      try {
        client = await authenticateClientRequest(
          fastify,
          realm,
          request,
          body,
          {
            allowPublic: true,
            storedClientsOnly: true,
          }
        );
      } catch (err) {
        // The caller did not authenticate: its claimed `client_id` is not
        // recorded as the event's client.
        await emitUserEvent(
          request,
          AUTHORIZATION_FAILED,
          {
            error: oauthErrorCode(err),
            reason: 'client_authentication_failed',
          },
          { realmId: realm.id, actor: 'client' }
        );
        await ensureMinimumResponseTime(startTime, MIN_RESPONSE_TIME_MS.TOKEN);
        // The reason goes to the operator's log only, as at the token
        // endpoint: a described refusal tells a caller which clients exist.
        const refused = withoutClientAuthenticationReason(
          fastify.log,
          request,
          '/oauth/device_authorization',
          err
        );
        throw refused instanceof InvalidClientError
          ? new InvalidClientError()
          : refused;
      }

      // RFC 8628 §3.2: the response, and every error, is not to be cached.
      reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache');

      // A public client is counted by address alone: anyone may send its
      // client_id, and so spend a count of its own.
      if (
        callsByClient !== undefined &&
        client.tokenEndpointAuthMethod !== 'none'
      ) {
        clientBuckets.set(
          request,
          `device-authorization:client:${realm.id}:${client.id}`
        );
        const count = await callsByClient(request);
        if (!count.isAllowed && count.isExceeded) tooManyRequests(reply, count);
      }

      const clientEvent: UserEventOptions = {
        realmId: realm.id,
        clientId: client.clientId,
        actor: 'client',
      };
      const refuse = async (
        error: string,
        reason: string,
        thrown: Error
      ): Promise<never> => {
        await emitUserEvent(
          request,
          AUTHORIZATION_FAILED,
          { error, reason },
          clientEvent
        );
        throw thrown;
      };

      // RFC 6749 §5.2 `unauthorized_client`, as RFC 8628 §3.2 answers an
      // error: the client is known, and may not use this grant.
      if (
        !client.grantTypes.includes(DEVICE_CODE_GRANT_TYPE) ||
        (isTreeAgentType(client) && !isAgentTypeGrant(DEVICE_CODE_GRANT_TYPE))
      ) {
        return refuse(
          'unauthorized_client',
          'grant_type_not_allowed',
          new UnauthorizedClientError(
            'the client is not allowed the device authorization grant'
          )
        );
      }

      // ADR-007 §2: a reserved agent-mode scope beyond the client's mode is
      // refused, not dropped, as at the authorization endpoint.
      if (findExceedingAgentScopesForClient(body.scope, client).length > 0) {
        return refuse(
          'invalid_scope',
          'agent_scope_mode_exceeded',
          new InvalidScopeError(
            'requested scope exceeds the agent scope mode for this client'
          )
        );
      }

      // RFC 8707 §2: the resources become the access token's `aud`. A QAuth
      // API audience the client does not list, or resources whose tokens
      // take different algorithms (#1177), are refused here, before a person
      // approves what the token endpoint would refuse; the token endpoint
      // checks again.
      const resources = body.resource ?? [];
      if (unlistedReservedAudiences(client, resources).length > 0) {
        return refuse(
          'invalid_target',
          'reserved_audience_not_listed',
          new InvalidTargetError(
            'a QAuth API audience is issued only to a client that lists it'
          )
        );
      }
      const registered = await registeredResourcesOf(fastify, realm.id, {
        resources,
        scopes: scopesOfParameter(body.scope),
      });
      if (resources.length > 0 && needsRegisteredResources(resources)) {
        // #605: a registered resource the realm has not approved is the
        // audience of no token.
        if (withheldResources(resources, registered).length > 0) {
          return refuse(
            'invalid_target',
            RESOURCE_NOT_APPROVED_REASON,
            new InvalidTargetError(RESOURCE_NOT_APPROVED_DESCRIPTION)
          );
        }
        if (
          unlistedAlgorithmResources(client.audience, resources, registered)
            .length > 0
        ) {
          return refuse(
            'invalid_target',
            RESOURCE_NOT_LISTED_REASON,
            new InvalidTargetError(RESOURCE_NOT_LISTED_DESCRIPTION)
          );
        }
        if (accessTokenAlgorithmOf(resources, registered).kind === 'conflict') {
          return refuse(
            'invalid_target',
            AUDIENCE_ALGORITHM_CONFLICT_REASON,
            new InvalidTargetError(AUDIENCE_ALGORITHM_CONFLICT_DESCRIPTION)
          );
        }
      }

      // Deny by default, as at the authorization endpoint: only scopes the
      // client may have, and a registered resource's scopes only for that
      // resource (#1087), and none the realm's scope catalog keeps from the
      // client (#702). An empty `scope` is no scope (RFC 8628 §3.1).
      const ceiling = withCatalogCeiling(
        client,
        await scopeCatalogOf(fastify, realm.id)
      );
      const scopes = grantRequestedScopes(
        body.scope,
        ceiling,
        resources,
        registered
      );

      const started = await startDeviceAuthorization(fastify.redis, {
        realmId: realm.id,
        clientRowId: client.id,
        clientId: client.clientId,
        scopes,
        resources,
        lifetimeSeconds: env.DEVICE_CODE_LIFETIME,
        intervalSeconds: env.DEVICE_CODE_INTERVAL,
        ipAddress: request.ip,
        userAgent: request.headers['user-agent'] ?? null,
      });

      const verificationUri = buildRealmUrl(realm, DEVICE_VERIFICATION_PATH);
      return reply.send({
        device_code: started.deviceCode,
        user_code: started.userCode,
        verification_uri: verificationUri,
        verification_uri_complete: `${verificationUri}?${new URLSearchParams({
          user_code: started.userCode,
        })}`,
        expires_in: env.DEVICE_CODE_LIFETIME,
        interval: env.DEVICE_CODE_INTERVAL,
      });
    }
  );
}
