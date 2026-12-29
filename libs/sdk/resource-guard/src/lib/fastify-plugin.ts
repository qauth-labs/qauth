/**
 * Fastify adapter for `resource-guard`.
 *
 * Registering this plugin:
 *
 * 1. serves the RFC 9728 Protected Resource Metadata document at the
 *    resource's well-known path (and, for a path-bearing resource, also at the
 *    bare `/.well-known/oauth-protected-resource` for discovery convenience);
 * 2. decorates the instance with `resourceGuard` (the core), a `requireBearer`
 *    preHandler, and a `requireScopes(...)` preHandler factory for step-up;
 * 3. converts `ResourceGuardError`s thrown anywhere in the encapsulation context
 *    into RFC 6750 §3.1 responses with the correct `WWW-Authenticate` header;
 * 4. with `securityEventsPath`, serves the endpoint QAuth's Shared Signals
 *    Framework transmitter pushes security events to (RFC 8935), where a
 *    key-retirement event denies the retired key at once (#668).
 *
 * Because the guard is exposed to parent/sibling contexts, the plugin is
 * wrapped with `fastify-plugin`.
 */

import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyReply,
  FastifyRequest,
  preHandlerHookHandler,
} from 'fastify';
import fp from 'fastify-plugin';

import type {
  AuthenticateRequest,
  ResourceGuardConfig,
  ValidatedToken,
} from '../types.js';
import { ResourceGuard } from './core.js';
import {
  DpopProofError,
  InsufficientScopeError,
  MissingTokenError,
  ResourceGuardConfigError,
  ResourceGuardError,
} from './errors.js';
import { PRM_WELL_KNOWN_PREFIX } from './metadata.js';
import { PQC_SIGNATURE_FIELD } from './pqc-signature-field.js';
import {
  SECEVENT_MEDIA_TYPE,
  SECURITY_EVENT_MAX_BYTES,
} from './security-events.js';

declare module 'fastify' {
  interface FastifyInstance {
    /** The framework-agnostic guard core. */
    resourceGuard: ResourceGuard;
    /**
     * preHandler that requires a valid, audience-bound bearer carrying the
     * guard's default `requiredScopes`. On success, `request.tokenClaims` is
     * populated. Use as a route `preHandler`. A request without a bearer gets
     * a 401 naming the guard's `scopesSupported`.
     */
    requireBearer: preHandlerHookHandler;
    /**
     * Build a preHandler that additionally requires the given scopes — the
     * step-up surface for privileged operations (MCP 2026-07-28 incremental
     * consent). Failures emit a 403 `insufficient_scope` challenge.
     */
    requireScopes: (...scopes: string[]) => preHandlerHookHandler;
  }

  interface FastifyRequest {
    /** Claims of the validated bearer, set by `requireBearer`/`requireScopes`. */
    tokenClaims?: ValidatedToken;
  }
}

/**
 * Configuration for the Fastify plugin. Extends the core config with route
 * options.
 */
export interface ResourceGuardPluginOptions extends ResourceGuardConfig {
  /**
   * `Cache-Control` for the PRM document. RFC 9728 documents are highly
   * cacheable. Defaults to `public, max-age=3600`.
   */
  metadataCacheControl?: string;
  /**
   * Serve `POST <securityEventsPath>`, the endpoint to give QAuth as the
   * stream's `endpoint_url` (push delivery, RFC 8935). It reads
   * `application/secevent+jwt` bodies and answers through
   * `ResourceGuard.handleSecurityEventPush`: 202 when a SET is accepted, 400
   * with an RFC 8935 error object or 503 when it is refused. Needs
   * `securityEvents`; off unless set.
   *
   * @example '/ssf/events'
   */
  securityEventsPath?: string;
}

const PLUGIN_NAME = '@qauth-labs/resource-guard';

/**
 * What the guard reads of the request besides its `Authorization` field: the
 * `PQC-Signature` field, read in `jwt` mode for a hybrid access token
 * (ADR-022 §3, §4), and the `DPoP` field, the method and the request target,
 * read for a token under the `DPoP` scheme (#667). `request.url` is the target
 * as the request line gave it, which the guard joins to the resource's own
 * origin for the proof's `htu`.
 */
function requestFieldsOf(request: FastifyRequest): AuthenticateRequest {
  return {
    pqcSignature: request.headers[PQC_SIGNATURE_FIELD],
    dpop: request.headers['dpop'],
    method: request.method,
    url: request.url,
  };
}

/**
 * Which guard validated `request.tokenClaims`. `requireScopes` may reuse
 * claims only when its OWN guard checked them: claims a different guard
 * validated (e.g. a parent scope's `requireBearer` hook) carry that
 * resource's audience, not this one's.
 */
const claimsValidatedBy = new WeakMap<FastifyRequest, ResourceGuard>();

/**
 * Send the RFC 6750 §3.1 response for a guard error, including the
 * `WWW-Authenticate` challenge with the `resource_metadata` pointer.
 */
function sendChallenge(
  guard: ResourceGuard,
  reply: FastifyReply,
  error: ResourceGuardError
): FastifyReply {
  const body: Record<string, unknown> = {
    error: error.bearerError ?? 'invalid_request',
  };
  if (error instanceof InsufficientScopeError) {
    body['error_description'] = error.message;
    body['scope'] = error.requiredScopes.join(' ');
  } else if (error.bearerError === 'invalid_token' && 'reason' in error) {
    body['error_description'] = (error as { reason: string }).reason;
  } else if (error instanceof DpopProofError) {
    // Its fixed message, never which check failed (#667).
    body['error_description'] = error.message;
  }
  // RFC 9449 §9: the nonce the client's next proof must carry.
  if (error instanceof DpopProofError && error.nonce !== undefined) {
    reply.header('DPoP-Nonce', error.nonce);
  }
  return reply
    .code(error.statusCode)
    .header('WWW-Authenticate', guard.challengeHeader(error))
    .send(error instanceof MissingTokenError ? {} : body);
}

const plugin: FastifyPluginAsync<ResourceGuardPluginOptions> = async (
  fastify: FastifyInstance,
  options: ResourceGuardPluginOptions
) => {
  // The guard reports what an operator must know (a `pqc: 'accept'`
  // downgrade, a setup that refuses every token) through the host's logger.
  const guard = new ResourceGuard({
    ...options,
    logger: options.logger ?? {
      warn: (message) => fastify.log.warn(message),
      error: (message) => fastify.log.error(message),
    },
  });
  const cacheControl = options.metadataCacheControl ?? 'public, max-age=3600';

  // --- Guard preHandlers ----------------------------------------------------
  // The preHandlers reply with the Bearer challenge directly (returning the
  // reply halts the lifecycle) rather than throwing, so the plugin is fully
  // self-contained and never has to take over the host app's error handler.
  // `ResourceGuardError`s that still escape into the host's error path (e.g. thrown
  // deep inside a route handler) can be mapped with the exported
  // `sendBearerChallenge` helper.
  const requireBearer: preHandlerHookHandler = async (request, reply) => {
    // A token THIS guard already validated in this request is not checked
    // again, as in `requireScopes`: its DPoP proof is single-use, so a second
    // check would refuse it as replayed.
    if (request.tokenClaims && claimsValidatedBy.get(request) === guard) {
      return;
    }
    try {
      request.tokenClaims = await guard.authenticate(
        request.headers.authorization,
        [],
        requestFieldsOf(request)
      );
      claimsValidatedBy.set(request, guard);
    } catch (error) {
      if (error instanceof ResourceGuardError) {
        return sendChallenge(guard, reply, error);
      }
      throw error;
    }
  };

  const requireScopes = (...scopes: string[]): preHandlerHookHandler => {
    return async (request, reply) => {
      try {
        // Re-use claims an earlier preHandler of THIS guard validated, so we do
        // not verify the token twice in one request. Claims another guard
        // validated were checked against another resource's audience.
        if (request.tokenClaims && claimsValidatedBy.get(request) === guard) {
          guard.assertScopes(request.tokenClaims, scopes);
          return;
        }
        request.tokenClaims = await guard.authenticate(
          request.headers.authorization,
          scopes,
          requestFieldsOf(request)
        );
        claimsValidatedBy.set(request, guard);
      } catch (error) {
        if (error instanceof ResourceGuardError) {
          return sendChallenge(guard, reply, error);
        }
        throw error;
      }
    };
  };

  // --- Convenience decorators -----------------------------------------------
  // The plugin is wrapped with `fastify-plugin` (no encapsulation) so these
  // are visible to the scope that registers it and its routes — the documented
  // single-guard ergonomics (`app.requireBearer`, `app.requireScopes(...)`).
  //
  // The decorator names are shared, so a scope carries exactly one guard. A
  // host that protects several resources registers each guard in its own
  // encapsulated child scope, where these decorators shadow a guard inherited
  // from an ancestor. That is why this asks for an OWN property: `hasDecorator`
  // also answers true for an inherited decorator.
  //
  // A second guard on the same scope could never be reached through the
  // decorators, and its routes would look guarded while checking the first
  // resource's audience and scopes. Refuse it at boot rather than warn.
  if (Object.hasOwn(fastify, 'resourceGuard')) {
    throw new ResourceGuardConfigError(
      `another guard (resource=${fastify.resourceGuard.resource}) is already registered on this ` +
        `scope, and \`resourceGuard\`/\`requireBearer\`/\`requireScopes\` can reference only one. ` +
        `Register the guard for resource=${guard.resource}, and the routes it protects, in an ` +
        `encapsulated child scope of their own.`
    );
  }
  fastify.decorate('resourceGuard', guard);
  fastify.decorate('requireBearer', requireBearer);
  fastify.decorate('requireScopes', requireScopes);

  // --- RFC 9728 Protected Resource Metadata ---------------------------------
  const metadataHandler = async (
    _request: FastifyRequest,
    reply: FastifyReply
  ) => {
    reply
      .header('Cache-Control', cacheControl)
      .header('Content-Type', 'application/json; charset=utf-8');
    return reply.send(guard.getProtectedResourceMetadata());
  };

  // The per-resource document path is unique per resource (the resource's own
  // path is nested under the well-known prefix), so this never collides.
  const metadataPath = guard.getMetadataPath();
  fastify.get(metadataPath, metadataHandler);

  // For a path-bearing resource the canonical document lives at a nested
  // well-known path; also expose the bare prefix so a client that probes the
  // origin root can still discover an AS. The bare prefix is a single, shared
  // path: claim it at most once across all guards, otherwise a second
  // path-bearing guard would crash boot with FST_ERR_DUPLICATED_ROUTE. Ask the
  // router, which every scope shares — sibling scopes cannot see each other.
  if (metadataPath !== PRM_WELL_KNOWN_PREFIX) {
    if (
      !fastify.hasRoute({
        method: 'GET',
        url: `${fastify.prefix}${PRM_WELL_KNOWN_PREFIX}`,
      })
    ) {
      fastify.get(PRM_WELL_KNOWN_PREFIX, metadataHandler);
    } else {
      fastify.log.debug(
        'resource-guard: bare %s already served by an earlier guard; not re-registering for resource=%s',
        PRM_WELL_KNOWN_PREFIX,
        guard.resource
      );
    }
  }

  // --- Security events (RFC 8935 push, #668) ---------------------------------
  if (options.securityEventsPath !== undefined) {
    if (!guard.acceptsSecurityEvents) {
      throw new ResourceGuardConfigError(
        '`securityEventsPath` serves security events, so it needs `securityEvents`'
      );
    }
    const path = options.securityEventsPath;
    // An encapsulated child scope, so the `application/secevent+jwt` parser
    // reaches this route alone and never the host's own routes.
    await fastify.register(async (events) => {
      events.addContentTypeParser(
        SECEVENT_MEDIA_TYPE,
        { parseAs: 'string', bodyLimit: SECURITY_EVENT_MAX_BYTES },
        (_request, body, done) => done(null, body)
      );
      events.post(
        path,
        { bodyLimit: SECURITY_EVENT_MAX_BYTES },
        async (request, reply) => {
          const answer = await guard.handleSecurityEventPush({
            body: request.body,
            contentType: request.headers['content-type'],
            authorization: request.headers.authorization,
          });
          reply.code(answer.statusCode).header('Cache-Control', 'no-store');
          if (answer.body === undefined) {
            return reply.send();
          }
          return reply.type('application/json').send(answer.body);
        }
      );
    });
  }

  fastify.log.debug(
    'resource-guard plugin registered (resource=%s)',
    guard.resource
  );
};

/**
 * Reply to `reply` with the RFC 6750 §3.1 Bearer challenge for `error`, using
 * `guard`'s `resource_metadata` pointer. Exposed so host apps that throw
 * `ResourceGuardError` from their own handlers can wire it into their error handler:
 *
 * @example
 * ```ts
 * fastify.setErrorHandler((err, req, reply) => {
 *   if (err instanceof ResourceGuardError) {
 *     return sendBearerChallenge(fastify.resourceGuard, reply, err);
 *   }
 *   // ...fall through to the app's own handling
 * });
 * ```
 */
export function sendBearerChallenge(
  guard: ResourceGuard,
  reply: FastifyReply,
  error: ResourceGuardError
): FastifyReply {
  return sendChallenge(guard, reply, error);
}

/**
 * `@qauth-labs/resource-guard` Fastify plugin. Wrapped with `fastify-plugin` so the
 * `resourceGuard` decorator and the `requireBearer` / `requireScopes` preHandlers
 * are visible to the parent app and sibling plugins.
 */
export const resourceGuardPlugin = fp(plugin, {
  name: PLUGIN_NAME,
  fastify: '5.x',
});

export default resourceGuardPlugin;
