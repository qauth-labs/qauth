import type {
  FastifyError,
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
} from 'fastify';

import { redactLoggedUrl } from '../../config/logger';
import {
  oauthErrorBody,
  projectValidationDetails,
} from '../plugins/error-handler';
import { authorizeQuerySchema } from '../schemas/oauth';
import { sendAuthorizationError } from './authorization-error';
import {
  type AuthorizationClientTarget,
  checkAuthorizationClient,
} from './authorization-request';
import {
  type AuthorizationRefusalReason,
  ceremonyErrorPageOf,
  refusalReasonOf,
  sendToCeremonyErrorPage,
} from './ceremony-error-page';
import type { RealmRow } from './request-realm';
import { emitUserEvent } from './user-events';

/**
 * THE AUTHORIZATION ENDPOINT'S EDGE REFUSALS (#1374, #1402; ADR-019
 * Decision 7, ADR-020 §3).
 *
 * Fastify refuses two kinds of request to `/oauth/authorize` before the
 * route's handler runs, through the error handler: one the route's schema
 * does not take, and one over the endpoint's rate limit. The endpoint's own
 * error handler, {@link authorizeErrorHandler}, answers them.
 *
 * A REQUEST THE SCHEMA REFUSES is answered in the order OAuth 2.1 gives
 * (draft-ietf-oauth-v2-1@17 §4.1.2.1): the client, then its redirect URI,
 * then the rest of the request.
 *
 * - `client_id` or `redirect_uri` is what the schema does not take (missing,
 *   repeated, malformed, over its bound): there is no redirect URI the answer
 *   may go back to. The browser goes to the realm's error page
 *   (`ceremonyApp.errorPage`) as `authorization_refused` with
 *   `reason=request`, when the realm names one.
 * - the schema takes both: the route's own checks of the two decide
 *   ({@link checkAuthorizationClient}). A client or a redirect URI they
 *   refuse is never redirected to; it goes to the error page as the route
 *   sends it (#708), with its `reason`.
 * - they pass: the error goes back to the client (#1402), as every other
 *   refusal of the endpoint does ({@link sendAuthorizationError}):
 *   `invalid_request` with a description, `state` and `iss`, by a `302` to a
 *   client an operator provisioned and shown on the issuer for any other
 *   (RFC 9700 §4.11.2). In every realm, with an error page or without.
 *
 * The strict schema stays the route's one schema, the one the OpenAPI
 * document publishes and the handler can rely on. The checks above read
 * `client_id`, `redirect_uri` and `state` out of a refused request one by
 * one, each through its own member of that schema.
 *
 * A REQUEST OVER THE RATE LIMIT never goes back to the client, a valid one
 * included: the limit counts the address before anything is read, and finding
 * the client would cost a lookup for each request it is there to turn away.
 * It goes to the error page as `too_many_requests`, when the realm names one.
 *
 * Every other error, and every refusal above that has no page to go to, is
 * thrown on to the server's error handler (`plugins/error-handler.ts`), which
 * answers the RFC 6749 body. That handler is on the path of every OAuth
 * endpoint and is not changed: this one is set on the authorization
 * endpoint's two routes alone, so the token, revocation and introspection
 * endpoints never reach it.
 */

/** Which edge refusal an error is, if it is one. */
type EdgeRefusal = 'schema' | 'rate_limited';

/** Whether `error` is a schema validation failure Fastify raised. */
function isValidationError(error: FastifyError | Error): error is FastifyError {
  return 'validation' in error && Boolean(error.validation);
}

/**
 * The edge refusal `error` is: a schema failure, or a `429`, which on this
 * endpoint only its rate limit answers.
 */
function edgeRefusalOf(error: FastifyError | Error): EdgeRefusal | undefined {
  if (isValidationError(error)) return 'schema';
  return (error as { statusCode?: unknown }).statusCode === 429
    ? 'rate_limited'
    : undefined;
}

/**
 * The parameters of the request as the browser sent them, before the schema:
 * the form of a POST, the query of a GET, as the route reads them.
 */
function sentParameters(request: FastifyRequest): Record<string, unknown> {
  const sent = request.method === 'POST' ? request.body : request.query;
  return typeof sent === 'object' && sent !== null
    ? (sent as Record<string, unknown>)
    : {};
}

/** Where the answer to a request the schema refused may go. */
type SchemaRefusal =
  /** Back to the client: the client and its redirect URI check out. */
  | {
      readonly to: 'client';
      readonly target: AuthorizationClientTarget;
      readonly redirectUri: string;
      readonly state: string | undefined;
    }
  /** Never to the client; the realm's error page says it with `reason`. */
  | { readonly to: 'error_page'; readonly reason: AuthorizationRefusalReason }
  /** Nowhere: the check could not run now, so it decided nothing. */
  | { readonly to: 'nowhere' };

/**
 * Check the client and the redirect URI of a request the schema refused, and
 * say where its answer may go. `client_id`, `redirect_uri` and `state` alone
 * are read, each through its own member of the route's schema, so a value the
 * schema does not take is never looked up, nor sent back.
 *
 * An error that goes back to the client is recorded as `authorization.failed`
 * here, as the route records each refusal it redirects.
 */
async function checkSchemaRefusal(
  fastify: FastifyInstance,
  request: FastifyRequest
): Promise<SchemaRefusal> {
  const sent = sentParameters(request);
  const clientId = authorizeQuerySchema.shape.client_id.safeParse(
    sent['client_id']
  );
  const redirectUri = authorizeQuerySchema.shape.redirect_uri.safeParse(
    sent['redirect_uri']
  );
  if (!clientId.success || !redirectUri.success)
    return { to: 'error_page', reason: 'request' };
  try {
    const target = await checkAuthorizationClient(fastify, request, {
      client_id: clientId.data,
      redirect_uri: redirectUri.data,
    });
    await emitUserEvent(
      request,
      'urn:qauth:event:authorization.failed:v1-rc.0',
      { error: 'invalid_request', reason: 'request_malformed' },
      target.clientEvent
    );
    return {
      to: 'client',
      target,
      redirectUri: redirectUri.data,
      // A `state` the schema does not take is left out: it came more than
      // once, so there is no one value to send back, or it is longer than any
      // the server carries. The description names the parameter.
      state: authorizeQuerySchema.shape.state.safeParse(sent['state']).data,
    };
  } catch (refusal) {
    const reason = refusalReasonOf(refusal);
    if (reason !== undefined) return { to: 'error_page', reason };
    // A check that failed rather than refused (a client metadata document
    // that cannot be fetched now, a store that did not answer) decides
    // nothing: the request keeps the answer the schema gave it.
    request.log.warn(
      { err: refusal, url: redactLoggedUrl(request.url) },
      'The client check of an authorization request the schema refused failed'
    );
    return { to: 'nowhere' };
  }
}

/**
 * The realm's error page, or `null` when it names none or its policies cannot
 * be read. A refusal answered before the route is still a refusal when the
 * page cannot be found: it keeps the answer it had, never a `500` in its
 * place.
 */
function errorPageOf(
  fastify: FastifyInstance,
  request: FastifyRequest,
  realm: RealmRow
): string | null {
  try {
    return ceremonyErrorPageOf(fastify, realm);
  } catch (lookup) {
    request.log.warn(
      { err: lookup, url: redactLoggedUrl(request.url) },
      "The realm's error page could not be read for an authorization request refused before the route"
    );
    return null;
  }
}

/**
 * The authorization endpoint's error handler (#1374, #1402): an edge refusal
 * goes back to the client when its client and redirect URI check out, or to
 * the realm's error page when it cannot and the realm names one; anything
 * else is thrown on to the server's error handler, which Fastify runs next.
 * Set on the endpoint's GET and POST routes.
 */
export function authorizeErrorHandler(fastify: FastifyInstance) {
  return async function sendEdgeRefusal(
    error: FastifyError | Error,
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<FastifyReply> {
    const edge = edgeRefusalOf(error);
    // A request the realm resolver refused carries no realm, and is no
    // refusal of this endpoint.
    if (
      edge === undefined ||
      request.realm === null ||
      request.realm === undefined
    )
      throw error;

    if (edge === 'rate_limited') {
      const page = errorPageOf(fastify, request, request.realm);
      if (page === null) throw error;
      // RFC 9110 §10.2.3: with a 3xx, `Retry-After` asks the browser to wait
      // before it follows the redirect; the page can be shown now, and it
      // says to try again later.
      reply.removeHeader('retry-after');
      sendToCeremonyErrorPage(request, reply, page, 'too_many_requests');
      return logged(
        request,
        reply,
        error,
        edge,
        'Authorization request sent to the error page'
      );
    }

    const refusal = await checkSchemaRefusal(fastify, request);
    if (refusal.to === 'client') {
      const { target, redirectUri, state } = refusal;
      sendAuthorizationError(reply, target.client, redirectUri, {
        // What the server's error handler would answer in the body: its code,
        // and its description of the fields, in the characters
        // draft-ietf-oauth-v2-1@17 §4.1.2.1 allows.
        ...oauthErrorBody(error, 400),
        state,
        iss: target.iss,
      });
      return logged(
        request,
        reply,
        error,
        edge,
        'Authorization request refused to its client'
      );
    }
    if (refusal.to === 'error_page') {
      const page = errorPageOf(fastify, request, request.realm);
      if (page !== null) {
        const { reason } = refusal;
        sendToCeremonyErrorPage(request, reply, page, 'authorization_refused', {
          reason,
        });
        return logged(
          request,
          reply,
          error,
          edge,
          'Authorization request sent to the error page'
        );
      }
    }
    throw error;
  };
}

/**
 * Log an edge refusal this handler answered, with the status it sent, and
 * return the reply. The line stands in place of the one the server's error
 * handler writes for the error it answers: the error page shows the request's
 * `trace_id`, and an operator who looks it up finds why. A schema failure is
 * logged as the fields it names, as that handler logs it.
 */
function logged(
  request: FastifyRequest,
  reply: FastifyReply,
  error: FastifyError | Error,
  edge: EdgeRefusal,
  message: string
): FastifyReply {
  request.log.warn(
    {
      refusal: edge,
      ...(isValidationError(error)
        ? { details: projectValidationDetails(error.validation) }
        : { err: error }),
      url: redactLoggedUrl(request.url),
      method: request.method,
      statusCode: reply.statusCode,
    },
    message
  );
  return reply;
}
