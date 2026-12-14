import type { FastifyError, FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { redactLoggedUrl } from '../../config/logger';
import { projectValidationDetails } from '../plugins/error-handler';
import { authorizeQuerySchema } from '../schemas/oauth';
import { checkAuthorizationClient } from './authorization-request';
import {
  type AuthorizationRefusalReason,
  ceremonyErrorPageOf,
  refusalReasonOf,
  sendToCeremonyErrorPage,
} from './ceremony-error-page';
import type { RealmRow } from './request-realm';

/**
 * THE AUTHORIZATION ENDPOINT'S EDGE REFUSALS (#1374; ADR-019 Decision 7,
 * ADR-020 §3).
 *
 * Fastify answers two refusals of `/oauth/authorize` before the route's
 * handler runs, through the error handler: a request the route's schema
 * refuses, and one over the endpoint's rate limit. A browser that follows
 * such a link gets the RFC 6749 body in JSON. When the realm names its
 * ceremony app's error page (`ceremonyApp.errorPage`), the endpoint's own
 * error handler, {@link authorizeErrorHandler}, sends the browser there
 * instead, as the route does for a client or redirect URI it refuses (#708):
 *
 * - a request over the rate limit: `too_many_requests`. The limit counts the
 *   address before anything is read, so nothing about the request is known,
 *   and nothing can go back to the client.
 * - a request the schema refuses whose `client_id` or `redirect_uri` the
 *   schema does not take (missing, repeated, malformed, over its bound):
 *   `authorization_refused` with `reason=request`. Without both there is no
 *   redirect URI the answer may go back to (RFC 6749 §4.1.2.1).
 * - a request the schema refuses for another parameter: the route's own
 *   checks of the client and the redirect URI decide
 *   ({@link checkAuthorizationClient}). One they refuse is sent as the route
 *   sends it, `authorization_refused` with its `reason`. One they pass is a
 *   refusal that could go back to the client, so it does not leave for the
 *   page: it keeps the answer it had.
 *
 * Every other error, and every error of a realm that names no error page,
 * goes on to the server's error handler (`plugins/error-handler.ts`), which
 * answers it as before. That handler is on the path of every OAuth endpoint
 * and is not changed: this one is the authorization endpoint's own, set on
 * its two routes alone, so the token, revocation and introspection endpoints
 * never reach it.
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
  return (error as { statusCode?: unknown }).statusCode === 429 ? 'rate_limited' : undefined;
}

/**
 * The parameters of the request as the browser sent them, before the schema:
 * the form of a POST, the query of a GET, as the route reads them.
 */
function sentParameters(request: FastifyRequest): Record<string, unknown> {
  const sent = request.method === 'POST' ? request.body : request.query;
  return typeof sent === 'object' && sent !== null ? (sent as Record<string, unknown>) : {};
}

/**
 * What the error page says of a request the schema refused, or `undefined`
 * when the refusal could go back to the client and keeps its answer. Only
 * `client_id` and `redirect_uri` are read, each through its own member of the
 * route's schema, so a value the schema does not take is never looked up.
 */
async function schemaRefusalReason(
  fastify: FastifyInstance,
  request: FastifyRequest
): Promise<AuthorizationRefusalReason | undefined> {
  const sent = sentParameters(request);
  const clientId = authorizeQuerySchema.shape.client_id.safeParse(sent['client_id']);
  const redirectUri = authorizeQuerySchema.shape.redirect_uri.safeParse(sent['redirect_uri']);
  if (!clientId.success || !redirectUri.success) return 'request';
  try {
    await checkAuthorizationClient(fastify, request, {
      client_id: clientId.data,
      redirect_uri: redirectUri.data,
    });
  } catch (refusal) {
    const reason = refusalReasonOf(refusal);
    // A check that failed rather than refused (a client metadata document
    // that cannot be fetched now, a store that did not answer) decides
    // nothing: the request keeps the answer the schema gave it.
    if (reason === undefined) {
      request.log.warn(
        { err: refusal, url: redactLoggedUrl(request.url) },
        'The client check of an authorization request the schema refused failed'
      );
    }
    return reason;
  }
  return undefined;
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
 * The authorization endpoint's error handler (#1374): an edge refusal goes
 * to the realm's error page when the realm names one and the refusal cannot
 * go back to the client; anything else is thrown on to the server's error
 * handler, which Fastify runs next. Set on the endpoint's GET and POST
 * routes.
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
    if (edge === undefined || request.realm === null || request.realm === undefined) throw error;
    const page = errorPageOf(fastify, request, request.realm);
    if (page === null) throw error;

    if (edge === 'rate_limited') {
      logEdgeRefusal(request, error, edge);
      // RFC 9110 §10.2.3: with a 3xx, `Retry-After` asks the browser to wait
      // before it follows the redirect; the page can be shown now, and it
      // says to try again later.
      reply.removeHeader('retry-after');
      return sendToCeremonyErrorPage(request, reply, page, 'too_many_requests');
    }

    const reason = await schemaRefusalReason(fastify, request);
    if (reason === undefined) throw error;
    logEdgeRefusal(request, error, edge);
    return sendToCeremonyErrorPage(request, reply, page, 'authorization_refused', { reason });
  };
}

/**
 * The log line of a refusal the error page shows, in place of the one the
 * server's error handler writes for the error it answers: the page shows
 * the request's `trace_id`, and an operator who looks it up finds why. A
 * schema failure is logged as the fields it names, as that handler logs it.
 */
function logEdgeRefusal(
  request: FastifyRequest,
  error: FastifyError | Error,
  edge: EdgeRefusal
): void {
  request.log.warn(
    {
      refusal: edge,
      ...(isValidationError(error)
        ? { details: projectValidationDetails(error.validation) }
        : { err: error }),
      url: redactLoggedUrl(request.url),
      method: request.method,
      statusCode: 303,
    },
    'Authorization request sent to the error page'
  );
}
