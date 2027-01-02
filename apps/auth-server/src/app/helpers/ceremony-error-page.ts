import {
  type ErrorPageCode,
  isTraceId,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { buildRealmUrl } from './realm-url';
import { type RealmRow, requestRealm } from './request-realm';

/**
 * THE CEREMONY APP'S ERROR PAGE (#1106; ADR-019 Decisions 5 and 6, ADR-020
 * §3): where the auth server sends the browser for an ending that leaves no
 * interaction for a ceremony page to read, when the realm names one in its
 * `ceremonyApp.errorPage` policy. The contract's `error-page.ts` defines the
 * codes and the query.
 */

/**
 * The path of the realm's error page, or `null` when the realm names none
 * and the auth server keeps its own pages. The policy takes nothing but a
 * path under `/ui/` (`CEREMONY_APP_PAGE_PATTERN`), so the URL built from it
 * is always on the realm's own origin.
 *
 * @throws PolicyValidationError when the realm's stored policies are not a
 *   valid document, as every reader of the policy store
 */
export function ceremonyErrorPageOf(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  realm: RealmRow
): string | null {
  return fastify.policyStore.ofRealm(realm).policies.ceremonyApp.errorPage;
}

/**
 * Why an authorization request was refused before any sign-in began, as the
 * error page's `reason` (#708): the client, or the request's redirect URI.
 */
export type AuthorizationRefusalReason = 'client' | 'request';

/**
 * What an ending adds to the query: a logout's, the facts its own page
 * showed (#1106); an admin enrolment's, whether it stored the passkey (#621);
 * a refused authorization request's, what it was refused for (#708).
 */
export interface ErrorPageFacts {
  /** Whether this browser holds no session of the realm now. */
  readonly signedOut?: boolean;
  /** The host of the app the person would go back to, as text. */
  readonly host?: string;
  /**
   * Which accounts the person chose to sign out of at the confirm step (#708):
   * `all` of the browser's, or `one`, the account it showed, while another
   * stays signed in.
   */
  readonly accounts?: 'all' | 'one';
  /** Whether the admin enrolment stored the account's first passkey. */
  readonly enrolled?: boolean;
  /** For a refused approval (#617): whether the browser held a session of the realm. */
  readonly signedIn?: boolean;
  /** How an approval (#617), a device code entry (#660) or an account ceremony (#709) ended. */
  readonly result?:
    | 'approved'
    | 'denied'
    | 'cancelled'
    | 'expired'
    | 'refused'
    | 'signed_in'
    | 'closed';
  /**
   * What a refused authorization request was refused for (#708), or the approval
   * of a person's own account operation (#1665).
   */
  readonly reason?:
    | AuthorizationRefusalReason
    | 'account_not_verified'
    | 'passkey_required';
  /** With an approval's ending (#1665): the operation is one on the person's own account. */
  readonly operationOf?: 'account';
}

/**
 * The URL of the error page `path` for an ending with `code`, on the
 * request's realm: `code`, the request's id as `trace_id` when it is one a
 * `trace_id` can carry, and the ending's facts. Exported for its unit test.
 */
export function ceremonyErrorPageUrl(
  request: FastifyRequest,
  path: string,
  code: ErrorPageCode,
  facts: ErrorPageFacts = {}
): string {
  const query = new URLSearchParams({ code });
  if (isTraceId(request.id)) query.set('trace_id', request.id);
  if (facts.signedOut !== undefined)
    query.set('signed_out', String(facts.signedOut));
  if (facts.host !== undefined) query.set('host', facts.host);
  if (facts.accounts !== undefined) query.set('accounts', facts.accounts);
  if (facts.enrolled !== undefined)
    query.set('enrolled', String(facts.enrolled));
  if (facts.signedIn !== undefined)
    query.set('signed_in', String(facts.signedIn));
  if (facts.result !== undefined) query.set('result', facts.result);
  if (facts.reason !== undefined) query.set('reason', facts.reason);
  if (facts.operationOf !== undefined)
    query.set('operation_of', facts.operationOf);
  return buildRealmUrl(requestRealm(request), `${path}?${query.toString()}`);
}

/**
 * Answer `303 See Other` to the error page `path` for an ending with `code`,
 * with nothing to cache: the browser shows the ceremony app's page instead of
 * one of the auth server's.
 */
export function sendToCeremonyErrorPage(
  request: FastifyRequest,
  reply: FastifyReply,
  path: string,
  code: ErrorPageCode,
  facts: ErrorPageFacts = {}
): FastifyReply {
  reply.header('Cache-Control', 'no-store');
  return reply.redirect(ceremonyErrorPageUrl(request, path, code, facts), 303);
}

/** Where {@link withRefusalReason} keeps a refusal's reason: no member of the error's own. */
const REFUSAL_REASON = Symbol('authorizationRefusalReason');

/**
 * Mark a refusal of an authorization request that is answered in place and
 * never by redirect (RFC 6749 §4.1.2.1) with what the error page says of it
 * (#708). The error is otherwise unchanged: a caller that does not look for
 * the mark answers it as before.
 */
export function withRefusalReason<E extends object>(
  error: E,
  reason: AuthorizationRefusalReason
): E {
  Object.defineProperty(error, REFUSAL_REASON, { value: reason });
  return error;
}

/** The reason {@link withRefusalReason} marked `error` with, if any. */
export function refusalReasonOf(
  error: unknown
): AuthorizationRefusalReason | undefined {
  if (typeof error !== 'object' || error === null) return undefined;
  const reason: unknown = (error as Record<symbol, unknown>)[REFUSAL_REASON];
  return reason === 'client' || reason === 'request' ? reason : undefined;
}

/**
 * An authorization request refused before any sign-in began, whose answer
 * cannot go back to the client (#708): `303` to the realm's error page with
 * `authorization_refused` and the refusal's `reason`, when the realm names
 * one and the refusal is marked ({@link withRefusalReason}). The page says
 * that the request or the client was refused, and nothing more: no client
 * id, no URI, no error text.
 *
 * @throws the error itself when it is not marked, or the realm names no
 *   error page: the error handler answers it as before (the RFC 6749 body)
 */
export function sendAuthorizationRefusal(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  request: FastifyRequest,
  reply: FastifyReply,
  error: unknown
): FastifyReply {
  const reason = refusalReasonOf(error);
  const page =
    reason === undefined
      ? null
      : ceremonyErrorPageOf(fastify, requestRealm(request));
  if (reason === undefined || page === null) throw error;
  return sendToCeremonyErrorPage(
    request,
    reply,
    page,
    'authorization_refused',
    { reason }
  );
}
