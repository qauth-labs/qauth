import { randomBytes } from 'node:crypto';

import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';

import { redirectHost } from './consent';
import { html, render, safe, safeUrl } from './html';
import {
  type AuthorizationResponseParams,
  buildRedirectUrl,
} from './oauth-redirect';
import { buildRealmUrl } from './realm-url';
import { requestRealm } from './request-realm';
import { uiStylesheetLink } from './ui-assets';

/** The provisioning-origin field of an `oauth_clients` row. */
export interface ClientOriginLike {
  /**
   * `oauth_clients.provisioned_by_operator`. Optional so a partially shaped
   * object type-checks; anything but a strict `true` reads as NOT
   * operator-provisioned.
   */
  provisionedByOperator?: boolean | null;
}

/** An RFC 6749 §4.1.2.1 error response, with the RFC 9207 `iss`. */
export type AuthorizationErrorParams = Extract<
  AuthorizationResponseParams,
  { error: string }
>;

/**
 * True only for a client an operator provisioned (the system client, the
 * `db:seed-oauth-clients` manifest, the `db:seed` fixture), whose redirect
 * URIs the operator therefore vouches for.
 *
 * A POSITIVE marker (ANT-2026-O8U3P920). The earlier rule keyed on the markers
 * of the self-service paths that were known to be anonymous (open DCR and
 * CIMD) and trusted everything else, which left out the clients a
 * self-registered developer creates through `POST /api/clients`: an account
 * anyone can open, a redirect URI of their choosing, and no marker. Trusting
 * only what an operator wrote covers every self-service path, including ones
 * added later, and it never ages out.
 *
 * Fail-closed: `undefined`, `null` and `false` all read as untrusted. The
 * column is written `true` only by the operator paths; developer, DCR and
 * CIMD writes pin it to `false`, and no request body can reach it.
 */
export function isOperatorProvisionedClient(client: ClientOriginLike): boolean {
  return client.provisionedByOperator === true;
}

/** Why an error is shown on the issuer instead of sent to the client. */
export type ShownErrorReason = 'untrusted_client' | 'signed_in_account';

const SHOWN_ERROR_REASONS: Readonly<Record<ShownErrorReason, string>> = {
  untrusted_client:
    'This application was not set up by the operator of this server, so you are not sent back to it automatically.',
  signed_in_account:
    'The answer depends on the account you are signed in to, so you are not sent back to the application automatically.',
};

function untrustedRedirectPage(
  location: string,
  params: ShownAuthorizationError['params'],
  why: ShownErrorReason
): string {
  const host = redirectHost(location);
  // Only an http(s) target becomes a link: the URI is client-supplied, and
  // registration also accepts RFC 8252 private-use schemes for native apps,
  // and the bare schemes listed in REDIRECT_URI_CUSTOM_SCHEMES (#774).
  const href = safeUrl(location);
  const description = params.error_description
    ? html`: ${params.error_description}`
    : safe('');
  const continueLink = href
    ? html`<p>
        <a href="${href}" rel="noopener noreferrer">Continue to ${host}</a>
      </p>`
    : safe('');
  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>Sign-in not completed</title>
          ${uiStylesheetLink()}
        </head>
        <body>
          <main class="card">
            <h1>Sign-in not completed</h1>
            <p>
              The application's sign-in request ended with the error
              <code>${params.error}</code>${description}.
            </p>
            <p>
              ${SHOWN_ERROR_REASONS[why]} Continue only if you started this
              sign-in and expected to return to <code>${host}</code>.
            </p>
            ${continueLink}
          </main>
        </body>
      </html>`
  );
}

/**
 * Deliver an authorization error response (RFC 6749 §4.1.2.1) that would
 * otherwise leave the issuer before the user has seen any QAuth page.
 *
 * RFC 9700 §4.11.2 ("Authorization Server as Open Redirector"): the AS
 * redirects automatically only to a redirect URI it trusts. For an
 * operator-provisioned client ({@link isOperatorProvisionedClient}) that is
 * the registered URI, and the 302 is unchanged (OpenID Connect requires it,
 * e.g. `login_required` for `prompt=none`). For every other client (open DCR,
 * CIMD, `POST /api/clients`) whoever registered the URI may have done so to
 * bounce visitors off the issuer's origin, so the error is shown on the issuer
 * instead, with the destination host and a link carrying the full error
 * response: the user decides, and a legitimate client still receives the
 * error one click later.
 */
export function sendAuthorizationError(
  reply: FastifyReply,
  client: ClientOriginLike,
  redirectUri: string,
  params: AuthorizationErrorParams
): FastifyReply {
  const location = buildRedirectUrl(redirectUri, params);
  if (isOperatorProvisionedClient(client)) {
    return reply.redirect(location, 302);
  }
  return sendUntrustedRedirectPage(reply, { location, params });
}

/** An error response a person sees on the issuer, and where its link leads. */
export interface ShownAuthorizationError {
  readonly location: string;
  readonly params: Pick<
    AuthorizationErrorParams,
    'error' | 'error_description'
  >;
}

/** Answer with the page that shows an error and links to its destination. */
export function sendUntrustedRedirectPage(
  reply: FastifyReply,
  { location, params }: ShownAuthorizationError,
  why: ShownErrorReason = 'untrusted_client'
): FastifyReply {
  reply.code(400);
  reply.header('Content-Type', 'text/html; charset=utf-8');
  reply.header('Cache-Control', 'no-store');
  return reply.send(untrustedRedirectPage(location, params, why));
}

/** Where the page of an error at the end of an interaction is, before its id. */
export const AUTHORIZATION_ERROR_PATH =
  '/interaction/v1-rc.0/authorization-error';

/** How long the page of an error at the end of an interaction can be opened. */
const AUTHORIZATION_ERROR_TTL_SECONDS = 600;

/** The id of a kept error: 32 random bytes, base64url. */
export const AUTHORIZATION_ERROR_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;

const keptErrorKey = (realmId: string, id: string): string =>
  `authorization-error:${realmId}:${id}`;

const keptErrorSchema = z.strictObject({
  v: z.literal(1),
  location: z.string(),
  error: z.string(),
  error_description: z.string().optional(),
});

/**
 * Where the browser goes with an authorization error response at the end of
 * an interaction, by the rule of {@link sendAuthorizationError}: the redirect
 * URI of an operator-provisioned client, and for any other client a page on
 * the issuer that shows the error. A sign-in the person completed says nothing
 * about the client, and one at an upstream provider may have asked them
 * nothing.
 *
 * An interaction ends with a URL and not with a page, so the error is kept in
 * Redis for ten minutes under a random id and
 * `GET /interaction/v1-rc.0/authorization-error/{id}` shows it.
 */
export async function authorizationErrorLocation(
  fastify: Pick<FastifyInstance, 'redis'>,
  request: FastifyRequest,
  client: ClientOriginLike,
  redirectUri: string,
  params: AuthorizationErrorParams
): Promise<string> {
  const location = buildRedirectUrl(redirectUri, params);
  if (isOperatorProvisionedClient(client)) return location;
  const realm = requestRealm(request);
  const id = randomBytes(32).toString('base64url');
  const kept: z.infer<typeof keptErrorSchema> = {
    v: 1,
    location,
    error: params.error,
    ...(params.error_description === undefined
      ? {}
      : { error_description: params.error_description }),
  };
  await fastify.redis.set(
    keptErrorKey(realm.id, id),
    JSON.stringify(kept),
    'EX',
    AUTHORIZATION_ERROR_TTL_SECONDS
  );
  return buildRealmUrl(realm, `${AUTHORIZATION_ERROR_PATH}/${id}`);
}

/** The error {@link authorizationErrorLocation} kept in the realm under `id`, while it is kept. */
export async function readAuthorizationError(
  fastify: Pick<FastifyInstance, 'redis'>,
  realmId: string,
  id: string
): Promise<ShownAuthorizationError | undefined> {
  if (!AUTHORIZATION_ERROR_ID_PATTERN.test(id)) return undefined;
  const stored = await fastify.redis.get(keptErrorKey(realmId, id));
  if (stored === null) return undefined;
  const { location, error, error_description } = keptErrorSchema.parse(
    JSON.parse(stored)
  );
  return {
    location,
    params: {
      error,
      ...(error_description === undefined ? {} : { error_description }),
    },
  };
}
