import type { BrowserSession } from '@qauth-labs/fastify-plugin-sessions';
import type { FastifyInstance } from 'fastify';
import { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { sendDeprecationHeaders } from '../../api-conventions/deprecation';
import { resolveBrowserSession } from '../../helpers/browser-session';
import { listConsentsForUser } from '../../helpers/consent-management';
import { generateCsrfToken } from '../../helpers/session-cookie';
import { readSessionSideRecord, writeSessionSideRecord } from '../../helpers/session-side-record';
import { SignInRequiredError } from '../../helpers/sign-in-required';

/**
 * `GET /consents` (issue #150): the signed-in browser's consents, and the
 * per-session CSRF token of the cookie-authenticated JSON API.
 *
 * DEPRECATED since #524. The account console lists and revokes a person's
 * connected apps through the account API's `/account/v1-rc.1/consents`
 * (#691), and the revocation that stood here, `DELETE /consents/:id`, is
 * gone with it. This read stays for one caller alone: `POST /auth/link/wallet`
 * (`routes/auth/link-wallet.ts`) checks the `apiCsrfToken` only this route
 * mints. It goes once wallet linking has another source for that token.
 * Every response carries the `Deprecation` header (RFC 9745).
 *
 * It requires a valid `__Host-qauth_session` cookie. Errors are problem
 * documents, as on every route that is not an OAuth protocol endpoint
 * (ADR-019 Decision 7, #513). A request without a valid session is a 401
 * `unauthorized` ({@link SignInRequiredError}), with no `WWW-Authenticate`
 * challenge: the credential is a cookie, not a token.
 *
 * The token is long-lived (per session): the caller echoes it in the
 * `X-CSRF-Token` header of a state-changing request. The custom header
 * forces a CORS preflight, which the server never answers for a `browser`
 * route (#930).
 */

const consentRowSchema = z.object({
  id: z.string(),
  clientId: z.string(),
  clientName: z.string(),
  scopes: z.array(z.string()),
  grantedAt: z.number(),
});

const listResponseSchema = z.object({
  consents: z.array(consentRowSchema),
  /** Per-session CSRF token the caller echoes back as `X-CSRF-Token`. */
  csrfToken: z.string(),
});

/** What a request without a valid browser session is told. */
const SIGN_IN_TO_SEE_CONSENTS = 'Sign in to see your consents.';

/**
 * Ensure the session's side record carries an `apiCsrfToken`; mint + persist
 * one if absent. The token is long-lived (per session) so concurrent /
 * multi-tab usage works. Returns the token to embed in a response.
 */
async function ensureApiCsrfToken(
  fastify: FastifyInstance,
  session: BrowserSession
): Promise<string> {
  const { apiCsrfToken } = await readSessionSideRecord(fastify, session);
  if (apiCsrfToken) return apiCsrfToken;
  const token = generateCsrfToken();
  // The side record expires with the session, never extending it.
  await writeSessionSideRecord(fastify, session, { apiCsrfToken: token });
  return token;
}

export default async function (fastify: FastifyInstance) {
  // Deprecated since #524: every response says so (RFC 9745).
  sendDeprecationHeaders(fastify);

  // Paths are relative to this module's directory. The route manifest
  // (`route-manifest.ts`) registers it under its directory's name, so the
  // `consents/` directory already contributes the `/consents` prefix — the same way
  // `routes/oauth/authorize.ts` declares `/authorize` and is served at
  // `/oauth/authorize`. Declaring `/consents` here would publish
  // `/consents/consents`.
  fastify.withTypeProvider<ZodTypeProvider>().get(
    '/',
    {
      schema: {
        description:
          "List the active OAuth consents of the signed-in browser session's user, with the per-session CSRF token `POST /auth/link/wallet` takes in its `X-CSRF-Token` header. Deprecated: the account API's `GET /account/v1-rc.1/consents` lists a person's connected apps, and `DELETE /account/v1-rc.1/consents/{consentId}` revokes one. This read stays until wallet linking has another source for the token.",
        tags: ['Consents'],
        'x-qauth-stability': 'stable',
        deprecated: true,
        'x-qauth-errors': [401],
        response: { 200: listResponseSchema },
      },
      config: { surface: 'browser' },
    },
    async (request, reply) => {
      const session = await resolveBrowserSession(fastify, request, reply);
      if (!session) throw new SignInRequiredError(SIGN_IN_TO_SEE_CONSENTS);

      const csrfToken = await ensureApiCsrfToken(fastify, session);
      const consents = await listConsentsForUser(fastify, session.realmId, session.userId);
      return reply.send({ consents, csrfToken });
    }
  );
}
