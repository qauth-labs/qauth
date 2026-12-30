import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../config/env';
import {
  readAuthorizationError,
  sendUntrustedRedirectPage,
} from '../helpers/authorization-error';
import {
  ceremonyErrorPageOf,
  sendToCeremonyErrorPage,
} from '../helpers/ceremony-error-page';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../helpers/realm-rate-limit';
import { requestRealm } from '../helpers/request-realm';
import { sendUpstreamErrorPage } from '../helpers/upstream-pages';

/**
 * GET /interaction/v1-rc.0/authorization-error/{id}: the page an interaction
 * ends on when its authorization request ends in an error and no operator
 * provisioned the client (RFC 9700 §4.11.2). It is the page
 * `/oauth/authorize` answers such an error with; the rules are in
 * `helpers/authorization-error.ts`, which keeps the error for ten minutes.
 *
 * It reads no session and changes nothing, so it can be loaded again. An id
 * that names nothing, or no longer, gets what a provider's callback with no
 * interaction left gets. It has the authorization endpoint's budget, per
 * client address and realm.
 *
 * The path is written out, not taken from `AUTHORIZATION_ERROR_PATH`, so the
 * docs site's endpoint-coverage guard sees it.
 */
export default async function (fastify: FastifyInstance) {
  fastify.withTypeProvider<ZodTypeProvider>().get(
    '/interaction/v1-rc.0/authorization-error/:errorId',
    {
      schema: {
        description:
          'The page an interaction ends on when its authorization request ends in an error and no operator provisioned the client: it shows the error (HTTP 400) and a link that carries the full error response to the redirect URI, as /oauth/authorize does. The server sends the browser here itself; the address works for ten minutes. An unknown or expired one gets the page of a sign-in that is over or, in a realm that names its ceremony app’s error page (its ceremonyApp.errorPage policy), 303 to that page with code=interaction_expired.',
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [429],
        params: z.object({
          // Any value is answered: one that names no error is an expired one.
          errorId: z
            .string()
            .describe('The random id the server gave the error.'),
        }),
      },
      config: {
        surface: 'browser',
        rateLimit: {
          max: (request: FastifyRequest) =>
            resolveRealmRateLimitMax(request.realm, {
              lenientMax: env.AUTHORIZE_RATE_LIMIT_LENIENT,
              strictMax: env.AUTHORIZE_RATE_LIMIT,
            }),
          timeWindow: env.AUTHORIZE_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      reply.header('Referrer-Policy', 'no-referrer');
      const realm = requestRealm(request);
      const shown = await readAuthorizationError(
        fastify,
        realm.id,
        request.params.errorId
      );
      if (shown !== undefined) return sendUntrustedRedirectPage(reply, shown);
      const page = ceremonyErrorPageOf(fastify, realm);
      if (page !== null)
        return sendToCeremonyErrorPage(
          request,
          reply,
          page,
          'interaction_expired'
        );
      return sendUpstreamErrorPage(request, reply);
    }
  );
}
