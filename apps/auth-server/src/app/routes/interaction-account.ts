import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../config/env';
import {
  ACCOUNT_RESULTS,
  answerAccountStatus,
} from '../helpers/account-status';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../helpers/realm-rate-limit';

/**
 * GET /interaction/v1-rc.0/account/status (#709): the page an account ceremony
 * with no app to go back to ends on, while the realm names no ceremony error
 * page: the sign-in after a set-up or a mailed reset, a wallet link, or either
 * given up. The rules are in `helpers/account-status.ts`.
 *
 * It reads no session and changes nothing, and has the authorization
 * endpoint's budget, per client address and realm, as the other ends do.
 *
 * The path is written out, not taken from `ACCOUNT_STATUS_PATH`, so the docs
 * site's endpoint-coverage guard sees it; `interaction-account.test.ts` holds
 * the two equal.
 */
export default async function (fastify: FastifyInstance) {
  fastify.withTypeProvider<ZodTypeProvider>().get(
    '/interaction/v1-rc.0/account/status',
    {
      schema: {
        description:
          'The page an account ceremony that no app started ends on when the realm names no ceremony error page: result=signed_in (the browser is signed in), closed (the ceremony’s last page said how it ended), cancelled (nothing was changed) or refused (the link could no longer be used). Any other value reads as closed. A realm that names its ceremony app’s error page (its ceremonyApp.errorPage policy) gets 303 to that page instead, with code=account_finished and result.',
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [429],
        querystring: z.object({
          // Any value is answered: one that is not a result reads as closed.
          result: z
            .string()
            .optional()
            .describe(`How the ceremony ended: ${ACCOUNT_RESULTS.join(', ')}.`),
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
    async (request, reply) =>
      answerAccountStatus(fastify, request, reply, request.query.result)
  );
}
