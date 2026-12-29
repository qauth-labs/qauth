import { ceremonyPagePath } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../config/env';
import {
  answerApprovalStatus,
  APPROVAL_RESULTS,
  sendApprovalRefused,
  startApprovalPage,
} from '../helpers/approval-page';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../helpers/realm-rate-limit';

/**
 * GET /approvals/{realmId}/{approvalId} and GET /approvals/status (#617;
 * ADR-019 Decision 7): the start and the end of an admin's approval of a
 * security operation. The rules are in `helpers/approval-page.ts`; the flow
 * graph is `graphs/flows/core/approval`.
 *
 * An approval's `approvalUrl` opens the first. A browser that holds a session
 * of the realm, whose account may decide the approval now, gets `303` to the
 * ceremony page of a new interaction at the `approval` step, whose flow
 * cookie this answer sets; every other request gets one answer, whatever the
 * reason, and no interaction. The ids are read in the handler, not refused
 * by the schema, so a malformed one gets the answer an unknown one gets.
 *
 * Browser routes (#486): the start sets the flow cookie, so both answer on
 * the realm's primary host only. Their budget is the authorization
 * endpoint's, per client address and realm, with its environment-aware cap
 * (ADR-008 §5).
 */

export default async function (fastify: FastifyInstance) {
  const config = {
    surface: 'browser' as const,
    rateLimit: {
      max: (request: FastifyRequest) =>
        resolveRealmRateLimitMax(request.realm, {
          lenientMax: env.AUTHORIZE_RATE_LIMIT_LENIENT,
          strictMax: env.AUTHORIZE_RATE_LIMIT,
        }),
      timeWindow: env.AUTHORIZE_RATE_WINDOW * 1000,
      keyGenerator: realmRateLimitKey,
    },
  };
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.get(
    '/approvals/status',
    {
      schema: {
        description:
          'The page an approval ends on when the realm names no ceremony error page: result=approved (the approval was given), denied (it was declined for good), cancelled (nothing was decided; the approval stays pending until it expires) or refused (the approval could not be given). Any other value reads as refused. A realm that names its ceremony app’s error page (its ceremonyApp.errorPage policy) gets 303 to that page instead, with code=approval_finished and result, or code=approval_refused.',
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [429],
        querystring: z.object({
          // Any value is answered: one that is not a result reads as refused.
          result: z
            .string()
            .optional()
            .describe(
              `How the approval ended: ${APPROVAL_RESULTS.join(', ')}.`
            ),
        }),
      },
      config,
    },
    async (request, reply) =>
      answerApprovalStatus(fastify, request, reply, request.query.result)
  );

  app.get(
    '/approvals/:realmId/:approvalId',
    {
      schema: {
        description:
          'The approval page of a security operation (ADR-019 Decision 7): the approvalUrl the admin API answers a filed approval with. A browser that holds a session of the realm, whose account may give or decline the approval now, gets 303 to the ceremony page of a new interaction at the approval step, and its flow cookie. Every other request gets one HTML page (400), and no interaction: no session (the page asks the person to sign in first), a malformed id, an approval that is unknown, of another realm, not this account’s to approve, no longer pending or expired, or a server with no approval factor. A realm that names its ceremony app’s error page (its ceremonyApp.errorPage policy) gets 303 to that page instead, with code=approval_refused and signed_in.',
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 429],
        // Read in the handler, not refused here: a malformed id gets the
        // answer an unknown one gets, not a problem document.
        params: z.object({
          realmId: z.string().max(64),
          approvalId: z.string().max(64),
        }),
      },
      attachValidation: true,
      config,
    },
    async (request, reply) => {
      const params =
        request.validationError === undefined ? request.params : undefined;
      const started = await startApprovalPage(fastify, request, reply, {
        realmId: params?.realmId,
        approvalId: params?.approvalId,
      });
      if (started.kind === 'refused') {
        return sendApprovalRefused(fastify, request, reply, started.signedIn);
      }
      reply.header('Cache-Control', 'no-store');
      reply.header('Referrer-Policy', 'no-referrer');
      return reply.redirect(ceremonyPagePath(started.id), 303);
    }
  );
}
