import { ceremonyPagePath } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../config/env';
import { startAccountApprovalPage } from '../helpers/account-approval-page';
import {
  answerApprovalStatus,
  APPROVAL_RESULTS,
  sendApprovalRefused,
  startApprovalPage,
} from '../helpers/approval-page';
import type { ApprovalPageStart } from '../helpers/approval-step';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../helpers/realm-rate-limit';
import { answerRouteNotFound } from '../helpers/request-bounds';

/**
 * GET /approvals/{realmId}/{approvalId} and GET /approvals/status (#617;
 * ADR-019 Decision 7): the start and the end of an admin's approval of a
 * security operation. The rules are in `helpers/approval-page.ts`; the flow
 * graph is `graphs/flows/core/approval`. While `AUTHORITY_TREE_ENABLED` is on,
 * GET /approvals/account/{approvalId} starts a person's approval of an operation
 * on their own account (#1665, `helpers/account-approval-page.ts`), which ends on
 * the same page.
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

/**
 * `onRequest` of an admin's approval link. While `AUTHORITY_TREE_ENABLED` is off,
 * `/approvals/account/{approvalId}` has no route of its own and matches this one. No
 * realm has the id `account`, so it answers as a path no route serves, as every
 * experimental operation does on a default deployment (ADR-018 §5).
 */
async function hideAccountApprovals(
  request: FastifyRequest,
  reply: FastifyReply
): Promise<FastifyReply | undefined> {
  const { realmId } = request.params as { readonly realmId?: string };
  return realmId === 'account'
    ? answerRouteNotFound(request, reply)
    : undefined;
}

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

  /** The ceremony page of a started approval, or the page that says it was refused. */
  const answerStart = (
    request: FastifyRequest,
    reply: FastifyReply,
    started: ApprovalPageStart
  ) => {
    if (started.kind === 'refused')
      return sendApprovalRefused(
        fastify,
        request,
        reply,
        started.signedIn,
        started.account
      );
    reply.header('Cache-Control', 'no-store');
    reply.header('Referrer-Policy', 'no-referrer');
    return reply.redirect(ceremonyPagePath(started.id), 303);
  };

  app.get(
    '/approvals/status',
    {
      schema: {
        description:
          'The page an approval ends on when the realm names no ceremony error page: result=approved (the approval was given), denied (it was declined for good), cancelled (nothing was decided; the approval stays pending until it expires) or refused (the approval could not be given). Any other value reads as refused. A realm that names its ceremony app’s error page (its ceremonyApp.errorPage policy) gets 303 to that page instead, with code=approval_finished and result, or code=approval_refused. With operation_of=account the page speaks of a change the person asked for on their own account.',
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
          operation_of: z
            .string()
            .optional()
            .describe(
              'account: the approval is of an operation on the person’s own account.'
            ),
          reason: z
            .string()
            .optional()
            .describe(
              'With result=refused and operation_of=account: account_not_verified or passkey_required.'
            ),
        }),
      },
      config,
    },
    async (request, reply) =>
      answerApprovalStatus(fastify, request, reply, request.query)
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
      onRequest: hideAccountApprovals,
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
      return answerStart(request, reply, started);
    }
  );

  if (!env.AUTHORITY_TREE_ENABLED) return;
  app.get(
    '/approvals/account/:approvalId',
    {
      schema: {
        description:
          'The approval page of an operation a person runs on their own account (ADR-019 Decision 7): the approvalUrl the account API answers a filed approval with. A browser that holds a session of the realm, whose account filed the approval, gets 303 to the ceremony page of a new interaction at the approval step, and its flow cookie. Every other request gets one HTML page (400), and no interaction: no session (the page asks the person to sign in first), a malformed id, and an approval that is unknown, another person’s, decided or expired. An account that is not verified, or holds no passkey that can approve, is told so, whatever the id. A realm that names its ceremony app’s error page (its ceremonyApp.errorPage policy) gets 303 to that page instead, with code=approval_refused, operation_of=account, signed_in and, for those two, reason. Served while `AUTHORITY_TREE_ENABLED` is on.',
        tags: ['UI'],
        'x-qauth-stability': 'experimental',
        'x-qauth-errors': [400, 429],
        // Read in the handler, as above: a malformed id gets the answer an
        // unknown one gets.
        params: z.object({ approvalId: z.string().max(64) }),
      },
      attachValidation: true,
      config,
    },
    async (request, reply) =>
      answerStart(
        request,
        reply,
        await startAccountApprovalPage(
          fastify,
          request,
          reply,
          request.validationError === undefined
            ? request.params.approvalId
            : undefined
        )
      )
  );
}
