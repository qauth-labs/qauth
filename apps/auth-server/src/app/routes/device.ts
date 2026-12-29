import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../config/env';
import { accountCeremonies } from '../helpers/account-interaction';
import { createBackgroundTasks } from '../helpers/background-tasks';
import { resolveBrowserSession } from '../helpers/browser-session';
import { normalizeUserCode } from '../helpers/device-authorization';
import {
  answerDeviceStatus,
  DEVICE_RESULTS,
  startDeviceEntry,
} from '../helpers/device-entry';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../helpers/realm-rate-limit';

/**
 * GET /device and GET /device/status (#660; RFC 8628 §3.3, ADR-020 §3): the
 * start and the end of the person's side of the device authorization grant.
 * The rules are in `helpers/device-entry.ts`; the flow graph is
 * `graphs/flows/core/device-grant`.
 *
 * `/device` is the `verification_uri` a device authorization response names.
 * A signed-in browser gets `303` to the ceremony page of a new interaction,
 * at `device_code`, or at `device_confirm` when the `user_code` of
 * `verification_uri_complete` names a pending device authorization; a
 * signed-out browser is sent through the sign-in first, which carries the
 * code. Either way the redirect carries the interaction id alone: the user
 * code moves into the interaction, and no `Referer` leaves the page with it.
 *
 * Browser routes (#486): the start sets the flow cookie, so both answer on
 * the realm's primary host only. Their budget is the authorization
 * endpoint's, per client address and realm, with its environment-aware cap
 * (ADR-008 §5); the code entry has its own limits on top.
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
  const ceremonies = accountCeremonies(fastify, createBackgroundTasks(fastify));
  const app = fastify.withTypeProvider<ZodTypeProvider>();

  app.get(
    '/device/status',
    {
      schema: {
        description:
          'The page a device code entry ends on when the realm names no ceremony error page: result=approved (return to the device, which signs in at its next poll), denied (the device gets access_denied), cancelled (nothing was decided; the code works until it expires), expired (the code expired or was used) or refused (the client may no longer be approved). Any other value reads as expired. A realm that names its ceremony app’s error page (its ceremonyApp.errorPage policy) gets 303 to that page instead, with code=device_finished and result.',
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [429],
        querystring: z.object({
          // Any value is answered: one that is not a result reads as expired.
          result: z
            .string()
            .optional()
            .describe(
              `How the code entry ended: ${DEVICE_RESULTS.join(', ')}.`
            ),
        }),
      },
      config,
    },
    async (request, reply) =>
      answerDeviceStatus(fastify, request, reply, request.query.result)
  );

  app.get(
    '/device',
    {
      schema: {
        description:
          'The verification URI of the device authorization grant (RFC 8628 §3.3): where the person enters the user code a device shows. A signed-in browser gets 303 to the ceremony page of a new interaction at the device_code step; with the user_code of verification_uri_complete, at the device_confirm step when it names a pending device authorization, which is always asked. A signed-out browser gets 303 to the ceremony page of a sign-in that carries the code entry. The redirect carries the interaction id alone, never the user code, and sets the flow cookie.',
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [429],
        // Read in the handler, not refused here: a malformed code is entered
        // as a typed one is, and answered as one that names nothing.
        querystring: z.object({
          user_code: z
            .string()
            .max(64)
            .optional()
            .describe(
              'The user code `verification_uri_complete` carries, as `XXXX-XXXX`.'
            ),
        }),
      },
      attachValidation: true,
      config,
    },
    async (request, reply) => {
      const typed =
        request.validationError === undefined &&
        typeof request.query.user_code === 'string'
          ? request.query.user_code
          : undefined;
      const session = await resolveBrowserSession(fastify, request, reply);
      let location: string;
      if (session === null) {
        // The sign-in first (#660): it carries the code, normalized, and
        // starts the code entry once it finishes.
        const userCode = typed === undefined ? null : normalizeUserCode(typed);
        location = await ceremonies.start(request, reply, {
          device: userCode === null ? {} : { userCode },
        });
      } else {
        location = await startDeviceEntry(fastify, request, reply, {
          session,
          ...(typed === undefined ? {} : { userCode: typed }),
        });
      }
      reply.header('Cache-Control', 'no-store');
      reply.header('Referrer-Policy', 'no-referrer');
      return reply.redirect(location, 303);
    }
  );
}
