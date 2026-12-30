import {
  createRedisSendCaps,
  type MailPassFlow,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  ceremonyPagePath,
  stepUrn,
} from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { startAccountSetup } from '../../helpers/account-setup';
import { html, render } from '../../helpers/html';
import { startMailedPassInteraction } from '../../helpers/interaction';
import type { InteractionStep } from '../../helpers/interaction-record';
import { requestRealm } from '../../helpers/request-realm';
import { serverPasswordPorts } from '../../helpers/server-passwords';
import { signInMethodAllowed } from '../../helpers/sign-in-policy';
import { uiStylesheetLink } from '../../helpers/ui-assets';

/**
 * The landing of a mailed pass link and of an account's set-up link:
 * `GET /auth/pass?pass=…` (#637, #1388; ADR-017 Decision 5, ADR-019
 * Decision 7).
 *
 * The send-ceiling and password-disabled notices carry a link with a
 * single-use 256-bit pass, bound to the address it was mailed to and valid
 * 24 hours, which takes one reset or registration start past every
 * per-address send tier. Opening the link starts an interaction of purpose
 * `mailed_pass` in this browser, with a flow cookie of its own, puts the
 * pass's hash in it, and redirects to the ceremony page with the interaction
 * id and nothing else. A reset starts at `password_reset`, a registration at
 * `identifier`.
 *
 * Opening the link never spends the pass: it is only read here, and the
 * start it carries spends it once that start finishes. So a mail gateway's
 * link scanner or a browser prefetch that opens the link spends nothing, and
 * opening it twice starts two interactions that hold the same pass, of which
 * one start can finish with it. The interaction holds the address HMAC the
 * pass is bound to, and mails no other address. The mailed code is still
 * required.
 *
 * A pass the send caps do not hold may be the token of a set-up or reset
 * link an admin mailed or copied (#1322, #1323): it starts an interaction of
 * purpose `account_setup`, at the step that sets the account's first
 * password or passkey, or, for an account that holds a password, at the
 * `new_password` step of a reset, and redirects the same way
 * (`helpers/account-setup.ts`). Opening it spends nothing either: storing
 * the credential or the new password spends it.
 *
 * A pass or token that is malformed, unknown, used, expired or another
 * realm's, a link whose account may no longer be set up or reset through it,
 * and a mailed reset link of an account that holds a passkey or an
 * authenticator app, gets one page, and no interaction. The pass never leaves this answer another
 * way: `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and the
 * request log censors the `pass` query value (`LOG_REDACTED_QUERY_PARAMETERS`).
 *
 * A `browser` route: it sets the flow cookie, so it answers on the realm's
 * primary host only.
 */

/** The first step of the start a pass carries. */
function firstStep(flow: MailPassFlow): InteractionStep {
  return {
    name: stepUrn(flow === 'reset' ? 'password_reset' : 'identifier'),
    params: {},
    alternatives: [],
  };
}

/** The page of a link whose pass opens nothing, whatever the reason. */
function sendInvalidPassPage(reply: FastifyReply): FastifyReply {
  const title = 'This link is no longer valid';
  const page = render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${title} — QAuth</title>
          ${uiStylesheetLink()}
        </head>
        <body>
          <main class="card">
            <h1>${title}</h1>
            <p>
              The link has expired, has already been used, or is incomplete. You
              can still reset your password or create an account from the
              sign-in page.
            </p>
          </main>
        </body>
      </html>`
  );
  reply.header('Content-Type', 'text/html; charset=utf-8');
  reply.header('Cache-Control', 'no-store');
  reply.header('Referrer-Policy', 'no-referrer');
  return reply.code(400).send(page);
}

export default async function (fastify: FastifyInstance) {
  const caps = createRedisSendCaps(fastify.redis);
  // The set-up's step shows the realm's password policy (#1388).
  const setup = { passwords: serverPasswordPorts(fastify) };

  fastify.withTypeProvider<ZodTypeProvider>().get(
    '/pass',
    {
      schema: {
        description:
          "Landing page of a mailed pass link (the send-ceiling and password-disabled notices) and of an account's set-up or reset link (a link an admin mailed or copied). Starts an interaction that holds the pass or the link and redirects (303) to its ceremony page; opening it spends neither. A malformed, unknown, used or expired pass or link, and a mailed reset link of an account that holds a passkey or an authenticator app, gets an HTML page and no interaction.",
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400],
        querystring: z.object({
          // Checked in the handler, not here: a damaged link gets the page
          // rather than a problem document, and the value is not echoed back.
          pass: z.string().optional(),
        }),
      },
      config: { surface: 'browser' },
    },
    async (request, reply) => {
      const { pass } = request.query as { pass?: string };
      const binding =
        pass === undefined
          ? undefined
          : await caps.peekPass(requestRealm(request).id, pass);
      if (binding === undefined) {
        const started = await startAccountSetup(
          fastify,
          request,
          reply,
          pass,
          setup
        );
        if (started.kind === 'refused') return sendInvalidPassPage(reply);
        reply.header('Cache-Control', 'no-store');
        reply.header('Referrer-Policy', 'no-referrer');
        return reply.redirect(ceremonyPagePath(started.id), 303);
      }

      // Both starts set a password: while the realm allows none (#1504) the
      // pass opens nothing, and stays unspent.
      if (
        !(await signInMethodAllowed(
          fastify,
          requestRealm(request).id,
          'password'
        ))
      ) {
        return sendInvalidPassPage(reply);
      }

      const started = await startMailedPassInteraction(request, reply, {
        request: {
          flow: binding.flow,
          passHash: binding.passHash,
          addressHmac: binding.addressHmac,
        },
        step: firstStep(binding.flow),
      });
      reply.header('Cache-Control', 'no-store');
      reply.header('Referrer-Policy', 'no-referrer');
      return reply.redirect(ceremonyPagePath(started.id), 303);
    }
  );
}
