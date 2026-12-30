import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { accountPoliciesOf } from '../../helpers/account-policies';
import { html, render } from '../../helpers/html';
import { requestRealm } from '../../helpers/request-realm';
import { uiStylesheetLink } from '../../helpers/ui-assets';

/**
 * Where a security notice's "review your security log" link leads:
 * `GET /auth/security-log` (#693; ADR-020 §3 "Emails").
 *
 * The log is the account console's page, and the console is a client on a
 * host of its own (ADR-020 §1), while a link QAuth mails points at the auth
 * server (ADR-019). So the mail links here, built from the realm row like
 * every mailed link, and this answer redirects (303) to the console's
 * address, which the realm row holds too (`accounts.consoleUrl`). Neither
 * comes from the request, and the link carries no secret: whoever opens it
 * signs in at the console first.
 *
 * A realm that named no console gets one page and 404. Its notices carry no
 * such link; a mail sent before the address was cleared may.
 *
 * A `browser` route: it answers on the realm's primary host only.
 */

/** The account console's security log page, under the console's origin. */
const CONSOLE_SECURITY_LOG_PATH = '/security-log';

function noConsolePage(): string {
  const title = 'There is no account page here';
  return render(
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
              This service has no page that shows your security log. If
              something about your account looks wrong, reset your password from
              the sign-in page.
            </p>
          </main>
        </body>
      </html>`
  );
}

export default async function (fastify: FastifyInstance) {
  fastify.withTypeProvider<ZodTypeProvider>().get(
    '/security-log',
    {
      schema: {
        description:
          "Where the link of a security notice leads: redirects (303) to the security log of the realm's account console, at the address the realm's `accounts.consoleUrl` names. A realm that names none gets an HTML page.",
        tags: ['UI'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [404],
      },
      config: { surface: 'browser' },
    },
    async (request, reply) => {
      const { consoleUrl } = accountPoliciesOf(fastify, requestRealm(request));
      reply.header('Cache-Control', 'no-store');
      reply.header('Referrer-Policy', 'no-referrer');
      if (consoleUrl === null) {
        reply.header('Content-Type', 'text/html; charset=utf-8');
        return reply.code(404).send(noConsolePage());
      }
      return reply.redirect(`${consoleUrl}${CONSOLE_SECURITY_LOG_PATH}`, 303);
    }
  );
}
