import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { accountPoliciesOf } from './account-policies';
import { html, render } from './html';
import { requestRealm } from './request-realm';
import { uiStylesheetLink } from './ui-assets';

/**
 * WHERE THE LINKS OF THE SECURITY NOTICES LEAD (#693, #1688; ADR-020 §3
 * "Emails"): a page of the account console.
 *
 * The console is a client on a host of its own (ADR-020 §1), while a link
 * QAuth mails points at the auth server (ADR-019). So the mail links here,
 * built from the realm row like every mailed link, and this answer redirects
 * (303) to the console's address, which the realm row holds too
 * (`accounts.consoleUrl`). Neither comes from the request, and the link
 * carries no secret: whoever opens it signs in at the console first.
 *
 * A realm that named no console gets one page and 404. Its notices carry no
 * such link; a mail sent before the address was cleared may.
 *
 * A `browser` route: it answers on the realm's primary host only.
 */
export interface ConsoleLink {
  /** The route's path under its module's prefix. */
  readonly url: string;
  /** The route's description in the API document. */
  readonly description: string;
  /** The page's path under the console's origin. */
  readonly consolePath: string;
  /** What the page shows, as the page of a realm with no console says it has none. */
  readonly shows: string;
}

function noConsolePage(shows: string): string {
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
              This service has no page that shows ${shows}. If something about
              your account looks wrong, reset your password from the sign-in
              page.
            </p>
          </main>
        </body>
      </html>`
  );
}

/** Serve `GET` of `link.url`. */
export function registerConsoleLink(
  fastify: FastifyInstance,
  link: ConsoleLink
): void {
  fastify.withTypeProvider<ZodTypeProvider>().get(
    link.url,
    {
      schema: {
        description: link.description,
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
        return reply.code(404).send(noConsolePage(link.shows));
      }
      return reply.redirect(`${consoleUrl}${link.consolePath}`, 303);
    }
  );
}
