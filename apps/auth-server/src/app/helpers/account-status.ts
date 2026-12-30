import { ACCOUNT_STATUS_PATH } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import {
  ceremonyErrorPageOf,
  ceremonyErrorPageUrl,
} from './ceremony-error-page';
import { html, render } from './html';
import { buildRealmUrl } from './realm-url';
import { requestRealm } from './request-realm';
import { uiStylesheetLink } from './ui-assets';

/**
 * How an account ceremony with no app to go back to ended (#709), for the
 * page it ends on: `signed_in`, the browser is signed in; `closed`, the last
 * step said how it ended; `cancelled`, the person gave it up; `refused`, the
 * link that started it could no longer be used.
 */
export const ACCOUNT_RESULTS = [
  'signed_in',
  'closed',
  'cancelled',
  'refused',
] as const;

export type AccountResult = (typeof ACCOUNT_RESULTS)[number];

/**
 * The page an account ceremony ends on: the realm's ceremony error page with
 * `account_finished` and `result` when it names one, else the auth server's
 * own page ({@link answerAccountStatus}).
 */
export function accountEndUrl(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  request: FastifyRequest,
  result: AccountResult
): string {
  const realm = requestRealm(request);
  const errorPage = ceremonyErrorPageOf(fastify, realm);
  if (errorPage !== null) {
    return ceremonyErrorPageUrl(request, errorPage, 'account_finished', {
      result,
    });
  }
  return buildRealmUrl(realm, `${ACCOUNT_STATUS_PATH}?result=${result}`);
}

/** What the auth server's own page says, by how the ceremony ended. */
const PAGES: Readonly<
  Record<AccountResult, { readonly title: string; readonly text: string }>
> = {
  signed_in: {
    title: 'You are signed in',
    text: 'This browser is signed in. Go back to the app you want to use, or close this page.',
  },
  closed: {
    title: 'You are done here',
    text: 'You can close this page and go back to the app you came from.',
  },
  cancelled: {
    title: 'Nothing was changed',
    text: 'You stopped before the end. You can close this page, or open the link again to start over.',
  },
  refused: {
    title: 'This link can no longer be used',
    text: 'It expired, or it was used already. Nothing was changed. Ask for a new link if you still need one.',
  },
};

/**
 * The page an account ceremony ends on (`GET {@link ACCOUNT_STATUS_PATH}`):
 * what its `result` says, one of {@link ACCOUNT_RESULTS}; any other value, or
 * none, reads as `closed`, the page that claims nothing. The query is anyone's
 * to write, so the page changes nothing and shows nothing of it. A realm that
 * names its ceremony error page gets `303` to it with the same result.
 * Nothing is cached, and no `Referer` leaves it.
 */
export function answerAccountStatus(
  fastify: Pick<FastifyInstance, 'policyStore'>,
  request: FastifyRequest,
  reply: FastifyReply,
  result: unknown
): FastifyReply {
  const ending: AccountResult =
    typeof result === 'string' &&
    (ACCOUNT_RESULTS as readonly string[]).includes(result)
      ? (result as AccountResult)
      : 'closed';
  reply.header('Cache-Control', 'no-store');
  reply.header('Referrer-Policy', 'no-referrer');
  if (ceremonyErrorPageOf(fastify, requestRealm(request)) !== null) {
    return reply.redirect(accountEndUrl(fastify, request, ending), 303);
  }
  const { title, text } = PAGES[ending];
  const body = render(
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
            <p>${text}</p>
          </main>
        </body>
      </html>`
  );
  reply.header('Content-Type', 'text/html; charset=utf-8');
  return reply.code(200).send(body);
}
