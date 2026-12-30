import type { FastifyReply } from 'fastify';

import { html, render, safe, type SafeHtml } from './html';
import { uiStylesheetLink } from './ui-assets';

/**
 * The pages of RP-initiated logout (#675, `graphs/flows/core/logout`): what
 * the end-session route and its status page show in the browser, while the
 * realm names no ceremony error page. The question itself, the
 * `logout_confirm` step, is the ceremony app's.
 *
 * Server-rendered: no script, the pages' shared stylesheet (#472) and one
 * inline `<style>` carrying the per-request CSP nonce, and nothing loaded from
 * another origin.
 *
 * No page shows anything the request carried: the refusal names no
 * parameter, and the status page takes none.
 */

/** What a page shows. */
export type EndSessionPage =
  /** The browser holds no session of the realm now. */
  | { readonly kind: 'signed_out' }
  /** The account that asked is signed out, and the browser still holds others (#548). */
  | { readonly kind: 'signed_out_one' }
  /** The status page, while the browser still holds a session. */
  | { readonly kind: 'signed_in' }
  /**
   * Signed out, and the app's registered return URI offered as a link rather
   * than a redirect: the app was not set up by the operator.
   */
  | {
      readonly kind: 'leaving';
      /** Whether the browser still holds other accounts (#548). */
      readonly othersLeft: boolean;
      /** The host the link goes to. */
      readonly host: string;
      /** The link, only for an http(s) URI (`safeUrl`); a native app's scheme gets none. */
      readonly href: string | undefined;
    }
  /** A refused request: nothing ended, and the browser is not redirected. */
  | { readonly kind: 'refused'; readonly traceId: string };

/** What a page says while the browser still holds other accounts, and where they sign out. */
const OTHERS_LEFT = html`<p>
  Other accounts are still signed in on this browser.
  <a href="/oauth/end-session">Sign out of them too</a>
</p>`;

function content(page: EndSessionPage): { title: string; body: SafeHtml } {
  switch (page.kind) {
    case 'signed_out':
      return {
        title: 'You are signed out',
        body: html`<h1>You are signed out</h1>
          <p>This browser is no longer signed in. You can close this page.</p>`,
      };
    case 'signed_out_one':
      return {
        title: 'This account is signed out',
        body: html`<h1>This account is signed out</h1>
          ${OTHERS_LEFT}`,
      };
    case 'leaving':
      return {
        title: page.othersLeft
          ? 'This account is signed out'
          : 'You are signed out',
        body: html`<h1>
            ${page.othersLeft ? 'This account is signed out' : 'You are signed out'}
          </h1>
          ${page.othersLeft ? OTHERS_LEFT : html`<p>This browser is no longer signed in.</p>`}
          <p>
            The app that asked was not set up by the operator of this server, so
            you are not sent back to it automatically. Continue only if you
            expected to return to
            <strong>${page.host}</strong>.
          </p>
          ${
            page.href === undefined
              ? safe('')
              : html`<p>
                  <a href="${page.href}" rel="noopener noreferrer"
                    >Continue to ${page.host}</a
                  >
                </p>`
          }`,
      };
    case 'signed_in':
      return {
        title: 'You are still signed in',
        body: html`<h1>You are still signed in</h1>
          <p>This browser is still signed in. Nothing was signed out.</p>`,
      };
    case 'refused':
      return {
        title: 'This sign-out request is not valid',
        body: html`<h1>This sign-out request is not valid</h1>
          <p>
            The app sent a sign-out request that cannot be carried out. Nothing
            was changed: if you were signed in, you still are.
          </p>
          <p class="reference">Reference: ${page.traceId}</p>`,
      };
  }
}

/**
 * Render a page.
 *
 * @param page - what to show.
 * @param cspNonce - the per-request style nonce (`reply.cspNonce.style`, #113).
 */
export function endSessionPage(page: EndSessionPage, cspNonce: string): string {
  const { title, body } = content(page);
  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${title} — QAuth</title>
          ${uiStylesheetLink()}
          <style nonce="${cspNonce}">
            p {
              overflow-wrap: anywhere;
            }
            .reference {
              margin-top: 1rem;
              font-size: var(--text-xs);
              color: var(--muted-foreground);
            }
          </style>
        </head>
        <body>
          <main class="card">${body}</main>
        </body>
      </html>`
  );
}

/**
 * Send a page with the headers every answer of these pages carries: HTML,
 * `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, as the
 * verification page sets it.
 *
 * @param reply - the reply to answer on.
 * @param statusCode - 200, or 400 for a refusal.
 * @param page - what to show.
 */
export function sendEndSessionPage(
  reply: FastifyReply,
  statusCode: number,
  page: EndSessionPage
): FastifyReply {
  reply.header('Content-Type', 'text/html; charset=utf-8');
  reply.header('Cache-Control', 'no-store');
  reply.header('Referrer-Policy', 'no-referrer');
  reply.code(statusCode);
  return reply.send(endSessionPage(page, reply.cspNonce.style));
}
