import { isScriptCapableUrl } from '@qauth-labs/shared-validation';
import type { FastifyReply } from 'fastify';

import { html, render } from './html';
import { realmIssuer, type RealmUrlSource } from './realm-url';

/**
 * THE PAGE A FORM ANSWER LEAVES THE REALM ORIGIN FROM (#619; ADR-020's
 * Follow-ups, and ADR-019's display rules as amended 2026-12-11).
 *
 * The reference proxy gives every ceremony page `form-action 'self'`
 * (`deploy/reference/proxy/qauth/realm.conf`), and Chromium and WebKit apply
 * `form-action` to the redirects after a form post too (`form-action.ts`). A
 * page that needs no JavaScript posts its answer as a plain form, so a `303`
 * from that answer to another origin (the client's `redirect_uri` with the
 * code or an error, an upstream provider, a post-logout URI) would be
 * blocked. The form answer whose result leaves the realm origin therefore
 * ends on this page of the realm origin instead, which leads on to the
 * destination by itself: a `<meta http-equiv="refresh">` and a plain link to
 * the same URL. A navigation is not a form submission, so `form-action`
 * does not apply to it.
 *
 * The page carries no script and no style, so it needs no CSP source, and no
 * text from the request: the destination comes from the interaction record
 * and the realm row, as every redirect of the Interaction API does. It is
 * English, `lang="en"`, as every page the auth server renders itself.
 * `Cache-Control: no-store` (the destination may carry a code) and
 * `Referrer-Policy: no-referrer`, in the header and in a `<meta>`, so the
 * navigation it starts sends no referrer.
 */

/** The page's title and its link's text. */
const TITLE = 'Continue';

/**
 * The realm origin, as the realm's issuer names it.
 */
function realmOrigin(realm: RealmUrlSource): string {
  return new URL(realmIssuer(realm)).origin;
}

/**
 * The absolute URL `location` names, when following it leaves the realm
 * origin and this page may lead there; `undefined` when it stays on the
 * realm origin (the next ceremony page, an end page of the realm), and for
 * anything it may not lead to: a URL that does not parse, one whose scheme
 * can run script, or one the refresh parser would read otherwise (one that
 * starts with a quote, or carries whitespace or a control character).
 */
export function leavingUrlOf(
  realm: RealmUrlSource,
  location: string
): string | undefined {
  const base = realmIssuer(realm);
  let url: URL;
  try {
    url = new URL(location, base);
  } catch {
    return undefined;
  }
  // A custom scheme's origin is the opaque `null`: it leaves the realm origin.
  if (url.origin === realmOrigin(realm)) return undefined;
  const href = url.href;
  if (isScriptCapableUrl(href)) return undefined;
  // The refresh parser reads a URL that starts with a quote up to the next
  // one, and ends nothing else; a serialized URL starts with its scheme and
  // holds no whitespace, but the page never relies on that alone.
  if (
    href.startsWith('"') ||
    href.startsWith("'") ||
    Array.from(href).some(isBlankOrControl)
  ) {
    return undefined;
  }
  return href;
}

/** Whether `char` is a space, another whitespace or a control character. */
function isBlankOrControl(char: string): boolean {
  const code = char.codePointAt(0) ?? 0;
  return code <= 0x20 || code === 0x7f || /\s/u.test(char);
}

/** The page that leads on to `href`. */
export function leavePage(href: string): string {
  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <meta name="referrer" content="no-referrer" />
          <meta http-equiv="refresh" content="0; url=${href}" />
          <title>${TITLE}</title>
        </head>
        <body>
          <main>
            <p><a href="${href}" rel="noreferrer">${TITLE}</a></p>
          </main>
        </body>
      </html>`
  );
}

/**
 * Answer with the page that leads on to `href` ({@link leavingUrlOf}): `200`,
 * HTML, `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
 */
export function sendLeavePage(reply: FastifyReply, href: string): FastifyReply {
  reply.code(200);
  reply.header('Content-Type', 'text/html; charset=utf-8');
  reply.header('Cache-Control', 'no-store');
  reply.header('Referrer-Policy', 'no-referrer');
  return reply.send(leavePage(href));
}
