import { html, render, safe, type SafeHtml } from './html';
import { uiStylesheetLink } from './ui-assets';
import type { PresentedWalletLink } from './wallet-presentation';

/**
 * The pages the auth server renders at the end of a wallet's return leg
 * (#405, #620, ADR-013). The wallet screens themselves are the ceremony
 * app's; these stay here because the return leg does: they answer the
 * navigation that carries the Response Code, in the tab the wallet opened.
 *
 * The return route serves a sign-in and a link alike, so the one refusal
 * ({@link walletReturnRefusalPage}) is one builder: a refusal that differed by
 * a byte between the two would tell a landing which kind of flow its spent
 * code had named.
 *
 * This module imports nothing that reads `env`, on purpose: it is loaded by
 * tests that stub the environment, and a page builder has no business
 * depending on configuration. Anything a page needs from the deployment is
 * passed in.
 */

/**
 * Shared page chrome, so the wallet screens cannot drift apart visually: the
 * link to the `/ui` pages' stylesheet, the design system's (#472,
 * {@link uiStylesheetLink}).
 *
 * The rules were an inline `<style>` under the request's style nonce. They are
 * now one same-origin file, which the CSP's `style-src 'self'` allows without a
 * nonce. The type keeps the nonce parameter so that every page passing it,
 * the upstream sign-in pages among them (#639), needs no change.
 */
export const walletPageStyles: (cspNonce: string) => SafeHtml = () =>
  uiStylesheetLink();

/**
 * Where a page rendered under the return route's URL asks for the Response
 * Code to be scrubbed from the address bar (#405). See
 * {@link scrubResponseCodeScript} for what the script does and why it is
 * hygiene rather than a control.
 */
export interface ResponseCodeScrub {
  scriptNonce: string;
  /** The return route's own path, for the address-bar rewrite. */
  returnPath: string;
}

/** Copy of the page that asks before a presented credential is linked. */
export const WALLET_LINK_CONFIRM_TITLE = 'Link this wallet credential?';
export const WALLET_LINK_CONFIRM =
  'Your wallet sent this credential. Link it only if it is yours: whoever holds it will be able to sign in to your account.';

/** Where the confirmation page posts its answer. */
export const WALLET_LINK_CONFIRM_PATH =
  '/interaction/v1-rc.0/wallet/link/confirm';

/** The most claims the confirmation page lists, and the longest text it shows for one value. */
const SHOWN_CLAIMS = 20;
const SHOWN_TEXT_LENGTH = 200;

/**
 * `value` as one line of the confirmation page: control, format and separator
 * characters, which could reorder or hide text, become spaces, and a long
 * value is cut. {@link html} escapes it.
 */
function shownText(value: unknown): string {
  const text =
    typeof value === 'string' ? value : (JSON.stringify(value) ?? '');
  const line = Array.from(
    text.slice(0, SHOWN_TEXT_LENGTH * 4).replace(/[\p{C}\p{Zl}\p{Zp}]+/gu, ' ')
  );
  return line.length > SHOWN_TEXT_LENGTH
    ? `${line.slice(0, SHOWN_TEXT_LENGTH).join('')}…`
    : line.join('');
}

/**
 * The page a link's return leg renders before anything is linked (ADR-013 as
 * amended 2026-12-26): the credential the wallet sent, the account it would be
 * added to, and a form whose post links it or drops it.
 *
 * What the credential says is the holder's and the issuer's text, so every
 * value is bounded here ({@link shownText}) and escaped. The form works without
 * JavaScript, and `token` is what makes its post the answer to this page.
 */
export function walletLinkConfirmPage(opts: {
  cspNonce: string;
  presented: PresentedWalletLink;
  token: string;
  scrub: ResponseCodeScrub;
}): string {
  const { cspNonce, presented, token, scrub } = opts;
  const { claims } = presented;
  const row = (name: string, value: unknown) =>
    html`<li><strong>${shownText(name)}</strong>: ${shownText(value)}</li>`;
  const more = claims.length - SHOWN_CLAIMS;
  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${WALLET_LINK_CONFIRM_TITLE} — QAuth</title>
          ${walletPageStyles(cspNonce)}
        </head>
        <body>
          <div class="card">
            <h1>${WALLET_LINK_CONFIRM_TITLE}</h1>
            <p>${WALLET_LINK_CONFIRM}</p>
            <p>
              Your account:
              <strong>${shownText(presented.accountIdentifier)}</strong>
            </p>
            <p>The credential:</p>
            <ul>
              ${row('Issuer', presented.issuer)}
              ${row('Type', presented.credentialType)}
              ${claims.slice(0, SHOWN_CLAIMS).map(([name, value]) => row(name, value))}
            </ul>
            ${more > 0 ? html`<p>And ${more} more.</p>` : ''}
            <form method="post" action="${WALLET_LINK_CONFIRM_PATH}">
              <input type="hidden" name="token" value="${token}" />
              <button type="submit" name="decision" value="link">
                Link this credential
              </button>
              <button
                type="submit"
                name="decision"
                value="cancel"
                class="secondary"
              >
                Don't link it
              </button>
            </form>
          </div>
          ${scrubResponseCodeScript(scrub.scriptNonce, scrub.returnPath)}
        </body>
      </html>`
  );
}

/** Copy of the page a completed link renders (#238, #405). */
export const WALLET_LINKED_TITLE = 'Wallet credential linked';
export const WALLET_LINKED =
  'Your wallet credential is now linked to this account. You can sign in with either.';
export const WALLET_LINK_REBOUND =
  'Your wallet credential was updated. You can sign in with it or with your password.';

/**
 * The page a completed link renders (#238, #405), in the tab the wallet opened,
 * once the person confirmed it there ({@link walletLinkConfirmPage}).
 *
 * `rebound` picks the sentence: a credential that was already linked to THIS
 * account and has been re-keyed reads differently from a first link. A
 * terminal page rather than a redirect: the tab that started the link shows
 * the same by itself.
 */
export function walletLinkedPage(opts: {
  cspNonce: string;
  rebound: boolean;
  scrub: ResponseCodeScrub;
}): string {
  const { cspNonce, rebound, scrub } = opts;
  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${WALLET_LINKED_TITLE} — QAuth</title>
          ${walletPageStyles(cspNonce)}
        </head>
        <body>
          <div class="card">
            <h1>${WALLET_LINKED_TITLE}</h1>
            <p role="alert">${rebound ? WALLET_LINK_REBOUND : WALLET_LINKED}</p>
            <a class="footer-link" href="/">Back</a>
          </div>
          ${scrubResponseCodeScript(scrub.scriptNonce, scrub.returnPath)}
        </body>
      </html>`
  );
}

/**
 * Copy of the one refusal the same-device return leg renders (#405).
 *
 * Exported so a test can pin the bytes rather than a phrase, and so the two
 * modes that share the route render it from one string. Written for the
 * cases it must serve at once, with nothing that distinguishes them: a
 * cross-device phone that a conformant wallet sent here anyway (benign — the
 * other device is finishing), a garbage or replayed code, and a same-device
 * return the wallet opened in a different browser than the flow started in
 * (SFSafariViewController, a Custom Tab, a non-default browser). The last is
 * the case HAIP 1.0 §5.1 says the Verifier MUST reject, and OID4VP 1.0 §14.2
 * concedes the technique cannot serve; the copy says so plainly and sends the
 * user back to where they started, because a new flow begun in the wrong
 * cookie jar is a trap — which is also why the page offers no "Try again".
 */
export const WALLET_RETURN_REFUSAL_TITLE =
  'Finish signing in where you started';
export const WALLET_RETURN_REFUSAL =
  "This browser doesn't hold the sign-in you began, so it can't finish it here. If your wallet opened a different browser than the one you started in, that sign-in can't be completed — go back to where you started and try again, making sure your wallet returns you to the same browser.";

/** Copy of the return leg's completed page (#405). See {@link walletSignedInPage}. */
export const WALLET_SIGNED_IN_TITLE = "You're signed in";
export const WALLET_SIGNED_IN =
  "Go back to the tab or window where you started — it's continuing there on its own.";

/** The same page, where the sign-in owes a further step: nobody is signed in yet. */
export const WALLET_CONTINUES_TITLE = 'One more step';
export const WALLET_CONTINUES =
  'Your wallet confirmed it was you. Go back to the tab or window where you started to finish signing in.';

/**
 * The inline script the return-leg pages carry: scrub the Response Code from
 * the address bar (#405).
 *
 * The code rides in the query string (OID4VP 1.0 §8.2 permits it; a fragment
 * would make the landing JS-only), so once the page has rendered it is sitting in the URL bar and in
 * this tab's history entry. `history.replaceState` rewrites the entry to the
 * bare path without a navigation. By the time this runs the code has already
 * been SPENT — every path that renders either page consumed it first — so the
 * scrub is hygiene against shoulder-surfing and a "copy link" reflex, not a
 * control, and a browser with scripts disabled loses nothing that matters.
 * Nonced, so it runs under the page's CSP.
 */
function scrubResponseCodeScript(
  scriptNonce: string,
  returnPath: string
): SafeHtml {
  return html`<script nonce="${scriptNonce}">
    history.replaceState(null, '', ${safe(JSON.stringify(returnPath))});
  </script>`;
}

/**
 * The ONE page every refusal of the return leg renders (#405).
 *
 * Byte-identical for a malformed code, an unknown one, an expired one, a
 * replayed one, a code whose flow this browser does not hold, a flow whose
 * interaction this browser left, a link whose browser has no session (or
 * another user's), and a return the state machine could not advance: the
 * reason is logged server-side and nothing about it reaches the page. HTTP
 * 200, decided by the caller rather than here, because in-app browsers
 * decorate non-2xx navigations with their own chrome; the status carries no
 * information the body does not. No link at all: a new flow started in the
 * wrong cookie jar is exactly the mistake the copy is steering the user away
 * from. Nothing supplied by the request is rendered — there is no parameter to
 * echo.
 *
 * @param opts.returnPath - the route's own path, for the address-bar scrub.
 */
export function walletReturnRefusalPage(opts: {
  cspNonce: string;
  scriptNonce: string;
  returnPath: string;
}): string {
  const { cspNonce, scriptNonce, returnPath } = opts;

  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${WALLET_RETURN_REFUSAL_TITLE} — QAuth</title>
          ${walletPageStyles(cspNonce)}
        </head>
        <body>
          <div class="card">
            <h1>${WALLET_RETURN_REFUSAL_TITLE}</h1>
            <p role="alert">${WALLET_RETURN_REFUSAL}</p>
          </div>
          ${scrubResponseCodeScript(scriptNonce, returnPath)}
        </body>
      </html>`
  );
}

/**
 * The page a completed same-device sign-in renders on its return leg (#405,
 * ADR-013 D6).
 *
 * A terminal page, deliberately NOT a redirect to `continueTo`. Wallets open
 * the `redirect_uri` in a new tab; the tab that started the sign-in is the one
 * whose `sessionStorage` holds the OAuth client's `state` and PKCE verifier,
 * and it is polling. So the leg that completes the sign-in tells the user to
 * go back — the original tab goes on by itself, from the interaction's
 * `wallet_result` step — and offers `continueTo` only as a secondary link for
 * the case where that tab is gone. Redirecting here would land a client on two
 * authorization codes for one login, or on a "state mismatch" error in the tab
 * the user is looking at.
 *
 * @param opts.continueTo - the interaction's ceremony page, built from the
 * flow record and the realm, never from the request.
 * @param opts.returnPath - the route's own path, for the address-bar scrub.
 * @param opts.furtherStep - the sign-in owes a further step, such as the
 * realm's second factor: the page says so, and claims no sign-in.
 */
export function walletSignedInPage(opts: {
  cspNonce: string;
  scriptNonce: string;
  continueTo: string;
  returnPath: string;
  furtherStep?: boolean;
}): string {
  const {
    cspNonce,
    scriptNonce,
    continueTo,
    returnPath,
    furtherStep = false,
  } = opts;
  const title = furtherStep ? WALLET_CONTINUES_TITLE : WALLET_SIGNED_IN_TITLE;

  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${title} — QAuth</title>
          ${walletPageStyles(cspNonce)}
        </head>
        <body>
          <div class="card">
            <h1>${title}</h1>
            <p role="status">
              ${furtherStep ? WALLET_CONTINUES : WALLET_SIGNED_IN}
            </p>
            <a class="alt-action" href="${continueTo}">Continue here instead</a>
          </div>
          ${scrubResponseCodeScript(scriptNonce, returnPath)}
        </body>
      </html>`
  );
}
