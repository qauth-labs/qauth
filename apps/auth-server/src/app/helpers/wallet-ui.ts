import { html, render, safe, type SafeHtml } from './html';
import { uiStylesheetLink } from './ui-assets';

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
export const walletPageStyles: (cspNonce: string) => SafeHtml = () => uiStylesheetLink();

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

/**
 * The page a link ends on in the tab the wallet opened (#238, #405): linked,
 * or, for a link an application started through `/auth/link/wallet`, why not.
 * It offers no new try: a link starts where the person was, in the tab that is
 * still open.
 */
export function walletLinkTerminalPage(opts: {
  cspNonce: string;
  title: string;
  message: string;
  scrub?: ResponseCodeScrub;
}): string {
  const { cspNonce, title, message, scrub } = opts;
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
            <p role="alert">${message}</p>
            <a class="footer-link" href="/">Back</a>
          </div>
          ${scrub === undefined ? '' : scrubResponseCodeScript(scrub.scriptNonce, scrub.returnPath)}
        </body>
      </html>`
  );
}

/**
 * Copy of the linking outcomes (#238, #405). Exported so the route tests can
 * pin the bytes rather than a phrase. The refusal and conflict sentences stay
 * with the flow helper (`WALLET_LINK_REFUSAL`, `WALLET_LINK_CONFLICT`) because
 * the JSON API sends them too; only the titles the pages put over them live
 * here.
 */
export const WALLET_LINKED_TITLE = 'Wallet credential linked';
export const WALLET_LINKED =
  'Your wallet credential is now linked to this account. You can sign in with either.';
export const WALLET_LINK_REBOUND =
  'Your wallet credential was updated. You can sign in with it or with your password.';
export const WALLET_LINK_CONFLICT_TITLE = 'Already linked elsewhere';
export const WALLET_LINK_REJECTED_TITLE = 'Linking was not completed';

/**
 * The page a completed link renders on the return leg (#405).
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
  return walletLinkTerminalPage({
    cspNonce: opts.cspNonce,
    title: WALLET_LINKED_TITLE,
    message: opts.rebound ? WALLET_LINK_REBOUND : WALLET_LINKED,
    scrub: opts.scrub,
  });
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
export const WALLET_RETURN_REFUSAL_TITLE = 'Finish signing in where you started';
export const WALLET_RETURN_REFUSAL =
  "This browser doesn't hold the sign-in you began, so it can't finish it here. If your wallet opened a different browser than the one you started in, that sign-in can't be completed — go back to where you started and try again, making sure your wallet returns you to the same browser.";

/** Copy of the return leg's completed page (#405). See {@link walletSignedInPage}. */
export const WALLET_SIGNED_IN_TITLE = "You're signed in";
export const WALLET_SIGNED_IN =
  "Go back to the tab or window where you started — it's continuing there on its own.";

/**
 * The inline script both return-leg pages carry: scrub the Response Code from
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
function scrubResponseCodeScript(scriptNonce: string, returnPath: string): SafeHtml {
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
 */
export function walletSignedInPage(opts: {
  cspNonce: string;
  scriptNonce: string;
  continueTo: string;
  returnPath: string;
}): string {
  const { cspNonce, scriptNonce, continueTo, returnPath } = opts;

  return render(
    html`<!doctype html>
      <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <meta name="robots" content="noindex" />
          <title>${WALLET_SIGNED_IN_TITLE} — QAuth</title>
          ${walletPageStyles(cspNonce)}
        </head>
        <body>
          <div class="card">
            <h1>${WALLET_SIGNED_IN_TITLE}</h1>
            <p role="status">${WALLET_SIGNED_IN}</p>
            <a class="alt-action" href="${continueTo}">Continue here instead</a>
          </div>
          ${scrubResponseCodeScript(scriptNonce, returnPath)}
        </body>
      </html>`
  );
}
