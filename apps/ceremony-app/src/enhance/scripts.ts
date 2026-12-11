import signInScript from './sign-in.js?url';
import themeScript from './theme.js?url';

/**
 * The URL of the dark mode switch's script (`theme.js`), under `/ui/assets/`
 * with a hash of its content in its name: a file of the realm origin, which
 * the proxy's `script-src 'self'` runs with no nonce. Every page names it in
 * its head, the router's and the request handler's error pages alike, so a
 * stored choice applies before the page is drawn.
 *
 * What it does (ADR-020 §5 criterion 10): the page follows the system's
 * colour scheme, and the switch lets the person change it by hand. It acts
 * only on a page whose root carries `data-theme-switch`, which a realm that
 * turned dark mode off never gets (its pages carry `data-theme="light"`). It
 * shows the switch, a `<button data-theme-toggle hidden>` of the page shell,
 * with `aria-pressed` saying whether dark mode is on. The choice stays in this
 * browser's localStorage under `qauth-ui-theme`, never in a cookie; choosing
 * the system's own scheme forgets it, so the page follows the system again.
 * Without JavaScript, or without storage, the switch stays hidden or holds
 * for the one page, and the page follows the system.
 *
 * Vite copies a `?url` file as it is written, without minifying it, and the
 * page's script budget (apps/ui-checks/size-budget.json) counts it: the file
 * is kept small, and this comment holds its documentation.
 *
 * Client script on a ceremony page only enhances it, and the page works
 * without it (ADR-020 §6, "Spike result"); a passkey or wallet screen names
 * its own file the same way.
 */
export const THEME_SCRIPT_URL: string = themeScript;

/**
 * The URL of the sign-in screens' script (`sign-in.js`), named in the head of
 * the identifier, password and consent pages alone (`loadsSignInScript`,
 * `screens/registry.ts`), the same way as the theme's. What it does:
 *
 * - It reads the current step's personal data from the Interaction API
 *   (`GET /interaction/v1-rc.0/{id}/personal`, which needs the flow cookie the
 *   app never sees), on any page with a form that answers the step, and fills
 *   in the elements marked `data-personal`: the identifier field with the
 *   request's `login_hint` while it is empty, and, on the password and
 *   consent pages, the account they name and, on the password page, the
 *   hidden `username` input a password manager reads. Without JavaScript the
 *   page cannot say who is signing in (ADR-020 §6, "Spike result").
 * - It sends the answer of a form marked `data-answer` (the identifier and the
 *   password) as JSON, once: a second press while one is on its way does
 *   nothing, as `answerInteraction` asks of a credential step. A redirect
 *   result goes to its `location`; a throttled answer (`429`) shows the
 *   form's throttled message with the wait its `Retry-After` names, and a
 *   `503` or no answer at all shows the unavailable one, both keeping what
 *   was typed; anything else (the next step, an ended interaction, a stale
 *   view) reloads the page, which reads the step as it now is.
 *
 * Without it every form still posts as a plain HTML form, and the auth server
 * answers with a `303`. A throttled or unavailable answer is then the auth
 * server's problem document, with no page of the app's own.
 */
export const SIGN_IN_SCRIPT_URL: string = signInScript;
