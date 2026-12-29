import adminEnrolmentScript from './admin-enrolment.js?url';
import approvalScript from './approval.js?url';
import challengeScript from './challenge.js?url';
import challengeFrameScript from './challenge-frame.js?url';
import consentScript from './consent.js?url';
import copyScript from './copy.js?url';
import deviceCodeScript from './device-code.js?url';
import deviceConfirmScript from './device-confirm.js?url';
import hostedChallengeScript from './hosted-challenge.js?url';
import passkeyScript from './passkey.js?url';
import profileScript from './profile.js?url';
import recoveryCodesScript from './recovery-codes.js?url';
import resendScript from './resend.js?url';
import selectAccountScript from './select-account.js?url';
import signInScript from './sign-in.js?url';
import signOutScript from './sign-out.js?url';
import themeScript from './theme.js?url';
import walletScript from './wallet.js?url';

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
 * the pages of the steps `SIGN_IN_SCRIPT_STEPS` lists
 * (`screens/sign-in/steps.ts`): the identifier, password and consent pages,
 * and the sign-up screens' (#644) but the bot challenge's, the same way as the
 * theme's. What it does:
 *
 * - It reads the current step's personal data from the Interaction API
 *   (`GET /interaction/v1-rc.0/{id}/personal`, which needs the flow cookie the
 *   app never sees), on any page with a form that answers the step, and fills
 *   in the elements marked `data-personal`: the identifier field with the
 *   request's `login_hint` while it is empty, and, on the password and
 *   consent pages, the account they name and, on the password page, the
 *   hidden `username` input a password manager reads; on the code and
 *   new-password pages, the address the code went to and the account the
 *   password is for. Without JavaScript the page cannot say who is signing
 *   in (ADR-020 §6, "Spike result"). It keeps the read, a promise of the
 *   data or of nothing when it could not read it, as `window.qauthPersonal`,
 *   which the passkey script, loaded after it, reads (#652) without a second
 *   request, whenever the answer comes.
 * - It sends the answer of a form marked `data-answer` (the identifier, the
 *   password, the code, the code's resend and the new password) as JSON, once: a second press while one is on its way does
 *   nothing, as `answerInteraction` asks of a credential step. A redirect
 *   result goes to its `location`; a throttled answer (`429`) shows the
 *   form's throttled message with the wait its `Retry-After` names, and a
 *   `503` or no answer at all shows the unavailable one, both keeping what
 *   was typed; anything else (the next step, an ended interaction, a stale
 *   view) reloads the page, which reads the step as it now is. A form whose
 *   answer is no flat list of its fields says what to send: its
 *   `qauthAnswer()` returns the body (the profile page's script, #1506).
 * Without it every form still posts as a plain HTML form, and the auth server
 * answers with a `303`. A throttled or unavailable answer gets one too
 * (#1369): the page it leads to shows the same message above the step, from
 * the step read's notice (`StepNotice`), and the form comes back empty.
 */
export const SIGN_IN_SCRIPT_URL: string = signInScript;

/**
 * The URL of the profile page's script (`profile.js`), named in the head of
 * the `profile` step's page alone, before the sign-in script (#1506). It
 * fills each field marked `data-profile-field` with the value known of it,
 * from the personal data the sign-in script reads (`window.qauthPersonal`):
 * what the account has, what an upstream provider sent, or, after a refused
 * answer, what the person typed. A field the person filled in first keeps
 * what it holds. It marks its form `data-answer` and gives it `qauthAnswer()`,
 * so the sign-in script sends the values as the step's `values` map. In that
 * answer a blank field empties its value, once the page showed the values;
 * until then, or when they could not be read, a blank field is left out and
 * keeps the value it has. Without this script the form posts as a plain HTML
 * form, where the auth server takes every blank field as left out.
 */
export const PROFILE_SCRIPT_URL: string = profileScript;

/**
 * The URL of the bot challenge's script (`challenge.js`), named in the head of
 * the `captcha` step's page alone, the same way as the theme's (#644). It
 * solves the built-in proof of work (`provider` `pow`, #643) as the contract
 * states its rule (`PROOF_OF_WORK_RULE`, the reference solver
 * `solveProofOfWork` of `libs/shared/interaction-client`): it hashes
 * `<challenge>:<nonce>` with SHA-256 through Web Crypto, for the nonces 0, 1,
 * 2 and so on, 256 at a time, until a digest starts with at least
 * `difficulty` zero bits. It reads the puzzle from the form's `data-pow` and
 * `data-difficulty`, puts the nonce in the form's `captcha_token`, shows the
 * status line's done text (`data-done`) and enables the form's submit button,
 * which the person presses: the answer posts as a plain form. Without Web
 * Crypto, or on any error, it shows the page's error state
 * (`data-challenge-broken`) and leaves the button disabled. It is a file of
 * the realm origin, so the proxy's `script-src 'self'` runs it, and it asks
 * nothing of any other host (ADR-019 Decision 5).
 */
export const CHALLENGE_SCRIPT_URL: string = challengeScript;

/**
 * The URL of a hosted bot challenge's page script (`hosted-challenge.js`),
 * named in the head of the `captcha` step's page in place of the proof of
 * work's when the page frames a hosted provider's challenge (#1021, ADR-019
 * Decision 5). The provider's own script never runs on the realm origin: the
 * page frames the challenge host's one document (`server/challenge-frame.ts`,
 * the iframe marked `data-challenge-frame`), and this script talks to it with
 * `postMessage`:
 *
 * - It sends the frame its start, `{ type: 'qauth-challenge:start', provider,
 *   siteKey, theme }`, to the challenge host's origin alone (the origin of the
 *   iframe's `src`): when the frame says it is ready, and once as it runs, in
 *   case the frame was ready first. `provider` and `siteKey` are the iframe's
 *   `data-provider` and `data-site-key`, from the step's params; `theme` is
 *   the page's (`data-theme`, else the system's).
 * - It takes a message only when its source is that iframe's window and its
 *   origin the challenge host's: any other is dropped. A token that is not
 *   printable ASCII of 1 to 4096 characters (the step's answer) is refused as
 *   an error.
 * - A token goes into the form's `captcha_token` (the form marked
 *   `data-hosted-challenge`); the status line says it is done (`data-done`)
 *   and Continue is enabled, which the person presses: the answer posts as a
 *   plain form. An expired token empties the field and disables Continue
 *   again; an error, or a frame that says nothing within 15 seconds (refused
 *   by the policy, the challenge host down), shows the page's error state
 *   (`data-challenge-broken`). A height the frame asks for, 1 to 720 pixels,
 *   is set on the iframe through the CSSOM.
 *
 * A file of the realm origin, so the proxy's `script-src 'self'` runs it.
 */
export const HOSTED_CHALLENGE_SCRIPT_URL: string = hostedChallengeScript;

/**
 * The URL of a hosted bot challenge frame's script (`challenge-frame.js`),
 * which the frame's document names (`server/challenge-frame.ts`, #1021): a
 * file under `/ui/assets/` that the challenge host serves, as the realm host
 * does. It is the one script of the app that loads a provider's script:
 *
 * - It tells the page that frames it that it is ready, with nothing in the
 *   message, and takes the first start from that page (`window.parent`) alone,
 *   whose origin it answers to from then on. The challenge host's policy names
 *   the realm origins that may frame it (`frame-ancestors`).
 * - It knows the providers `HOSTED_CHALLENGE_PROVIDERS` lists: `turnstile`
 *   (`https://challenges.cloudflare.com`) and `hcaptcha`
 *   (`https://hcaptcha.com` and `https://*.hcaptcha.com`). For another name,
 *   or a site key that is not 1 to 256 letters, digits, dots, dashes or
 *   underscores, it says it failed.
 * - It loads the provider's script with explicit rendering, renders its widget
 *   with the site key and the page's theme, and tells the page the widget's
 *   token, that it expired or that it failed. It asks for the widget's
 *   height, and while hCaptcha shows its picture challenge for 600 pixels.
 *
 * The page sandboxes the frame (`allow-scripts allow-same-origin
 * allow-popups`): the challenge host keeps its own origin, which the providers
 * need, and neither it, the provider's frames inside it nor a window it opens,
 * which keeps the sandbox, can navigate the page or post a form.
 */
export const CHALLENGE_FRAME_SCRIPT_URL: string = challengeFrameScript;

/**
 * The URL of the code page's resend script (`resend.js`), named in the head of
 * the `email_code` step's page alone, after the sign-in script (#644). It
 * keeps the button marked `data-resend-after` ("Send a new code") disabled for
 * that many seconds, the read's `resend_after`, then enables it, drops its
 * `aria-describedby` and hides the line that says when it works
 * (`data-resend-wait`). A file of its own, so the sign-in pages that have no
 * code do not load it. Without JavaScript the button stays enabled, and the
 * engine answers a resend that is not due with the same step and no mail.
 */
export const RESEND_SCRIPT_URL: string = resendScript;

/**
 * The URL of the sign-out screen's script (`sign-out.js`), named in the head
 * of the `logout_confirm` step's page alone, the same way as the theme's
 * (#708). It reads the step's personal data from the Interaction API
 * (`GET /interaction/v1-rc.0/{id}/personal`, which needs the flow cookie):
 * the accounts signed in on this browser. It names the account the request
 * is for (the one marked `current`) in the line marked `data-personal-line`,
 * and, when the read lists one account alone, hides the button marked
 * `data-all-accounts` ("Sign out of all accounts on this browser"), which
 * would sign out the same one. The form still posts as a plain HTML form.
 * Without JavaScript the page names no account and keeps that button.
 */
export const SIGN_OUT_SCRIPT_URL: string = signOutScript;

/**
 * The URL of the account chooser's script (`select-account.js`), named in the
 * head of the `select_account` step's page alone, the same way as the theme's
 * (#658). It reads the step's personal data from the Interaction API
 * (`GET /interaction/v1-rc.0/{id}/personal`, which needs the flow cookie the
 * app never sees): the accounts signed in on this browser, each an
 * identifier, an opaque reference and whether the browser used it last. What
 * it does with it:
 *
 * - It draws one row per account in the list marked `data-chooser-list`, from
 *   the template marked `data-chooser-row`: the identifier as text, the
 *   reference in the row's `account` field, and an `aria-labelledby` that
 *   puts the account into the name of its "Sign out of this account". Each
 *   row stays a plain HTML form, which posts straight to the auth server.
 * - A read answered `410` has no account to choose: every one was signed out
 *   since, or the interaction is over, which the answer does not tell apart.
 *   So it sends "Use another account" as JSON, as its button would: the
 *   sign-in it starts replaces this page, or, when that is a `410` too, the
 *   page says the sign-in has ended (`data-chooser-ended`) and hides the
 *   rest.
 * - Any other answer, or none, shows the message of a list that could not be
 *   loaded (`data-chooser-failed`), with its link that loads the page again.
 *
 * Without JavaScript the page says why it lists nobody (`<noscript>`), and
 * "Use another account" posts as a plain form.
 */
export const SELECT_ACCOUNT_SCRIPT_URL: string = selectAccountScript;

/**
 * The URL of the error pages' copy script (`copy.js`), named in the head of
 * every error page the app draws (#708): `/ui/error`, the start page's error
 * pages, the not-found page and the request handler's. Where the browser has
 * the Clipboard API (a secure context), it shows each button marked
 * `data-copy-trace-id` (`ErrorPage`'s `copyable`); a press copies the text of
 * the `[data-trace-id]` element of the same line and writes the button's
 * `data-copied` ("Trace ID copied") into the line's status
 * (`role="status"`) for five seconds. Without it the button stays hidden,
 * and the trace id is still selected whole by one click.
 */
export const COPY_SCRIPT_URL: string = copyScript;

/**
 * The URL of the recovery codes page's script (`recovery-codes.js`), named in
 * the head of the `recovery_codes` step's page alone (#650), the same way as
 * the theme's. It reads the step's personal data from the Interaction API
 * (`GET /interaction/v1-rc.0/{id}/personal`, which needs the flow cookie),
 * which takes the set's codes: the auth server shows them once. It fills the
 * list marked `data-codes` and shows it; shows "Copy the codes"
 * (`data-copy-codes`), where the browser has the Clipboard API, which writes
 * the codes one per line and says so in the `data-codes-status` region, and
 * "Print the codes" (`data-print-codes`), which prints the codes alone (the
 * app stylesheet's print rule); and points "Download the codes"
 * (`data-download-codes`) at a file of the codes it read, since the server's
 * download would find them taken. When its read is refused with
 * `already_shown` (another tab, or a download first), it draws the page as a
 * reload would: the parts marked `data-codes-unshown` hidden and those marked
 * `data-codes-shown` shown. Leaving the page drops the codes from it, so a
 * page the browser keeps for "back" holds none. The form still posts as a
 * plain HTML form. Without JavaScript the page shows no code and no copy or
 * print; its download link reads them from the server instead.
 */
export const RECOVERY_CODES_SCRIPT_URL: string = recoveryCodesScript;

/**
 * The URL of the passkey screens' script (`passkey.js`), named in the head of
 * a page that holds a passkey control, after the sign-in script (#652): the
 * `webauthn_get` and `webauthn_create` steps' pages, and a page whose "Try
 * another way" lists a passkey. What it does:
 *
 * - It feature-detects WebAuthn (`PublicKeyCredential` and
 *   `navigator.credentials`). Without it, it does nothing: the controls
 *   marked `data-passkey-control` stay hidden and the notes marked
 *   `data-passkey-unsupported` stay shown, as they are without JavaScript,
 *   and the page's other ways are the way on. With it, it swaps the two.
 * - The options come from the engine, never from the page: a form marked
 *   `data-passkey="get"` or `"create"` carries the step's params as JSON in
 *   `data-options`, which the script decodes from base64url and hands to
 *   `navigator.credentials.get()` or `.create()` as they are; the RP ID is
 *   the engine's. A create's user entity and the passkeys to exclude are
 *   personal data, which the sign-in script reads with the flow cookie and
 *   keeps as `window.qauthPersonal`; the create button stays disabled until
 *   they are in, and shows `failed` when the read brought none.
 * - A press of the button (`data-passkey-start`) runs the ceremony, with the
 *   options' timeout as an abort signal, and shows its state in the form's
 *   elements marked `data-passkey-state`: `waiting` while the browser's
 *   prompt is open; then `cancelled` (the prompt was closed), `timeout` (it
 *   ran out of time) or `failed` (anything else). None of them dead-ends:
 *   the button stays, and so do the page's other ways.
 * - A credential is encoded as `PublicKeyCredential.toJSON()` does (which
 *   not every browser has) into the form's `webauthn_response`; a nickname
 *   field (`nickname`) is cleaned to what the contract takes and left out
 *   when empty; then the form is submitted, which the sign-in script sends
 *   as JSON once, with its throttled and unavailable messages.
 * - On a page with an `autocomplete="… webauthn"` field and a get form (the
 *   first sign-in page), where the browser has conditional mediation, it
 *   starts a conditional request, so the field's autofill lists the realm's
 *   passkeys; choosing one answers the step. A press of the button stops it
 *   first, and a failed press starts it again.
 *
 * It is a file of the realm origin, so the proxy's `script-src 'self'` runs
 * it with no nonce, and it asks nothing of any other host.
 */
export const PASSKEY_SCRIPT_URL: string = passkeyScript;

/**
 * The URL of the approval page's script (`approval.js`), named in the head of
 * the `approval` step's page alone, after the sign-in and the passkey scripts
 * (#622). What it does:
 *
 * - It draws the request from the step's personal data, which the sign-in
 *   script read with the flow cookie and keeps as `window.qauthPersonal`: the
 *   operation's headline, its id and its lines, each line from the page's
 *   template (`data-approval-field`), a change's value beside the one it
 *   replaces and an empty value as the page's "(empty)". Every string is set
 *   as text (`textContent`), never as markup. The requester's note goes in
 *   its own quotation (`data-approval-note`), captioned as the requester's
 *   words and apart from the operation; whether the reader filed the request
 *   (`ownRequest`) and how many approvals it needs and holds choose which of
 *   the page's lines show. Then it shows the operation, hides the note that
 *   says JavaScript shows it, and enables "Approve with a passkey", which the
 *   server drew disabled: no approval is given for an operation the page did
 *   not show. A read that brought no operation shows the page's error state
 *   (`data-approval-failed`) and leaves the button disabled.
 * - It counts the request's expiry down in whole minutes, in the page's
 *   language (`Intl.RelativeTimeFormat`), from the `<time>` the server drew
 *   with the interaction's `expiresAt`. Once it passes, it hides that line,
 *   shows the expired state (`data-approval-expired`) and disables "Approve".
 *
 * The passkey script runs the ceremony and the sign-in script sends the
 * answer, as on every passkey page. "Decline" and "Decide later" are plain
 * forms. A file of the realm origin, so the proxy's `script-src 'self'` runs
 * it, and it asks nothing of any host.
 */
export const APPROVAL_SCRIPT_URL: string = approvalScript;

/**
 * The URL of the admin enrolment page's script (`admin-enrolment.js`), named
 * in the head of `/ui/admin-enrolment` alone (#622). It reads the token of the
 * URL's fragment (`#token=…`), which no request carries, and takes the
 * fragment out of the address bar and the history entry
 * (`history.replaceState`), so the token is neither shown nor kept for
 * "back". It hides the note that says the page needs JavaScript; a token
 * that is missing, or holds anything but base64url characters, shows the
 * incomplete-link message (`data-enrolment-missing`) and nothing else. Else
 * it puts the token in the start form's hidden `token` and shows the form.
 * It never submits it: the person presses "Continue", so a link scanner that
 * runs the page's scripts starts nothing. The form posts as plain HTML to the
 * auth server's start, on the realm origin.
 */
export const ADMIN_ENROLMENT_SCRIPT_URL: string = adminEnrolmentScript;

/**
 * The URL of the wallet pages' script (`wallet.js`), named in the head of the
 * `wallet_presentation` and `wallet_result` steps' pages, after the sign-in
 * script (#620; ADR-013, ADR-019). What it does:
 *
 * - It acts only once the sign-in script has read the step's personal data
 *   (`window.qauthPersonal`), which needs the flow cookie. In a browser that
 *   did not start the interaction, or without an answer, the page keeps its
 *   buttons and answers nothing by itself.
 * - On the page that waits (a form marked `data-wallet="waiting"`), it hides
 *   the button that checks by hand (`data-wallet-check`). For a wallet on this
 *   device it gives the link marked `data-wallet-link` its address, the
 *   personal data's `invocation_uri`, shows it, and hides the note that says
 *   it needs the script (`data-wallet-no-link`).
 * - It then asks the Interaction API how the presentation stands
 *   (`GET /interaction/v1-rc.0/{id}/wallet-status`), every `data-poll`
 *   seconds, and nothing else: the status completes nothing. `ready` submits
 *   the form, which the sign-in script sends as JSON; `moved`, as once the
 *   wallet brought the browser back in another tab, reloads the page, which
 *   shows the step the interaction stands at now; so does an interaction that
 *   ended (two `410` answers in a row: an answer in progress may cause one).
 * - On the page after a sign-in the wallet completed in a tab of its own
 *   (`data-wallet="done"`), it submits the form at once, so the tab that
 *   started the sign-in goes on by itself.
 */
export const WALLET_SCRIPT_URL: string = walletScript;

/**
 * The URL of the device code page's script (`device-code.js`), named in the
 * head of the `device_code` step's page, after the sign-in script (#661). It
 * writes the code in capitals and in its two groups as it is typed
 * (`WDJB-MJHT`), keeping the caret where the person is typing; text an input
 * method composes, once it is done. Anything that is no code, such as a
 * digit, stays as it was typed, and the field's own rules say what is wrong.
 * The sign-in script sends the answer as JSON, with its throttled and
 * unavailable messages. Without JavaScript the field holds what was typed,
 * which the server reads the same.
 */
export const DEVICE_CODE_SCRIPT_URL: string = deviceCodeScript;

/**
 * The URL of the device confirmation page's script (`device-confirm.js`),
 * named in the head of the `device_confirm` step's page, after the sign-in
 * script (#661). What it does:
 *
 * - It draws where the request came from out of the step's personal data,
 *   which the sign-in script read with the flow cookie and keeps as
 *   `window.qauthPersonal`: the region and the country, by its name in the
 *   page's language (`Intl.DisplayNames`), the network's name and number, and
 *   the user agent. Every value is set as text (`textContent`), never as
 *   markup, and shows the row's line on who declared it. What the server does
 *   not know stays as the page drew it: unknown.
 * - It holds "Continue" back (`disabled`) until the rows are on the page, so
 *   nobody goes on without having had them to read. The consent page's script
 *   ({@link CONSENT_SCRIPT_URL}), which this page loads too, then holds it for
 *   one second more. "Deny" always works.
 * - A read that failed, or took more than ten seconds, shows the page's
 *   message (`data-device-failed`) with "Try again", which loads the page
 *   anew, and "Continue" stays held back: a request someone else started must
 *   not get past the check because the read was made to fail. An answer that
 *   comes late after all is shown, and lets "Continue" go.
 * - It hides the link to the same data as text (`data-device-text`), which is
 *   there for a page without JavaScript, and tells a screen reader when the
 *   rows are loading and when they are there (a `status` region).
 *
 * It never submits the form: the person presses one of its two buttons.
 */
export const DEVICE_CONFIRM_SCRIPT_URL: string = deviceConfirmScript;

/**
 * The URL of the consent page's script (`consent.js`, #630), which the device
 * confirmation page loads too, for its "Continue". What it does: it
 * holds "Allow" back (`aria-disabled`, its press ignored) until the page has been visible, with the
 * focus, for one second, and again each time the page loses either. A press
 * while "Allow" waits keeps it waiting for half a second more at least. So the
 * person has the page in front of them before they allow anything. The second
 * starts again when a page shows what the person must read first (a
 * `qauthshown` event on the window, `device-confirm.js`).
 *
 * "Deny" always works, and so does every other form of the page. A browser
 * that reports no focus for the page counts a press on it as one. "Allow"
 * keeps its place in the tab order, and the focus, while it waits. Without JavaScript both
 * buttons work at once.
 *
 * It never submits the form: the person presses one of its two buttons.
 */
export const CONSENT_SCRIPT_URL: string = consentScript;
