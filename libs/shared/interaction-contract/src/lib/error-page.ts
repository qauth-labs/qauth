import { CEREMONY_PAGE_PREFIX } from './identifiers';

/**
 * THE CEREMONY APP'S ERROR PAGE (#1106; ADR-019 Decisions 5 and 6, ADR-020
 * §3).
 *
 * Some endings leave no interaction for a ceremony page to read: the
 * callback of an upstream provider whose interaction expired, moved on or
 * belongs to another browser, an authorization request refused before any
 * sign-in began whose answer cannot go back to the client (#708, #1374), one
 * the authorization endpoint's rate limit refused (#1374), the pages an
 * RP-initiated logout ends on, the end of an admin enrolment (#621), the
 * end of an approval (#617), the end of a device code entry (#660) and the
 * end of an account ceremony no app started (#709).
 * A realm may name a page of its ceremony app for them, its
 * `ceremonyApp.errorPage` policy: a path on the realm origin under `/ui/`,
 * which the ceremony app serves as it serves `/ui/interaction/{id}`. With it
 * set, the auth server answers `303 See Other` to that path with the query
 * below, and renders no page of its own; without it, the auth server renders
 * its own page, as before, and answers a refused or rate-limited
 * authorization request with the OAuth error body in JSON, as before.
 *
 * Every refusal that leaves an interaction live goes back to that
 * interaction's ceremony page instead, as its step's `error`.
 */

/** The codes the error page is sent, with what each means. */
export const ERROR_PAGE_CODES = {
  interaction_expired:
    'An upstream provider sent the browser back for a sign-in with no interaction left to continue: it expired or ended, it moved on, or the browser is not the one that started it. Nothing was signed in, and nothing went to the client.',
  authorization_refused:
    'An authorization request was refused before any sign-in began, and its answer cannot go back to the client (RFC 6749 §4.1.2.1): `reason` says whether the client or the request is at fault. Nothing was signed in, and nothing went to the client.',
  too_many_requests:
    'An authorization request was refused because the browser’s address sent more of them than the authorization endpoint takes in its window (#1374). Nothing was signed in, and nothing went to the client: the person goes back to the app and starts again a few minutes later.',
  logout_refused:
    'An app’s sign-out request was refused: it named a return URI the app did not register, a client that is not the ID token hint’s audience, or a client that may not be used. Nothing was signed out.',
  logout_finished:
    'A sign-out ended with no app the browser is sent back to: `signed_out` says whether this browser now holds no session of the realm, `accounts` which accounts the person chose to sign out of, and `host`, when present, names the app the person would go back to, which the browser is not sent to because the operator did not set the app up.',
  admin_enrolment_refused:
    'An admin enrolment URL stored no passkey this time: its token is unknown, used, expired or damaged; its account is gone or disabled; passkey sign-in is off on the server (`WEBAUTHN_ENABLED`); or the enrolment was spent, expired or its account disabled or deleted before the passkey could be stored. Every one of these gets this code alone, so the page says only that the link registered no passkey. A URL refused while passkey sign-in is off works once it is on, until it expires; the operator who ran the break-glass CLI knows which case applies.',
  admin_enrolment_finished:
    'An admin enrolment ended: `enrolled` says whether the account’s first passkey was stored. With `true` the admin signs in with it from now on, and cannot approve another admin’s request for 7 days; with `false` the person cancelled, nothing was stored, and the URL works until it expires.',
  approval_refused:
    'An approval URL decided nothing: the approval is unknown, of another realm, not this account’s to approve, no longer pending or expired, the server cannot verify an approval yet, or the approval could no longer be given when the answer came. Every one of these gets this code alone, so an approval id cannot be probed. `operation_of=account` says the URL is that of a change a person asks for on their own account (#1665); there, `reason` tells the person who asked what their account lacks. `signed_in=false` says only that the browser held no session of the realm: the person signs in, then opens the URL again.',
  approval_finished:
    'An approval ended: `result` says how. `approved`: the approval was given, and the requester runs the operation once every approval it needs is in; with `operation_of=account`, the change a person asked for on their own account goes on where they started it (#1665). `denied`: the approval was declined for good, and the operation never runs with it. `cancelled`: the person decided nothing, and the approval stays pending until it expires.',
  device_finished:
    'A device code entry at `{issuer}/device` ended (RFC 8628 §3.3): `result` says how. `approved`: the person approved the request, and the device signs in at its next poll: the page tells the person to return to it. `denied`: the person denied it, and the device gets `access_denied`. `cancelled`: the person decided nothing, and the code may be entered again until it expires. `expired`: the code expired, or was used, before the decision. `refused`: the client may no longer be approved, and nothing was decided.',
  account_finished:
    'An account ceremony ended with no app to go back to: an account’s set-up or reset through a mailed link, or the link of a wallet credential. `result` says how. `signed_in`: the browser is signed in now, and the person goes on to the app they want to use. `closed`: the ceremony’s last page said how it ended, and nothing is left to do. `cancelled`: the person gave it up, and nothing was changed. `refused`: the link could no longer be used, and nothing was changed.',
} as const;

/** A code of {@link ERROR_PAGE_CODES}. */
export type ErrorPageCode = keyof typeof ERROR_PAGE_CODES;

/** The members of the error page's query, with what each holds. */
export const ERROR_PAGE_PARAMETERS = {
  code: 'Always: one of the codes. A page that does not know a code shows a general message.',
  trace_id:
    'The id the server logged the request that sent the browser here under, as a problem document’s `trace_id` (ADR-019 Decision 7): the page shows it, so an operator can find the request. Absent when that id is not one a `trace_id` can carry.',
  signed_out:
    'With `logout_finished`: `true` when this browser holds no session of the realm, `false` when it is still signed in: the person chose to stay or, with `accounts=one`, signed out of one account while another stays signed in.',
  host: 'With `logout_finished` and `signed_out=true`, at most: the host of the app’s registered return URI, in ASCII form, for a web app the operator did not set up. Text to show, never a link.',
  accounts:
    'With `logout_finished`, at most: `all`, with `signed_out=true`, when the person chose, at the confirm step, to sign out of every account on the browser, and every one of them was signed out; `one`, with `signed_out=false`, when they chose to sign out of the account the step showed, it was signed out, and another account stays signed in on the browser.',
  reason:
    'With `authorization_refused`: `client` when the `client_id` names no client this realm lets use the authorization endpoint (unknown, a Client ID Metadata Document that was refused, disabled or suspended, or not registered for the code flow; the page does not say which), `request` when the `redirect_uri` is not one the client registered, or not one its environment permits, or when `client_id` or `redirect_uri` is missing, repeated, malformed or over its bound (#1374). A request the endpoint refuses for another parameter comes here only when its client or its `redirect_uri` is refused, with that reason (#1374). With `approval_refused` and `operation_of=account`, at most (#1665): `passkey_required` when the account holds no passkey that can approve (none, or only ones added after a password-only sign-in, still in their waiting time), `account_not_verified` when the account is not a verified one, which a change of an agent needs (ADR-015 Decision 8). Absent otherwise: every other refusal is told alike, so an approval id cannot be probed.',
  enrolled:
    'With `admin_enrolment_finished`: `true` when the account’s first passkey was stored, `false` when the person cancelled.',
  signed_in:
    'With `approval_refused`: `false` when the browser held no session of the realm, `true` otherwise.',
  result:
    'With `approval_finished`: `approved`, `denied` or `cancelled`. With `device_finished`: `approved`, `denied`, `cancelled`, `expired` or `refused`. With `account_finished`: `signed_in`, `closed`, `cancelled` or `refused`.',
  operation_of:
    'With `approval_refused` and `approval_finished`: `account` when the approval is for a change the person asked for on their own account (#1665); absent for an admin’s.',
} as const;

/** A member of the error page's query. */
export type ErrorPageParameter = keyof typeof ERROR_PAGE_PARAMETERS;

/** The rules a page that serves the error page follows. */
export const ERROR_PAGE_RULES: readonly string[] = [
  `The page is a path of the ceremony app on the realm origin, under \`/ui/\` as \`${CEREMONY_PAGE_PREFIX}{interactionId}\` is. The realm names it in its \`ceremonyApp.errorPage\` policy; the policy takes nothing but such a path, so the auth server never sends the browser to another origin from it.`,
  'Every member of the query is display data, as anyone can write the same URL. The page trusts nothing navigational from it (ADR-019 Decision 5): it never builds a link or a redirect from `host` or any other member, and it shows each as text. It changes nothing and asks for nothing, so a forged query can only show a wrong message.',
  'The page reads no interaction: there is none to read, and no step to answer. The person’s way on is their own, such as going back to the app they came from; the realm’s brand `help` link says where to get help.',
];

/**
 * The error page as the published document and the docs page describe it:
 * what it is for, its query and its rules, in Markdown.
 */
export function errorPageDescription(): string {
  const code = (value: string) => `\`${value}\``;
  return [
    `Some endings leave no interaction for a ceremony page to read: an upstream provider's callback for an interaction that expired, moved on or belongs to another browser, an authorization request refused before any sign-in began whose answer cannot go back to the client (#708, #1374) or refused by the authorization endpoint's rate limit (#1374), the pages an RP-initiated logout ends on (#1106), the end of an admin enrolment, refused, finished or cancelled (#621), the end of an approval, refused, given, declined or cancelled (#617), the end of a device code entry, approved, denied, cancelled, expired or refused (#660), and the end of an account ceremony no app started (#709). A realm may name its ceremony app's error page for them, in its ${code('ceremonyApp.errorPage')} policy. With it set, the auth server answers ${code('303 See Other')} to that path with the query below and renders no page; without it, it renders its own page, save for a refused or rate-limited authorization request, which it answers with the OAuth error body in JSON. A refusal that leaves the interaction live goes back to the interaction's ceremony page instead, as its step's ${code('error')} with the refusing request's ${code('trace_id')}.`,
    [
      '| Code | Meaning |',
      '| ---- | ------- |',
      ...Object.entries(ERROR_PAGE_CODES).map(
        ([name, meaning]) => `| ${code(name)} | ${meaning} |`
      ),
    ].join('\n'),
    [
      '| Query member | Holds |',
      '| ------------ | ----- |',
      ...Object.entries(ERROR_PAGE_PARAMETERS).map(
        ([name, holds]) => `| ${code(name)} | ${holds} |`
      ),
    ].join('\n'),
    ERROR_PAGE_RULES.map((rule) => `- ${rule}`).join('\n'),
  ].join('\n\n');
}
