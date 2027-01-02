import {
  type AnswerEncoding,
  type EmailCodeSender,
  interactionPersonalView,
  interactionStepView,
  readInteractionAnswer,
  type RoundContext,
  type RoundResult,
  signInAuditEvent,
  type SignInEngine,
  StepAnswerError,
  WEBAUTHN_CREATE_STEP_URN,
} from '@qauth-labs/fastify-plugin-sign-in-engine';
import {
  BadRequestError,
  TooManyRequestsError,
} from '@qauth-labs/shared-errors';
import {
  ceremonyPagePath,
  type DeviceDetails,
  deviceDetailsFile,
  isLocaleTag,
  QR_CODE_LABEL,
  RECOVERY_CODES_CONTENT_DISPOSITION,
  recoveryCodesFile,
  RETRY_AFTER_MAX_SECONDS,
  type StepNotice,
  totpKeyFile,
  WALLET_QR_CODE_LABEL,
} from '@qauth-labs/shared-interaction-contract';
import type {
  FastifyError,
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
} from 'fastify';

import { env } from '../../config/env';
import {
  WALLET_LOGIN_STATUS_RATE_LIMIT,
  WALLET_LOGIN_STATUS_RATE_WINDOW_S,
} from '../constants';
import {
  accountCeremonies,
  accountRoundOf,
  cancelAccountInteraction,
  engineClientIdOf,
  finishAccountInteraction,
} from '../helpers/account-interaction';
import { accountPoliciesOf } from '../helpers/account-policies';
import {
  ACCOUNT_SETUP_STEP,
  type AccountSetupAnswer,
  type AccountSetupDependencies,
  type AccountSetupResult,
  decideAccountSetup,
} from '../helpers/account-setup';
import { accountEndUrl } from '../helpers/account-status';
import {
  ADMIN_ENROLMENT_STEP,
  adminEnrolmentEndUrl,
  type AdminEnrolmentResult,
  decideAdminEnrolment,
} from '../helpers/admin-enrolment';
import { UnsupportedMediaTypeError } from '../helpers/api-request-errors';
import {
  type ApprovalAnswer,
  type ApprovalEnding,
  approvalEnding,
  approvalEndUrl,
  approvalPersonalData,
  decideApproval,
} from '../helpers/approval-page';
import { withoutAction } from '../helpers/authorization-actions';
import {
  cancelAuthorization,
  CONSENT_STEP,
  type ConsentAnswer,
  finishAuthorization,
  finishConsent,
  switchedSignInStep,
} from '../helpers/authorization-interaction';
import { createBackgroundTasks } from '../helpers/background-tasks';
import {
  cancelDeviceInteraction,
  decideDeviceAnswer,
  DEVICE_CONFIRM_STEP,
  type DeviceAnswer,
  type DeviceOutcome,
  type DeviceSignIn,
  finishDeviceInteraction,
} from '../helpers/device-entry';
import {
  cancelLogout,
  finishLogout,
  LOGOUT_CONFIRM_STEP,
  type LogoutDecision,
} from '../helpers/end-session';
import type { EngineMailer } from '../helpers/engine-mail';
import {
  answerInteraction,
  type AnswerRefusal,
  cancelInteraction,
  continueAtStep,
  type InteractionAnswerTarget,
  type InteractionDecision,
  type InteractionState,
  type InteractionView,
  noteAnswerRefusal,
  readInteractionPersonalData,
  readInteractionStep,
  readRecoveryCodes,
  readTotpSetupKey,
  refuseForbidden,
  setInteractionLocale,
  type ShownOnceRead,
  type SwitchedSignInStart,
  switchInteractionUser,
} from '../helpers/interaction';
import {
  createInteractionEngines,
  decisionOf,
  requestRoundFlagsOf,
} from '../helpers/interaction-engines';
import {
  AlreadyShownError,
  ContentTooLargeError,
  InvalidAnswerError,
} from '../helpers/interaction-errors';
import { InteractionExpiredError } from '../helpers/interaction-expired';
import { restartNoticeOf } from '../helpers/interaction-outcomes';
import type {
  InteractionRequest,
  InteractionStep,
} from '../helpers/interaction-record';
import {
  eventClientIdOf,
  interactionIdHash,
  isInteractionId,
  PROFILE_STEP,
  SELECT_ACCOUNT_STEP,
} from '../helpers/interaction-record';
import { switchSignalOf } from '../helpers/interaction-switch';
import { leavingUrlOf, sendLeavePage } from '../helpers/leave-page';
import { newSignInRoundOf } from '../helpers/new-sign-in';
import { passkeyFirstStarter } from '../helpers/passkey-first';
import { ladderEndUserIp } from '../helpers/password-attempts';
import {
  createPeerAddressList,
  type PeerAddressList,
} from '../helpers/peer-address-list';
import { shownProfileStep } from '../helpers/profile-step';
import { encodeQrCode, renderQrCodeSvg } from '../helpers/qr-code';
import { readRealmPageSettings } from '../helpers/realm-brand';
import { comesFromRealmOrigin, type OriginRule } from '../helpers/realm-origin';
import {
  realmRateLimitKey,
  resolveRealmRateLimitMax,
} from '../helpers/realm-rate-limit';
import { buildRealmUrl } from '../helpers/realm-url';
import { requestRealm } from '../helpers/request-realm';
import { roundEnvironment } from '../helpers/round-limits';
import { serverPasswordPorts } from '../helpers/server-passwords';
import { rememberRegisteredBrowser } from '../helpers/sign-in-device';
import { recordSignIn, type SignInMethod } from '../helpers/sign-in-record';
import { finishHeldUpstreamLink } from '../helpers/upstream-links';
import {
  type UpstreamProviderCatalog,
  upstreamProviderCatalog,
} from '../helpers/upstream-providers';
import {
  decideUpstreamLinkChoice,
  UPSTREAM_LINK_STEP,
  type UpstreamStarted,
  upstreamStarter,
} from '../helpers/upstream-sign-in';
import { emitUserEvent } from '../helpers/user-events';
import {
  decideWalletAnswer,
  readWalletQrCode,
  readWalletStatus,
  type WalletAnswered,
  walletStateFor,
} from '../helpers/wallet-interaction';

/**
 * THE INTERACTION API (#616, ADR-019 Decision 6): the ten operations of
 * `/interaction/v1-rc.0` (`libs/shared/interaction-contract`), which the
 * ceremony app's pages call and a plain HTML form posts to.
 *
 * | Operation                    | Needs                                        |
 * | ---------------------------- | -------------------------------------------- |
 * | `GET  …/{id}`                | the id: the step, its CSRF value, no personal data |
 * | `GET  …/{id}/personal`       | not another origin, the flow cookie          |
 * | `GET  …/{id}/recovery-codes` | not another origin, the flow cookie          |
 * | `GET  …/{id}/qr-code`        | not another origin, the flow cookie          |
 * | `GET  …/{id}/totp-key`       | not another origin, the flow cookie          |
 * | `GET  …/{id}/device-details` | not another origin, the flow cookie          |
 * | `GET  …/{id}/wallet-status`  | not another origin, the flow cookie          |
 * | `POST …/{id}/answer`         | the realm origin, the flow cookie, the CSRF value |
 * | `POST …/{id}/cancel`         | the realm origin, the flow cookie, the CSRF value |
 * | `POST …/{id}/locale`         | the realm origin, the flow cookie, the CSRF value |
 *
 * An answer is checked in this order, and nothing of the sign-in engine runs
 * before all of it passes: the body's media type, its 64 KiB cap and its form
 * (no repeated field), the same origin (`Sec-Fetch-Site`, else `Origin`), the
 * body's bound for the step it names (16 KiB, 64 KiB for `webauthn_create`,
 * `admin_enrolment`, `account_setup` and `profile`),
 * the flow cookie, the step's CSRF value (`helpers/interaction.ts`), then the
 * answer against the step grammar. A request from another origin and a wrong CSRF value get one
 * generic `403`, audited as `request.csrf_rejected`. Then the engine runs one
 * round (`@qauth-labs/fastify-plugin-sign-in-engine`) and its result becomes
 * the next state. An answer to the consent step runs no round (#629): it
 * finishes the interaction, and `finishConsent` decides it for the scope set
 * the step showed. An answer to the `logout_confirm` step of an RP-initiated
 * logout (#675) runs no round either: it finishes the interaction, and
 * `finishLogout` ends the session, or not, as the person decided. An
 * answer to the `upstream_link` step (#670) is decided by the host too
 * (`decideUpstreamLinkChoice`): a new account, or the sign-in to the existing
 * one, whose rounds offer no reset, and no upstream provider but the realm's
 * others, which prove only an account that holds their identity (#1080).
 * When that sign-in finishes the interaction, the identity the provider
 * proved joins the account it signed in to (`finishHeldUpstreamLink`) before
 * the authorization request goes on; a refused link goes to its page, and
 * nothing goes to the client. An answer to the `approval` step (#617) runs no
 * round either: `decideApproval` gives or declines the approval the
 * interaction is for, and the interaction ends on the page that says which.
 * Nor does an answer to the account chooser, `select_account` (#657): the
 * account it names is resolved against the browser's session cookie
 * (`answerInteraction`), and the interaction finishes for that account's
 * session, with no sign-in and no password; the request is then decided for
 * it, as after any other finish. Nor does an answer to a wallet step (#620):
 * `decideWalletAnswer` starts a presentation, asks how it stands or goes on
 * after it, and a wallet on another device that proved the account completes
 * the sign-in there. A wallet on this device completes it on the return leg
 * instead (`interaction-wallet.ts`), and the answer that follows only goes on.
 *
 * An answer whose `type` is a switch signal (#619, `interaction-switch.ts`),
 * `add_account`, or `identifier` while the current step offers it as the
 * switch, is the user switch, "Use another account" or "Not you?"
 * (`switchInteractionUser`): it passes every check above, the flow cookie and
 * the CSRF value included, before anything else; a signal the step does not
 * offer, or a switch answer with another member than `type`, `csrf` and an
 * ignored `login_hint`, is `invalid_answer` and changes nothing. The switch
 * ends the interaction, "Not you?" signs the browser out of the account the
 * screen shows, and the result is the ceremony page of the new interaction
 * for the same request, built from the new record and the realm. An
 * `identifier` answer to a step that does not offer the switch, such as the
 * identifier step itself, is an ordinary answer to it.
 *
 * A JSON answer gets the next step view, or the final redirect, as JSON. A
 * form post gets `303 See Other` to the ceremony page of the interaction,
 * where the next step is read, or to a final redirect on the realm origin;
 * a final redirect that leaves the realm origin gets a page of the realm
 * origin that leads on there (`leave-page.ts`, #619), since the ceremony
 * page's `form-action 'self'` would block the `303`. The page needs no
 * JavaScript either way. A form post refused with `429` or `503` (the
 * answer's rate limit, the engine's throttle or a store it needs) gets `303`
 * back to the ceremony page too, once the realm origin, the flow cookie and
 * the CSRF value prove it (#1369): its refusal is kept for the next step read, which shows
 * it once as the notice `throttled`, with the wait as `retryAfter`, or
 * `unavailable`, so a page without JavaScript shows it on the step. Any other
 * form post, and every JSON answer, gets the problem document. Both targets are built from the interaction record and the
 * realm row, never from the request (`helpers/interaction-redirect.ts`), once
 * the authorization request it holds is checked again
 * (`helpers/authorization-interaction.ts`, #628).
 *
 * A new recovery-code set's codes are shown once (#650): the personal read
 * and the download (`…/recovery-codes`, a text file for a page without
 * JavaScript) share one take (`readInteractionPersonalData`), and a later
 * read of either gets `410 already_shown`. A `HEAD` takes nothing.
 *
 * The TOTP set-up's QR code (#654, `…/qr-code`) is an SVG image of the
 * step's `otpauth://` URI, drawn here from the personal data, and its key
 * (`…/totp-key`) is the secret as plain text, which a page without
 * JavaScript links to for manual entry: the page shows both, and the
 * ceremony app's server never reads the secret. The QR code of a
 * `wallet_presentation` step (#620) is drawn at the same path, from the
 * presentation request in progress. Another step gets `410 already_shown`.
 *
 * Where a device's request came from (#661, `…/device-details`) is the
 * `device_confirm` step's personal data as plain text, a labelled line each,
 * which the confirmation of a page without JavaScript links to. Another step
 * gets `410 already_shown`.
 *
 * The status of a wallet's presentation (#620, `…/wallet-status`) is what the
 * page asks while it waits. It completes nothing: once it is `ready`, the page
 * answers the step.
 *
 * The language choice (#1365, `…/locale`) is checked as a cancel is, the
 * language tag's form included, and then keeps the tag on the interaction
 * without answering its step (`setInteractionLocale`): every step read
 * returns it as `chosenLocale`, and the ceremony page shows itself in it. A
 * form post gets `303` back to the ceremony page; JSON gets the step as it
 * now is.
 *
 * Every response is `Cache-Control: no-store`, sends no CORS header (the
 * routes are on the `browser` surface, which the CORS plugin never answers)
 * and every error is a bare problem document, which names nothing about the
 * request (`isBareProblem`).
 *
 * The paths are written out, not built from `INTERACTION_API_PREFIX`, so the
 * docs site's endpoint-coverage guard sees them; `interaction-api.test.ts`
 * holds the two equal.
 */

/** An answer's body bound (ADR-017 Decision 7). */
export const ANSWER_BODY_LIMIT = 16 * 1024;

/**
 * The body bound of an answer to `webauthn_create` (ADR-017 Decision 7), which
 * the other large answers share ({@link LARGE_ANSWER_STEP_URNS}), and the
 * parser's.
 */
export const WEBAUTHN_CREATE_BODY_LIMIT = 64 * 1024;

/**
 * At most this many members in a form post: the `profile` step's (#1506), one
 * for each of a schema's 64 fields, beside `type` and `csrf`. No other step's
 * answer has more than a few.
 */
export const FORM_FIELD_LIMIT = 72;

/**
 * The longest member name a form post may carry: longer than any the grammar
 * declares, the longest being `values.` with a profile field's name of 64.
 */
export const FORM_FIELD_NAME_LIMIT = 72;

const FORM_MEDIA_TYPE = 'application/x-www-form-urlencoded';
const JSON_MEDIA_TYPE = 'application/json';

/** What the module's own parsers learned of a body: its encoding and its size in bytes. */
interface ParsedBody {
  readonly encoding: AnswerEncoding;
  readonly bytes: number;
}

/** Each parsed request's {@link ParsedBody}, kept beside the request. */
const parsedBodies = new WeakMap<FastifyRequest, ParsedBody>();

/**
 * A form post's members, as a null-prototype object of strings. A member
 * repeated, too many members or a name too long is refused: a form post
 * carries each member once (ADR-017 Decision 7).
 *
 * @throws InvalidAnswerError for a repeated member, too many, or a name too long
 */
export function parseAnswerForm(text: string): Record<string, string> {
  const fields: Record<string, string> = Object.create(null);
  let count = 0;
  for (const [name, value] of new URLSearchParams(text)) {
    count += 1;
    if (count > FORM_FIELD_LIMIT)
      throw new InvalidAnswerError('too many form fields');
    if (name.length > FORM_FIELD_NAME_LIMIT)
      throw new InvalidAnswerError('a field name too long');
    if (Object.hasOwn(fields, name))
      throw new InvalidAnswerError('a repeated form field');
    fields[name] = value;
  }
  return fields;
}

/**
 * The answers with 64 KiB bodies (ADR-017 Decision 7): those that carry a
 * passkey's attestation, and the profile details (#1506), which may hold 64
 * values of 255 characters.
 */
const LARGE_ANSWER_STEP_URNS: readonly unknown[] = [
  WEBAUTHN_CREATE_STEP_URN,
  ADMIN_ENROLMENT_STEP,
  ACCOUNT_SETUP_STEP,
  PROFILE_STEP,
];

/**
 * The bound of a body: 64 KiB for an answer to `webauthn_create`, to
 * `admin_enrolment` (#621) or to `account_setup` (#1388), whose passkey
 * registration carries the same attestation, and to `profile` (#1506), 16 KiB
 * for anything else (ADR-017 Decision 7). The parser already refused anything over 64 KiB.
 *
 * @throws ContentTooLargeError over the bound
 */
export function checkAnswerBodySize(body: unknown, bytes: number): void {
  const type =
    typeof body === 'object' && body !== null
      ? (body as Record<string, unknown>)['type']
      : undefined;
  const limit = LARGE_ANSWER_STEP_URNS.includes(type)
    ? WEBAUTHN_CREATE_BODY_LIMIT
    : ANSWER_BODY_LIMIT;
  if (bytes > limit) throw new ContentTooLargeError();
}

export { comesFromRealmOrigin } from '../helpers/realm-origin';

/** How a read treats what is shown once (#650): a `HEAD`, with no body, takes nothing. */
function shownOnceRead(request: FastifyRequest): ShownOnceRead {
  return request.method === 'HEAD' ? 'peek' : 'take';
}

/** Refuse the request with the generic `403` unless it comes from the realm origin. */
async function requireRealmOrigin(
  request: FastifyRequest,
  rule: OriginRule
): Promise<void> {
  if (!comesFromRealmOrigin(request.headers, requestRealm(request), rule)) {
    await refuseForbidden(request, 'origin');
  }
}

/**
 * The step read of a view: the contract's `Interaction`, with the client's
 * display data for a step that names its client (the consent step, #629),
 * the realm's profile fields for the `profile` step (#1506), and the realm's
 * brand and texts (#1599).
 *
 * @throws InteractionExpiredError for a consent step whose record holds no
 *   client, which no server of #629 writes: the contract requires `client`
 *   there, and the person must see who the client is (ADR-019 Decision 6)
 */
async function stepRead(request: FastifyRequest, view: InteractionView) {
  if (view.step.name === CONSENT_STEP && view.client === undefined) {
    throw new InteractionExpiredError();
  }
  const realmId = requestRealm(request).id;
  const [step, { brand, textOverrides }] = await Promise.all([
    shownProfileStep(request.server, realmId, view.step),
    readRealmPageSettings(request.server, realmId, view.step.name),
  ]);
  return {
    ...interactionStepView(step),
    csrf: view.csrf,
    ...(view.client === undefined ? {} : { client: view.client }),
    // The sign-in links an upstream account (#670): the screens say which.
    ...(view.upstreamLink === undefined
      ? {}
      : { upstreamLink: view.upstreamLink }),
    // Where a form answer that finishes sends the browser: the page allows it
    // in `form-action` (helpers/form-action.ts).
    ...(view.formAction === undefined ? {} : { formAction: view.formAction }),
    // Why the sign-in is back at its first step (#1081), or why a form post
    // was refused (#1369), on the one read that shows it.
    ...(view.notice === undefined ? {} : { notice: view.notice }),
    ...(view.retryAfter === undefined ? {} : { retryAfter: view.retryAfter }),
    // The request that refused the step (#1106), with its `error`: the page
    // shows it, so an operator can find that request in the log.
    ...(view.traceId === undefined ? {} : { trace_id: view.traceId }),
    // The language the person chose on a page of this interaction (#1365).
    ...(view.chosenLocale === undefined
      ? {}
      : { chosenLocale: view.chosenLocale }),
    brand,
    ...(textOverrides === undefined ? {} : { textOverrides }),
    expiresAt: new Date(view.deadline).toISOString(),
  };
}

/**
 * The body as the module's parsers left it, with how it came.
 *
 * @throws {UnsupportedMediaTypeError} when no parser ran: Fastify runs the
 *   handler without one only for a request with no `Content-Type` and no body
 */
function answerBodyOf(request: FastifyRequest): {
  readonly fields: unknown;
  readonly parsed: ParsedBody;
} {
  const parsed = parsedBodies.get(request);
  if (parsed === undefined)
    throw new UnsupportedMediaTypeError('An answer is JSON or a form post.');
  return { fields: request.body ?? {}, parsed };
}

/**
 * The answer members that carry a credential: a password, a one-time code of
 * any step, a recovery code, a passkey response (ADR-017 Decision 7's
 * credential rounds), and a device's user code, which can be guessed as well.
 * And where the wallet is (#620): that answer starts a presentation, which
 * stores a request and signs it, so it spends the sign-in form's budget as the
 * start of a wallet sign-in always has.
 */
const CREDENTIAL_MEMBERS: readonly string[] = [
  'password',
  'otp',
  'recovery_code',
  'webauthn_response',
  'user_code',
  'device',
];

/**
 * Whether a parsed answer body carries a credential: a member of
 * {@link CREDENTIAL_MEMBERS} at its top level, whatever step it names.
 */
export function carriesCredential(body: unknown): boolean {
  if (typeof body !== 'object' || body === null) return false;
  return CREDENTIAL_MEMBERS.some((name) => Object.hasOwn(body, name));
}

/** The suffix of an answer's rate-limit key when it carries a credential. */
const CREDENTIAL_BUCKET = ':credential';

/** The suffix of an answer's rate-limit key when it carries a new password to check. */
const NEW_PASSWORD_BUCKET = ':new_password';

/**
 * How many new passwords one address may have checked in
 * {@link NEW_PASSWORD_WINDOW_MS}. A refused one is offered again, so a person
 * may need a few; each costs the server a strength estimate.
 */
export const NEW_PASSWORD_LIMIT = 10;
const NEW_PASSWORD_WINDOW_MS = 60_000;

/** The members a language choice carries (#1365): its CSRF value and the tag, nothing else. */
const LOCALE_CHOICE_MEMBERS: readonly string[] = ['csrf', 'locale'];

/**
 * A language choice's members (#1365): the CSRF value, which is checked
 * later, and the tag, which must have the form the contract carries.
 *
 * @throws BadRequestError for another member, or a `locale` that is not a
 *   language tag in that form
 */
export function localeChoiceOf(fields: unknown): {
  readonly csrf: unknown;
  readonly locale: string;
} {
  if (
    typeof fields !== 'object' ||
    fields === null ||
    Array.isArray(fields) ||
    Object.keys(fields).some((name) => !LOCALE_CHOICE_MEMBERS.includes(name))
  ) {
    throw new BadRequestError(
      'A language choice carries its CSRF value and the language.'
    );
  }
  const locale = memberOf(fields, 'locale');
  if (!isLocaleTag(locale))
    throw new BadRequestError('The language is not a language tag.');
  return { csrf: memberOf(fields, 'csrf'), locale };
}

/** A member of a body read as an object; `undefined` for any other body. */
function memberOf(body: unknown, name: string): unknown {
  return typeof body === 'object' && body !== null && !Array.isArray(body)
    ? (body as Record<string, unknown>)[name]
    : undefined;
}

/** `interactionId` of the route's path. */
function interactionIdOf(request: FastifyRequest): string {
  return (request.params as { interactionId: string }).interactionId;
}

/** The window of `CEREMONY_APP_PEER_RATE_LIMIT`, which counts per minute. */
const CEREMONY_APP_PEER_WINDOW_MS = 60_000;

/** The ceremony app server's addresses (`CEREMONY_APP_PEERS`, #982), read once. */
let ceremonyAppPeerList: PeerAddressList | undefined;

/** {@link ceremonyAppPeerList}, built from the env on first use. */
function ceremonyAppPeers(): PeerAddressList {
  ceremonyAppPeerList ??= createPeerAddressList(env.CEREMONY_APP_PEERS);
  return ceremonyAppPeerList;
}

/**
 * Whether a step read counts per interaction (#982): its id is well formed
 * and its client address, `request.ip`, is one of the ceremony app server's
 * addresses the operator listed (`CEREMONY_APP_PEERS`). `request.ip` is the
 * TCP peer, or behind a proxy the address `TRUST_PROXY` resolves, so the
 * ceremony app server's own address and never the proxy's; no other
 * forwarded header is read for it.
 */
export function readsPerInteraction(
  request: FastifyRequest,
  peers: PeerAddressList = ceremonyAppPeers()
): boolean {
  return isInteractionId(interactionIdOf(request)) && peers.has(request.ip);
}

/**
 * The step read's rate-limit key (#982). The ceremony app's server reads the
 * step for every browser (ADR-019 Decision 6), so its address would put every
 * person signing in behind one bucket: a read from one of its listed
 * addresses ({@link readsPerInteraction}) counts per realm and interaction,
 * by the id's hash, as the record is kept, under
 * `CEREMONY_APP_PEER_RATE_LIMIT`. Every other read, and a junk id, which
 * never reaches Redis, counts per realm and address through
 * {@link realmRateLimitKey}, at the authorization endpoint's budget: one
 * address cannot spend a fresh bucket on each random id.
 */
export function interactionReadRateLimitKey(
  request: FastifyRequest,
  peers: PeerAddressList = ceremonyAppPeers()
): string {
  if (!readsPerInteraction(request, peers)) return realmRateLimitKey(request);
  return `${request.realm?.id ?? ''}:interaction:${interactionIdHash(interactionIdOf(request))}`;
}

/**
 * An answer's rate-limit key: {@link realmRateLimitKey} with the bucket the
 * parsed body falls in, {@link CREDENTIAL_BUCKET} when it carries a
 * credential, {@link NEW_PASSWORD_BUCKET} when it carries a new password and
 * `:step` otherwise.
 */
export function interactionAnswerRateLimitKey(request: FastifyRequest): string {
  const { body } = request;
  const bucket = carriesCredential(body)
    ? CREDENTIAL_BUCKET
    : typeof body === 'object' &&
        body !== null &&
        Object.hasOwn(body, 'new_password')
      ? NEW_PASSWORD_BUCKET
      : ':step';
  return `${realmRateLimitKey(request)}${bucket}`;
}

/** The rate-limit key of an address's posts of another origin, apart from every count of its own. */
export function interactionForeignPostRateLimitKey(
  request: FastifyRequest
): string {
  return `${realmRateLimitKey(request)}:foreign`;
}

/** The rate-limit key of every post of an address, counted before its body is read. */
export function interactionPostRateLimitKey(request: FastifyRequest): string {
  return `${realmRateLimitKey(request)}:post`;
}

/**
 * Answer a processed request: JSON gets the next step view or the final
 * redirect; a form post gets `303` to the ceremony page or to a final
 * redirect that stays on the realm origin. A form post whose final redirect
 * leaves the realm origin (the client's `redirect_uri`, an upstream provider,
 * a post-logout URI) gets a page of the realm origin that leads on there
 * instead (`leave-page.ts`, #619): a ceremony page's `form-action 'self'`
 * would block a `303` there in Chromium and WebKit.
 */
async function respond(
  request: FastifyRequest,
  reply: FastifyReply,
  encoding: AnswerEncoding,
  outcome: { readonly view: InteractionView } | { readonly location: string }
) {
  if ('location' in outcome) {
    if (encoding === 'form') {
      const leaving = leavingUrlOf(requestRealm(request), outcome.location);
      if (leaving !== undefined) return sendLeavePage(reply, leaving);
      return reply.redirect(outcome.location, 303);
    }
    return reply.send({ result: 'redirect', location: outcome.location });
  }
  if (encoding === 'form') return reply.redirect(ceremonyPageUrl(request), 303);
  return reply.send({
    result: 'step',
    interaction: await stepRead(request, outcome.view),
  });
}

/** The absolute URL of the interaction's ceremony page, on the realm's issuer. */
function ceremonyPageUrl(request: FastifyRequest): string {
  return buildRealmUrl(
    requestRealm(request),
    ceremonyPagePath(interactionIdOf(request))
  );
}

/**
 * What a refused form post's next step read says (#1369): `throttled` for a
 * `429`, with the wait its `Retry-After` names in whole seconds, at least one
 * and at most {@link RETRY_AFTER_MAX_SECONDS}; `unavailable` for a `503`.
 * `undefined` for any other status, for a `429` without a wait in seconds,
 * and for a request that is not a form post this module's parser read: a
 * JSON answer, or a request refused before its body was read.
 */
export function formAnswerRefusalOf(
  request: FastifyRequest,
  reply: FastifyReply,
  error: FastifyError | Error
): AnswerRefusal | undefined {
  if (parsedBodies.get(request)?.encoding !== 'form') return undefined;
  const status = (error as { statusCode?: unknown }).statusCode;
  if (status === 503) return { notice: 'unavailable' };
  if (status !== 429) return undefined;
  const header = reply.getHeader('retry-after');
  const raw = Array.isArray(header) ? header[0] : header;
  // The answer's rate limit and the engine send whole seconds; anything
  // else (an HTTP date, nothing) carries no wait the read could name.
  const seconds =
    typeof raw === 'number'
      ? raw
      : /^\d{1,10}$/.test(String(raw))
        ? Number(raw)
        : NaN;
  if (!Number.isFinite(seconds)) return undefined;
  return {
    notice: 'throttled',
    retryAfter: Math.min(
      RETRY_AFTER_MAX_SECONDS,
      Math.max(1, Math.ceil(seconds))
    ),
  };
}

/**
 * The answer route's error handler (#1369). A form post refused with `429`
 * or `503` ({@link formAnswerRefusalOf}) keeps its refusal for the next step
 * read (`noteAnswerRefusal`), once it proves what an answer proves: the
 * realm origin, checked first as the route checks it (#616), then the flow
 * cookie and the CSRF value. It then gets `303` back to the ceremony page,
 * which shows the refusal on the step: a page without JavaScript would
 * otherwise show the browser a problem document. The answer's rate limit
 * refuses before the route's own origin check runs, so this handler makes
 * it. Every other error, and a refusal that could not be kept, goes on to
 * the app's error handler as it is.
 */
async function answerErrorHandler(
  error: FastifyError,
  request: FastifyRequest,
  reply: FastifyReply
) {
  const refusal = formAnswerRefusalOf(request, reply, error);
  if (refusal === undefined) throw error;
  // Another origin's post keeps nothing, and is refused as it was.
  if (!comesFromRealmOrigin(request.headers, requestRealm(request), 'required'))
    throw error;
  let kept = false;
  try {
    kept = await noteAnswerRefusal(request, interactionIdOf(request), {
      csrf: memberOf(request.body, 'csrf'),
      refusal,
    });
  } catch (noteError) {
    request.log.warn(
      { err: noteError },
      'the refusal of a form answer was not kept'
    );
  }
  if (!kept) throw error;
  request.log.warn(
    { err: error, statusCode: error.statusCode, answerRefused: refusal.notice },
    'form answer refused: the next step read shows it'
  );
  // The `303` asks for no wait of its own: the page it leads to names it.
  reply.removeHeader('retry-after');
  return reply.redirect(ceremonyPageUrl(request), 303);
}

/**
 * An answer another answer to the same step beat: the turn was taken. A form
 * post goes back to the ceremony page, which reads the step as it now is; a
 * JSON answer gets that step at once.
 */
async function respondStale(
  request: FastifyRequest,
  reply: FastifyReply,
  encoding: AnswerEncoding
) {
  if (encoding === 'form') return reply.redirect(ceremonyPageUrl(request), 303);
  const view = await readInteractionStep(request, interactionIdOf(request), {
    takeNotice: true,
  });
  return respond(request, reply, encoding, { view });
}

/** A consent answer that finished its interaction: the step it answered, and what it said. */
interface AnsweredConsent {
  readonly step: InteractionStep;
  readonly answer: ConsentAnswer;
}

/**
 * Read an answer against the step it answers, by the step grammar.
 *
 * @throws InvalidAnswerError for an answer the grammar refuses
 */
function readAnswer(
  step: InteractionStep,
  answer: { readonly fields: unknown; readonly encoding: AnswerEncoding }
): ReturnType<typeof readInteractionAnswer> {
  try {
    return readInteractionAnswer(step, answer.fields, answer.encoding);
  } catch (error) {
    if (error instanceof StepAnswerError)
      throw new InvalidAnswerError(error.message);
    throw error;
  }
}

/**
 * Decide an answer to the consent step (#629): read it by the step grammar,
 * whose answer holds the decision and "remember" and nothing else, so no
 * answer can name a scope. The interaction then finishes, with nothing issued
 * yet: `finishConsent` decides the answer once it has ended, for the step the
 * interaction held, which `answered` keeps.
 */
function decideConsent(
  state: InteractionState,
  answer: { readonly fields: unknown; readonly encoding: AnswerEncoding },
  answered: (consent: AnsweredConsent) => void
): InteractionDecision {
  // A consent record from before #629 holds no client: the person was never
  // shown who it is, so nothing is decided for it (`stepRead`).
  if (state.client === undefined) throw new InteractionExpiredError();
  const read = readAnswer(state.step, answer);
  const { decision, remember } = read.answer as {
    decision: 'allow' | 'deny';
    remember: boolean;
  };
  answered({ step: state.step, answer: { decision, remember } });
  return { kind: 'finished' };
}

/**
 * Decide an answer to a logout's confirm step (#675): read it by the step
 * grammar, whose answer holds the decision and nothing else. The interaction
 * then finishes, with nothing ended yet: `finishLogout` decides once it has
 * ended, as a consent is decided.
 */
function decideLogout(
  state: Extract<InteractionState, { purpose: 'logout' }>,
  answer: { readonly fields: unknown; readonly encoding: AnswerEncoding },
  answered: (decision: LogoutDecision) => void
): InteractionDecision {
  // A logout's only step: anything else is a record no server writes.
  if (state.step.name !== LOGOUT_CONFIRM_STEP)
    throw new InteractionExpiredError();
  const read = readAnswer(state.step, answer);
  answered((read.answer as { decision: LogoutDecision }).decision);
  return { kind: 'finished' };
}

/**
 * Decide an answer to the account chooser (#657): read it by the step
 * grammar, whose answer holds the reference of one account, what to do with
 * it (go on with it, or sign the browser out of it, #658) and nothing else.
 * No engine round runs, and nobody signs in: the interaction resolves the
 * reference against the browser's session cookie once the turn is taken
 * (`answerInteraction`), and finishes for that account's session, or shows
 * the chooser again. When the browser holds no account any more, the next
 * step is the request's sign-in, as `/oauth/authorize` starts it.
 */
function decideAccountChoice(
  request: FastifyRequest,
  state: InteractionState,
  answer: { readonly fields: unknown; readonly encoding: AnswerEncoding },
  chose: () => void,
  signInStart: (held: InteractionRequest) => Promise<SwitchedSignInStart>
): InteractionDecision {
  // Only an authorization request's interaction shows the chooser: anything
  // else is a record no server writes.
  if (state.purpose !== 'authorization') throw new InteractionExpiredError();
  const { account, decision } = readAnswer(state.step, answer).answer as {
    account: string;
    decision: 'select' | 'sign_out';
  };
  chose();
  return {
    kind: 'choose_account',
    account,
    signOut: decision === 'sign_out',
    signInStep: () => signInStart(state.request),
  };
}

/**
 * Decide an answer: read it against the step it answers, run one round of
 * the engine, and turn its result into the interaction's next state. Runs
 * once the turn is taken: a refusal thrown here gives the turn back, so the
 * step and its CSRF value stay as they were. An answer to the consent step
 * runs no engine round ({@link decideConsent}), nor does one to a logout's
 * confirm step ({@link decideLogout}).
 */
/**
 * How the start a mailed pass carries finished (#637): the address the reset
 * proved or the registration took, the prefill of the sign-in it goes on to.
 * Absent for an account registered by passkey alone, which has none (#655).
 */
interface MailedPassFinish {
  readonly loginHint?: string;
}

/**
 * The method of a completed sign-in: an upstream provider when one proved the
 * account in an earlier round (#639); a passkey when the `amr` holds `pop`,
 * which only a passkey assertion adds (#651), alone or after the password
 * (the downgrade rule); else the password.
 */
export function signedInMethodOf(
  verified: readonly { readonly step: string }[],
  amr: readonly string[]
): 'password' | 'upstream' | 'passkey' {
  if (verified.some((step) => step.step === 'upstream')) return 'upstream';
  return amr.includes('pop') ? 'passkey' : 'password';
}

async function decideAnswer(
  request: FastifyRequest,
  reply: FastifyReply,
  engine: SignInEngine,
  sendCode: EmailCodeSender,
  mailer: EngineMailer,
  answer: {
    readonly fields: unknown;
    readonly encoding: AnswerEncoding;
    readonly receivedAt: number;
  },
  state: InteractionState,
  answered: {
    readonly consent: (consent: AnsweredConsent) => void;
    readonly logout: (decision: LogoutDecision) => void;
    /** An upstream provider the answer picked, and where the browser goes (#639). */
    readonly upstream: (started: UpstreamStarted) => void;
    /**
     * The sign-in completed: whether an upstream provider proved the account
     * (#639), or a wallet's credential did (#620), for `user.signed_in`.
     */
    readonly signedIn: (how: SignInMethod) => void;
    /**
     * The interaction finishes with no sign-in left to record (#620): a
     * wallet's return leg recorded it, or a wallet link is over.
     */
    readonly concluded: WalletAnswered['concluded'];
    /**
     * The next step's notice, for the result of a JSON answer to show: the
     * engine ended the transaction and the sign-in went back to its first
     * step (#1081), and why; or the answer took a recovery code (#650). A
     * form post's next state keeps it for the next step read instead.
     */
    readonly noticed: (notice: StepNotice) => void;
    /** How an admin enrolment's answer ended it (#621), for the page it ends on. */
    readonly adminEnrolment: (
      result: Exclude<AdminEnrolmentResult, 'cancelled'>
    ) => void;
    /** How an approval's answer ended it (#617), for the page it ends on. */
    readonly approval: (result: Exclude<ApprovalEnding, 'cancelled'>) => void;
    /** How an account set-up's answer ended it (#1388), for where the browser goes. */
    readonly accountSetup: (
      result: Exclude<AccountSetupResult, { readonly kind: 'cancelled' }>
    ) => void;
    /** The answer chose an account at the account chooser (#657): nobody signs in. */
    readonly accountChoice: () => void;
    /** What a device code entry's answer asks for next (#660). */
    readonly device: (outcome: DeviceOutcome) => void;
    /**
     * The start a mailed pass carries finished (#637): the address the reset
     * proved or the registration took, for the sign-in it goes on to.
     */
    readonly mailedPass: (finished: MailedPassFinish) => void;
  },
  catalog: UpstreamProviderCatalog,
  setup: AccountSetupDependencies,
  signInStart: (held: InteractionRequest) => Promise<SwitchedSignInStart>
): Promise<InteractionDecision> {
  if (state.purpose === 'admin_enrolment') {
    // The enrolment of an admin account (#621) runs no engine round: its one
    // step registers the account's first passkey, and nobody signs in.
    const read = readAnswer(state.step, answer);
    const { webauthn_response: response } = read.answer as {
      webauthn_response: string;
    };
    return decideAdminEnrolment(
      request.server,
      request,
      state,
      response,
      answered.adminEnrolment,
      mailer
    );
  }
  if (state.purpose === 'account_setup') {
    // The set-up of an account an admin created (#1388) runs no engine
    // round: its one step stores the account's first password or passkey,
    // through the engine's own password check, and nobody signs in.
    const read = readAnswer(state.step, answer);
    return decideAccountSetup(
      request.server,
      request,
      state,
      read.answer as AccountSetupAnswer,
      answered.accountSetup,
      setup
    );
  }
  if (state.purpose === 'approval') {
    // An approval, an admin's (#617) or a person's own (#1665), runs no engine
    // round: its one step gives or declines the approval, and nobody signs in.
    const read = readAnswer(state.step, answer);
    return decideApproval(
      request.server,
      request,
      reply,
      state,
      read.answer as ApprovalAnswer,
      answered.approval
    );
  }
  if (state.purpose === 'device') {
    // The device code entry (#660) runs no engine round: its steps find the
    // device authorization a user code names, confirm the device and consent,
    // for the browser's session; nobody signs in.
    const read = readAnswer(state.step, answer).answer as Record<
      string,
      unknown
    >;
    const given: DeviceAnswer =
      state.step.name === CONSENT_STEP
        ? {
            step: 'consent',
            decision: read['decision'] as 'allow' | 'deny',
            remember: read['remember'] === true,
          }
        : 'user_code' in read
          ? { step: 'device_code', userCode: read['user_code'] as string }
          : {
              step: 'device_confirm',
              decision: read['decision'] as 'confirm' | 'deny',
            };
    return decideDeviceAnswer(request, reply, state, given, answered.device);
  }
  if (state.purpose === 'logout')
    return decideLogout(state, answer, answered.logout);
  if (state.step.name === CONSENT_STEP)
    return decideConsent(state, answer, answered.consent);
  if (state.step.name === SELECT_ACCOUNT_STEP) {
    return decideAccountChoice(
      request,
      state,
      answer,
      answered.accountChoice,
      signInStart
    );
  }
  const read = readAnswer(state.step, answer);
  // The sign-in to the account an upstream identity joins (#670): the
  // person proves the account with its own factors, afresh.
  const signingInToLink =
    state.purpose !== 'mailed_pass' &&
    state.upstreamLink?.state === 'signing_in';
  const realmId = requestRealm(request).id;
  // The engine counts by the client id as it is; an event carries it only
  // when the envelope's bound allows (a CIMD URL can be longer).
  const eventClientId = eventClientIdOf(state);
  const engineClientId = engineClientIdOf(state);
  // The round limits' environment (#636; ADR-008 §5): development relaxes them.
  const environment = await roundEnvironment(
    request.server,
    requestRealm(request),
    engineClientId
  );
  // Whether it must be a new sign-in, which a provider's session is not.
  const newSignIn =
    state.purpose === 'mailed_pass'
      ? {}
      : await newSignInRoundOf(request.server, requestRealm(request), state);
  const context = (
    receivedAt: number,
    { linking }: { readonly linking: boolean } = { linking: signingInToLink }
  ): RoundContext => ({
    realm: { id: realmId },
    client: { id: engineClientId },
    // What the request asked for: a registration, the switch between a
    // sign-in and a registration, a fresh sign-in, the provider a link
    // withholds. Every sign-in of an account interaction is a fresh one too
    // (#844).
    ...requestRoundFlagsOf(state, linking),
    ...(state.purpose === 'account' ? accountRoundOf(state.request) : {}),
    ...newSignIn,
    ...(linking ? { newSignIn: true } : {}),
    receivedAt,
    ...ladderEndUserIp(request),
    environment,
    sendCode,
    // A pick of an upstream provider (#639) starts it, bound to this
    // interaction once the round's state is written. On a sign-in to link an
    // upstream account (#670) the callback takes another provider only as proof of an
    // account that already holds the identity it proves. The start a mailed
    // pass carries (#637) is a reset or a registration, which no provider
    // proves: it offers none.
    ...(state.purpose === 'mailed_pass'
      ? {}
      : {
          startUpstream: upstreamStarter(
            request.server,
            request,
            catalog,
            {
              interactionId: interactionIdOf(request),
              revision: state.revision + 1,
              newSignIn: newSignIn.newSignIn === true || linking,
            },
            answered.upstream
          ),
        }),
    audit: async (record) => {
      const event = signInAuditEvent(record);
      await emitUserEvent(request, event.type, event.data, {
        realmId,
        clientId: eventClientId,
        userId: event.userId,
        actor: 'user',
      });
    },
  });
  const answeredType = memberOf(answer.fields, 'type');
  const walletState = walletStateFor(state, answeredType);
  if (walletState !== undefined) {
    // A sign-in with a wallet, or the link of one (#620): no engine round
    // runs, but for the way back to the sign-in's first step.
    return decideWalletAnswer(request.server, request, reply, {
      interactionId: interactionIdOf(request),
      state: walletState,
      type: answeredType,
      given: read.answer as Record<string, unknown>,
      restart: async () =>
        decisionOf(
          reply,
          await engine.advance(null, null, context(Date.now())),
          answer.receivedAt
        ),
      complete: (proof) =>
        engine.completeWallet(proof, context(answer.receivedAt)),
      answered,
      mailer,
    });
  }
  if (
    state.purpose !== 'mailed_pass' &&
    state.step.name === UPSTREAM_LINK_STEP
  ) {
    // The choice of #670: a new account, or the existing one.
    return decideUpstreamLinkChoice(request.server, request, reply, {
      engine,
      catalog,
      state,
      decision: (read.answer as { decision: 'create' | 'link' }).decision,
      receivedAt: answer.receivedAt,
      context,
      signedIn: () => answered.signedIn({ method: 'upstream' }),
    });
  }
  let result: RoundResult = await engine.advance(
    state.signInTransaction,
    {
      step: answeredType as string,
      fields: answer.fields,
      encoding: answer.encoding,
    },
    context(answer.receivedAt)
  );
  let notice: StepNotice | undefined;
  if (result.kind === 'step' && result.recoveryCodeUsed === true) {
    // The answer took a recovery code (#650): the next step says so once,
    // above it. The port's mail has told the account. A code that completes
    // the sign-in leaves the notice to the request's next interaction, such
    // as the consent (`answerInteraction`'s continuation).
    notice = 'recovery_code_used';
  } else if (
    result.kind === 'refused' &&
    result.reason === 'transaction_ended'
  ) {
    // The engine ended its transaction: the fifth wrong code burned it,
    // another account answered, or it outlived its age or could not be
    // read. The sign-in starts again at its first step, within the same
    // interaction, with a notice of why (#1081) that names no account.
    notice = restartNoticeOf(result.cause);
    result = await engine.advance(null, null, context(Date.now()));
  } else if (
    result.kind === 'redirect' &&
    state.signInTransaction?.flow === 'reset'
  ) {
    // A password reset needs a step these pages cannot ask for yet: the
    // account holds an authenticator (a passkey, TOTP) no registered step
    // proves (#642; ADR-017 Decision 8). Email never stands in for it, so the
    // reset ends as an expired interaction does, and nothing was changed.
    throw new InteractionExpiredError();
  } else if (
    result.kind === 'complete' &&
    result.signIn.registered !== true &&
    result.signIn.recovered !== true
  ) {
    // A sign-in an upstream provider or a wallet (#620) proved, that a later
    // step (a code) completed here: the provider, or the wallet, is how the
    // person signed in. A registration (#640) and a password reset (#642)
    // sign nobody in.
    const { wallet } = result.signIn;
    answered.signedIn(
      wallet !== undefined
        ? { method: 'wallet', verifierProfile: wallet.verifierProfile }
        : {
            method: signedInMethodOf(
              state.signInTransaction?.verified ?? [],
              result.signIn.amr ?? []
            ),
          }
    );
  }
  if (state.purpose === 'mailed_pass' && result.kind === 'complete') {
    // The start a mailed pass carries finished (#637): the reset or the
    // registration, which signed nobody in, goes on to a sign-in with the
    // address it proved.
    const { identifier } = result.signIn;
    answered.mailedPass(
      identifier === undefined ? {} : { loginHint: identifier }
    );
  }
  if (
    state.purpose === 'mailed_pass' &&
    state.request.flow === 'register' &&
    result.kind === 'redirect'
  ) {
    // An account holds the address now, which none did when the pass was
    // mailed: once its mailbox is proved, the registration has no first
    // factor it may offer (MAILED_PASS_REGISTRATION_STEPS), and nothing was
    // created. The start ends, and the person signs in to that account, the
    // address filled in (#637).
    const identifier = state.signInTransaction?.identifier;
    answered.mailedPass(
      identifier === undefined ? {} : { loginHint: identifier }
    );
    return { kind: 'finished' };
  }
  const decision = decisionOf(reply, result, answer.receivedAt);
  if (notice === undefined || decision.kind !== 'step') return decision;
  // The notice is shown once: by the JSON answer's result, or, after a form
  // post's 303, by the next step read, which takes it from the record.
  answered.noticed(notice);
  return answer.encoding === 'form'
    ? { ...decision, restartNotice: notice }
    : decision;
}

export default async function (fastify: FastifyInstance) {
  const engines = createInteractionEngines(fastify);
  const catalog = upstreamProviderCatalog(fastify);
  // The sign-in an account set-up hands over to (#1388). Its engines' mail
  // registers a hook, so its tasks are made here.
  const ceremonies = accountCeremonies(fastify, createBackgroundTasks(fastify));
  // The passkey-first start of a sign-in for another account, as at
  // `/oauth/authorize` (#651).
  const passkeyFirst =
    fastify.passkeySignIn === true
      ? passkeyFirstStarter(fastify, createBackgroundTasks(fastify))
      : undefined;
  // The sign-in a device code entry needs again (#660): its session ended
  // meanwhile, or is too old for what the consent grants. It carries the code
  // entry, which starts over once it finishes.
  const deviceSignIn: DeviceSignIn = (request, reply, entry) =>
    ceremonies.start(request, reply, {
      device: {
        ...(entry.userCode === undefined ? {} : { userCode: entry.userCode }),
        ...(entry.clientId === undefined ? {} : { clientId: entry.clientId }),
        ...(entry.newSignIn === undefined
          ? {}
          : { newSignIn: entry.newSignIn }),
      },
      ...(entry.secrets === undefined ? {} : { secrets: entry.secrets }),
    });
  // A reset through a link (#1388) writes through the engines' reset.
  const setup: AccountSetupDependencies = {
    passwords: serverPasswordPorts(fastify),
    resets: engines.linkResets,
    mailer: engines.mailer,
  };

  // The module's own body parsers: JSON and a plain form post, nothing else
  // (another media type is 415). Each keeps the body's size for the bound of
  // its step, and the form parser refuses a repeated member. Registered in
  // this module only.
  fastify.removeAllContentTypeParsers();
  const parseJson = fastify.getDefaultJsonParser('error', 'error');
  fastify.addContentTypeParser(
    JSON_MEDIA_TYPE,
    { parseAs: 'buffer' },
    (request, body, done) => {
      const buffer = body as Buffer;
      parsedBodies.set(request, { encoding: 'json', bytes: buffer.length });
      // Answers through `done`; only a parser that takes none returns a promise.
      void parseJson(request, buffer.toString('utf8'), done);
    }
  );
  fastify.addContentTypeParser(
    FORM_MEDIA_TYPE,
    { parseAs: 'buffer' },
    (request, body, done) => {
      const buffer = body as Buffer;
      parsedBodies.set(request, { encoding: 'form', bytes: buffer.length });
      try {
        done(null, parseAnswerForm(buffer.toString('utf8')));
      } catch (error) {
        done(error as Error, undefined);
      }
    }
  );
  fastify.addContentTypeParser('*', (_request, _payload, done) => {
    done(
      new UnsupportedMediaTypeError('An answer is JSON or a form post.'),
      undefined
    );
  });

  // Nothing of an interaction is kept by a cache: a step view carries a CSRF
  // value, the personal read personal data, and a redirect the next page.
  fastify.addHook('onSend', async (_request, reply, payload) => {
    reply.header('Cache-Control', 'no-store');
    return payload;
  });

  // The authorization endpoint's budget, with its environment-aware cap
  // (ADR-008 §5): a page reads once per step, and answers a step that
  // carries no credential once.
  const authorizeMax = (request: FastifyRequest) =>
    resolveRealmRateLimitMax(request.realm, {
      lenientMax: env.AUTHORIZE_RATE_LIMIT_LENIENT,
      strictMax: env.AUTHORIZE_RATE_LIMIT,
    });
  // A step read in two budgets (#982): one from a listed ceremony app peer
  // counts per interaction under CEREMONY_APP_PEER_RATE_LIMIT, per minute;
  // any other counts per address at the authorization endpoint's budget. See
  // interactionReadRateLimitKey.
  const stepReadRateLimit = {
    keyGenerator: interactionReadRateLimitKey,
    max: (request: FastifyRequest) =>
      readsPerInteraction(request)
        ? (env.CEREMONY_APP_PEER_RATE_LIMIT ?? authorizeMax(request))
        : authorizeMax(request),
    timeWindow: (request: FastifyRequest) =>
      readsPerInteraction(request)
        ? CEREMONY_APP_PEER_WINDOW_MS
        : env.AUTHORIZE_RATE_WINDOW * 1000,
  };
  const personalReadRateLimit = {
    max: authorizeMax,
    timeWindow: env.AUTHORIZE_RATE_WINDOW * 1000,
    keyGenerator: realmRateLimitKey,
  };
  // A page waiting for a wallet asks every few seconds (#620): a budget sized
  // for that, of its own. See WALLET_LOGIN_STATUS_RATE_LIMIT.
  const walletStatusRateLimit = {
    max: WALLET_LOGIN_STATUS_RATE_LIMIT,
    timeWindow: WALLET_LOGIN_STATUS_RATE_WINDOW_S * 1000,
    keyGenerator: realmRateLimitKey,
  };
  // An answer per address, in three buckets read once the body is parsed: one
  // that carries a credential spends the sign-in's own budget
  // (`LOGIN_RATE_LIMIT`), one with a new password a budget of its own
  // (`NEW_PASSWORD_LIMIT`), and any other answer, such as the identifier
  // before a password, the authorization endpoint's.
  const answerRateLimit = {
    hook: 'preHandler' as const,
    keyGenerator: interactionAnswerRateLimitKey,
    max: (request: FastifyRequest, key: string) =>
      key.endsWith(CREDENTIAL_BUCKET)
        ? env.LOGIN_RATE_LIMIT
        : key.endsWith(NEW_PASSWORD_BUCKET)
          ? NEW_PASSWORD_LIMIT
          : authorizeMax(request),
    timeWindow: (_request: FastifyRequest, key: string) =>
      key.endsWith(CREDENTIAL_BUCKET)
        ? env.LOGIN_RATE_WINDOW * 1000
        : key.endsWith(NEW_PASSWORD_BUCKET)
          ? NEW_PASSWORD_WINDOW_MS
          : env.AUTHORIZE_RATE_WINDOW * 1000,
  };
  // Every post of an address, counted before its body is read: twice what the
  // three buckets together let through in the authorization endpoint's window,
  // so a person meets a bucket's limit and never this one. None where no rate
  // limiter is registered (RATE_LIMIT_ENABLED=false).
  const windowsOf = (windowMs: number) =>
    Math.max(1, Math.ceil((env.AUTHORIZE_RATE_WINDOW * 1000) / windowMs));
  const postsByAddress =
    typeof fastify.createRateLimit === 'function'
      ? fastify.createRateLimit({
          max: (request: FastifyRequest) =>
            2 *
            (authorizeMax(request) +
              env.LOGIN_RATE_LIMIT * windowsOf(env.LOGIN_RATE_WINDOW * 1000) +
              NEW_PASSWORD_LIMIT * windowsOf(NEW_PASSWORD_WINDOW_MS)),
          timeWindow: env.AUTHORIZE_RATE_WINDOW * 1000,
          keyGenerator: interactionPostRateLimitKey,
        })
      : undefined;
  const countPost = async (
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> => {
    if (postsByAddress === undefined) return;
    const count = await postsByAddress(request);
    if (!count.isAllowed && count.isExceeded) {
      reply.header('retry-after', String(count.ttlInSeconds));
      throw new TooManyRequestsError();
    }
  };
  // A post of another origin is refused before any count of the address: a page
  // elsewhere can make a browser send one, and it must not use up what the
  // person's own answers need. Such posts have a count of their own, past which
  // they are refused with nothing recorded.
  const foreignPosts =
    typeof fastify.createRateLimit === 'function'
      ? fastify.createRateLimit({
          max: authorizeMax,
          timeWindow: env.AUTHORIZE_RATE_WINDOW * 1000,
          keyGenerator: interactionForeignPostRateLimitKey,
        })
      : undefined;
  const requireOwnPost = async (
    request: FastifyRequest,
    reply: FastifyReply
  ): Promise<void> => {
    if (
      comesFromRealmOrigin(request.headers, requestRealm(request), 'required')
    )
      return;
    const count = await foreignPosts?.(request);
    if (count !== undefined && !count.isAllowed && count.isExceeded) {
      reply.header('retry-after', String(count.ttlInSeconds));
      throw new TooManyRequestsError();
    }
    await refuseForbidden(request, 'origin');
  };
  const contract =
    'The Interaction API v1-rc.0 (ADR-019 Decision 6); its contract, with every step’s schema, is the document at /interaction/v1-rc.0/openapi.json.';

  fastify.get(
    '/interaction/v1-rc.0/:interactionId',
    {
      schema: {
        description: `Read the current step: the step, the alternatives and their params, a CSRF value for one answer and the realm's brand. The interaction id alone is enough; no personal data. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [410, 429],
      },
      config: { surface: 'browser', rateLimit: stepReadRateLimit },
    },
    async (request, reply) => {
      const view = await readInteractionStep(
        request,
        interactionIdOf(request),
        {
          takeNotice: true,
        }
      );
      return reply.send(await stepRead(request, view));
    }
  );

  fastify.get(
    '/interaction/v1-rc.0/:interactionId/personal',
    {
      schema: {
        description: `Read the personal data of the current step. Needs the flow cookie; refused from another origin. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [403, 410, 429],
      },
      config: { surface: 'browser', rateLimit: personalReadRateLimit },
    },
    async (request, reply) => {
      await requireRealmOrigin(request, 'unless_absent');
      // A new recovery-code set's codes go to the first read (#650); a HEAD,
      // whose answer has no body, takes nothing.
      const personal = await readInteractionPersonalData(
        request,
        interactionIdOf(request),
        {
          shownOnce: shownOnceRead(request),
        }
      );
      // An approval's personal data is the stored approval's, read now (#617).
      const data =
        personal.approval === undefined
          ? personal.data
          : await approvalPersonalData(
              fastify,
              request,
              reply,
              personal.approval
            );
      return reply.send(interactionPersonalView(personal.current, data));
    }
  );

  fastify.get(
    '/interaction/v1-rc.0/:interactionId/recovery-codes',
    {
      schema: {
        description: `Download the codes of a new recovery-code set as a text file, one per line (#650), for a page without JavaScript. The first of this read and the personal read takes the codes, and a later one gets 410 \`already_shown\`; a HEAD takes nothing. Needs the flow cookie; refused from another origin. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [403, 410, 429],
      },
      config: { surface: 'browser', rateLimit: personalReadRateLimit },
    },
    async (request, reply) => {
      await requireRealmOrigin(request, 'unless_absent');
      const codes = await readRecoveryCodes(
        request,
        interactionIdOf(request),
        shownOnceRead(request)
      );
      return reply
        .header('Content-Type', 'text/plain; charset=utf-8')
        .header('Content-Disposition', RECOVERY_CODES_CONTENT_DISPOSITION)
        .send(recoveryCodesFile(codes));
    }
  );

  fastify.get(
    '/interaction/v1-rc.0/:interactionId/qr-code',
    {
      schema: {
        description: `Draw the QR code of the current step as an SVG image: the \`totp_setup\` step's \`otpauth://\` URI (#654), or the presentation request of a \`wallet_presentation\` step whose wallet is on another device (#620). For a page without JavaScript. Another step gets 410 \`already_shown\`. Needs the flow cookie; refused from another origin. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [403, 410, 429],
      },
      config: { surface: 'browser', rateLimit: personalReadRateLimit },
    },
    async (request, reply) => {
      await requireRealmOrigin(request, 'unless_absent');
      const wallet = await readWalletQrCode(request, interactionIdOf(request));
      if (wallet !== undefined) {
        return reply
          .header('Content-Type', 'image/svg+xml; charset=utf-8')
          .send(renderQrCodeSvg(wallet, WALLET_QR_CODE_LABEL));
      }
      const { otpauthUri } = await readTotpSetupKey(
        request,
        interactionIdOf(request)
      );
      const qr = encodeQrCode(otpauthUri);
      // The step grammar bounds the URI to 1024 characters, which a code holds.
      if (qr === undefined)
        throw new Error('the otpauth URI does not fit a QR code');
      return reply
        .header('Content-Type', 'image/svg+xml; charset=utf-8')
        .send(renderQrCodeSvg(qr, QR_CODE_LABEL));
    }
  );

  fastify.get(
    '/interaction/v1-rc.0/:interactionId/totp-key',
    {
      schema: {
        description: `Read the key of the current \`totp_setup\` step as plain text (#654), for manual entry on a page without JavaScript. Another step gets 410 \`already_shown\`. Needs the flow cookie; refused from another origin. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [403, 410, 429],
      },
      config: { surface: 'browser', rateLimit: personalReadRateLimit },
    },
    async (request, reply) => {
      await requireRealmOrigin(request, 'unless_absent');
      const { secret } = await readTotpSetupKey(
        request,
        interactionIdOf(request)
      );
      return reply
        .header('Content-Type', 'text/plain; charset=utf-8')
        .send(totpKeyFile(secret));
    }
  );

  fastify.get(
    '/interaction/v1-rc.0/:interactionId/device-details',
    {
      schema: {
        description: `Read where the request of the current \`device_confirm\` step came from as plain text (#661), for a page without JavaScript: the approximate location, the network and the user agent, a labelled line each, \`unknown\` for what the server does not know. Another step gets 410 \`already_shown\`. Needs the flow cookie; refused from another origin. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [403, 410, 429],
      },
      config: { surface: 'browser', rateLimit: personalReadRateLimit },
    },
    async (request, reply) => {
      await requireRealmOrigin(request, 'unless_absent');
      const { current, data } = await readInteractionPersonalData(
        request,
        interactionIdOf(request)
      );
      if (current.name !== DEVICE_CONFIRM_STEP) {
        throw new AlreadyShownError('No device is shown for the current step.');
      }
      // Parsed by the step's schema, as the personal read sends it.
      const shown: Record<string, unknown> = interactionPersonalView(
        current,
        data
      ).data;
      return reply
        .header('Content-Type', 'text/plain; charset=utf-8')
        .send(deviceDetailsFile(shown[DEVICE_CONFIRM_STEP] as DeviceDetails));
    }
  );

  fastify.get(
    '/interaction/v1-rc.0/:interactionId/wallet-status',
    {
      schema: {
        description: `Ask how the wallet's presentation of the current \`wallet_presentation\` step stands (#620): \`pending\`, \`ready\` once the page should answer the step, or \`moved\` once the interaction stands at another one. It completes nothing. Needs the flow cookie; refused from another origin. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [403, 410, 429],
      },
      config: { surface: 'browser', rateLimit: walletStatusRateLimit },
    },
    async (request, reply) => {
      await requireRealmOrigin(request, 'unless_absent');
      return reply.send({
        status: await readWalletStatus(request, interactionIdOf(request)),
      });
    }
  );

  fastify.post(
    '/interaction/v1-rc.0/:interactionId/answer',
    {
      bodyLimit: WEBAUTHN_CREATE_BODY_LIMIT,
      onRequest: [requireOwnPost, countPost],
      schema: {
        description: `Answer the current step with the CSRF value of the step read, as JSON or as a plain HTML form post. Needs the realm origin and the flow cookie. A form post gets 303 to the ceremony page or to the final redirect. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 403, 410, 413, 415, 429, 503],
      },
      config: { surface: 'browser', rateLimit: answerRateLimit },
      errorHandler: answerErrorHandler,
    },
    async (request, reply) => {
      const receivedAt = Date.now();
      const { fields, parsed } = answerBodyOf(request);
      checkAnswerBodySize(fields, parsed.bytes);
      const realm = requestRealm(request);
      const engine = engines.of(
        accountPoliciesOf(fastify, realm).requireVerifiedAccount
      );
      let consent: AnsweredConsent | undefined;
      let logout: LogoutDecision | undefined;
      let upstream: UpstreamStarted | undefined;
      let noticed: StepNotice | undefined;
      let adminEnrolment:
        | Exclude<AdminEnrolmentResult, 'cancelled'>
        | undefined;
      let approval: Exclude<ApprovalEnding, 'cancelled'> | undefined;
      let accountSetup:
        | Exclude<AccountSetupResult, { readonly kind: 'cancelled' }>
        | undefined;
      let accountChosen = false;
      let device: DeviceOutcome | undefined;
      let mailedPass: MailedPassFinish | undefined;
      // How the person signed in, for the finish to record; `null` once the
      // interaction finishes with nothing left to record (#620).
      let signedIn: SignInMethod | null = { method: 'password' };
      // The wallet link the request asked for (`qauth_action=link_wallet`,
      // #1507) is over, however it ended.
      let walletLinkEnded = false;
      let target: InteractionAnswerTarget = {
        id: interactionIdOf(request),
        csrf: memberOf(fields, 'csrf'),
      };
      // The user switch (#619): "Not you?" or "Use another account". The
      // flow cookie and the CSRF value are checked first, as for an answer.
      const signal = switchSignalOf(memberOf(fields, 'type'));
      const signInStart = (held: InteractionRequest) =>
        switchedSignInStep(fastify, request, reply, held, passkeyFirst);
      if (signal !== undefined) {
        const switched = await switchInteractionUser(
          request,
          reply,
          interactionIdOf(request),
          {
            via: signal,
            answer: { csrf: memberOf(fields, 'csrf'), fields },
            firstStep: signInStart,
          }
        );
        if (switched.kind === 'stale')
          return respondStale(request, reply, parsed.encoding);
        if (switched.kind === 'switched') {
          return respond(request, reply, parsed.encoding, {
            location: buildRealmUrl(realm, ceremonyPagePath(switched.id)),
          });
        }
        // An identifier the step does not offer as the switch: an answer to
        // the step view whose CSRF value it carried, checked once.
        target = { id: interactionIdOf(request), revision: switched.revision };
      }
      const result = await answerInteraction(request, reply, target, (state) =>
        engines.forRequest(request, () =>
          decideAnswer(
            request,
            reply,
            engine,
            // The start a mailed pass carries mails only the pass's address,
            // past the per-address send tiers while the pass lives (#637).
            engines.sendCode(
              request,
              state.purpose === 'mailed_pass'
                ? {
                    pass: {
                      hash: state.request.passHash,
                      addressHmac: state.request.addressHmac,
                    },
                  }
                : {}
            ),
            engines.mailer,
            { fields, encoding: parsed.encoding, receivedAt },
            state,
            {
              consent: (answered) => {
                consent = answered;
              },
              logout: (decision) => {
                logout = decision;
              },
              upstream: (started) => {
                upstream = started;
              },
              signedIn: (how) => {
                signedIn = how;
              },
              concluded: (what) => {
                signedIn = null;
                walletLinkEnded = what === 'link';
              },
              noticed: (notice) => {
                noticed = notice;
              },
              adminEnrolment: (ended) => {
                adminEnrolment = ended;
              },
              approval: (ended) => {
                approval = ended;
              },
              accountSetup: (ended) => {
                accountSetup = ended;
              },
              accountChoice: () => {
                accountChosen = true;
              },
              device: (outcome) => {
                device = outcome;
              },
              mailedPass: (finished) => {
                mailedPass = finished;
              },
            },
            catalog,
            setup,
            signInStart
          )
        )
      );
      switch (result.kind) {
        case 'stale':
          return respondStale(request, reply, parsed.encoding);
        case 'step':
          // An upstream provider was picked (#639): the browser goes to it,
          // and its callback comes back to this interaction.
          if (upstream !== undefined) {
            return respond(request, reply, parsed.encoding, {
              location: upstream.redirectTo,
            });
          }
          // A JSON answer after which the sign-in started again gets the
          // notice of why (#1081), and one that took a recovery code the
          // notice of it (#650); a form post's next step read shows it.
          return respond(request, reply, parsed.encoding, {
            view:
              noticed === undefined
                ? result.view
                : { ...result.view, notice: noticed },
          });
        case 'finished': {
          if (result.purpose === 'admin_enrolment') {
            // The enrolment ended (#621): its passkey stored, or the
            // enrolment spent or expired meanwhile. The browser goes to the
            // page that says which.
            if (adminEnrolment === undefined) {
              throw new Error('an admin enrolment finished without a result');
            }
            return respond(request, reply, parsed.encoding, {
              location: adminEnrolmentEndUrl(fastify, request, adminEnrolment),
            });
          }
          if (result.purpose === 'account_setup') {
            // The set-up ended (#1388). A stored credential goes on to a
            // sign-in with it, in this browser: the set-up signed nobody in
            // (ADR-017 Decisions 5 and 10). A link that could no longer be
            // used ends on the page that says so.
            if (accountSetup === undefined)
              throw new Error('an account set-up finished without a result');
            if (accountSetup.kind === 'refused') {
              return respond(request, reply, parsed.encoding, {
                location: accountEndUrl(fastify, request, 'refused'),
              });
            }
            return respond(request, reply, parsed.encoding, {
              location: await ceremonies.start(request, reply, {
                secrets: result.continuation.secrets,
                ...(accountSetup.loginHint === undefined
                  ? {}
                  : { loginHint: accountSetup.loginHint }),
              }),
            });
          }
          if (
            result.purpose === 'authorization' ||
            result.purpose === 'mailed_pass'
          ) {
            // The browser an account was registered in is no new device at
            // its first sign-in (#693). A reset, which finishes the same way
            // at the epoch it advanced the account to, vouches for no browser.
            const { userId, registered, sessionEpoch } = result.transaction;
            if (
              userId !== undefined &&
              registered === true &&
              sessionEpoch === 0
            ) {
              await rememberRegisteredBrowser(request, reply, {
                realmId: realm.id,
                userId,
              });
            }
          }
          if (result.purpose === 'mailed_pass') {
            // The start a mailed pass carried finished (#637): the password
            // is reset, or the account registered, and nobody signed in
            // (ADR-017 Decisions 5 and 10). The browser goes on to a sign-in
            // with the address, as after an account's set-up (#1388).
            if (mailedPass === undefined)
              throw new Error(
                'a mailed pass start finished without its address'
              );
            // The start is done: the pass takes no other past the caps, and
            // its link opens nothing. The reset or the registration stands
            // whatever the store answers, so a failed spend is logged, and
            // the pass lapses within its 24 hours.
            await engines.mailer
              .spendPass(requestRealm(request).id, result.request.passHash)
              .catch((error: unknown) => {
                request.log.warn(
                  { err: error },
                  'a spent mailed pass was not removed'
                );
              });
            return respond(request, reply, parsed.encoding, {
              location: await ceremonies.start(request, reply, {
                secrets: result.continuation.secrets,
                ...(mailedPass.loginHint === undefined
                  ? {}
                  : { loginHint: mailedPass.loginHint }),
              }),
            });
          }
          if (result.purpose === 'approval') {
            // The approval was given, declined or refused (#617): the browser
            // goes to the page that says which.
            if (approval === undefined)
              throw new Error('an approval finished without a result');
            return respond(request, reply, parsed.encoding, {
              location: approvalEndUrl(fastify, request, approval),
            });
          }
          if (result.purpose === 'device') {
            // A step of the device code entry finished its interaction (#660):
            // the next step's interaction, or the page the entry ends on.
            if (device === undefined)
              throw new Error(
                'a device code entry finished without an outcome'
              );
            return respond(request, reply, parsed.encoding, {
              location: await finishDeviceInteraction(
                fastify,
                request,
                reply,
                result,
                device,
                deviceSignIn
              ),
            });
          }
          if (result.purpose === 'logout') {
            // The confirm step finished the interaction (#675): the session
            // ends now, or stays, as the person decided.
            if (logout === undefined)
              throw new Error('a logout finished without a decision');
            return respond(request, reply, parsed.encoding, {
              location: await finishLogout(
                fastify,
                request,
                reply,
                result,
                logout
              ),
            });
          }
          if (result.purpose === 'account') {
            // An account's own ceremony finished (#844): an upstream link it
            // holds is attached, and the browser goes on.
            return respond(request, reply, parsed.encoding, {
              location: await finishAccountInteraction(
                fastify,
                request,
                reply,
                result,
                {
                  how: signedIn,
                  mailer: engines.mailer,
                }
              ),
            });
          }
          if (consent !== undefined) {
            // The consent answer finished the interaction (#629): nobody
            // signed in. It is decided now, with the step the interaction
            // held: the code, an error for the client, or the request's next
            // interaction.
            return respond(request, reply, parsed.encoding, {
              location: await finishConsent(
                fastify,
                request,
                reply,
                { ...result, ...consent },
                engines.mailer
              ),
            });
          }
          if (accountChosen) {
            // The account chooser finished the interaction (#657): nobody
            // signed in, and the interaction holds no upstream identity. The
            // request is decided for the session chosen: the code, or its
            // next interaction (a consent, or a sign-in `max_age` asks for).
            return respond(request, reply, parsed.encoding, {
              location: await finishAuthorization(
                fastify,
                request,
                reply,
                result
              ),
            });
          }
          const { userId, registered } = result.transaction;
          // A registration (#640) signed nobody in: the account's own event,
          // `user.registered`, committed with it. Nor did a password reset
          // (#642), finished the same way: `user.password_reset` committed
          // with the new password. A sign-in with a wallet on this device was
          // recorded where the wallet's return leg completed it (#620).
          if (
            userId !== undefined &&
            registered !== true &&
            signedIn !== null
          ) {
            await recordSignIn(fastify, request, reply, {
              realmId: realm.id,
              transaction: { ...result.transaction, userId },
              clientId: eventClientIdOf(result),
              how: signedIn,
              mailer: engines.mailer,
            });
          }
          // The interaction holds an upstream identity (#670): only the
          // sign-in to an existing account, just finished in this browser
          // and this interaction, attaches it, to the account it proved. A
          // link the request asked for (`qauth_link`) whose provider proved
          // nobody yet holds no identity: the person came back from the
          // provider, or never went, and signed in another way. Nothing is
          // attached, and the sign-in finishes as any other.
          const held = await finishHeldUpstreamLink(fastify, request, {
            realm,
            link: result.upstreamLink,
            transaction: result.transaction,
            clientId: eventClientIdOf(result),
            mailer: engines.mailer,
          });
          if (held.kind === 'refused') {
            // The refusal reaches the ceremony page as the `upstream_link`
            // step with its reason (#1081), the first step of the request's
            // next interaction: the sign-in finished this one.
            return respond(request, reply, parsed.encoding, {
              location: await continueAtStep(request, reply, result, held.step),
            });
          }
          // The authorization request goes on (#628): the code, minted only
          // now that the interaction has ended, or the request's next
          // interaction (a consent after the sign-in, or the wallet link it
          // asked for, #1507). After that link it asks for none.
          return respond(request, reply, parsed.encoding, {
            location: await finishAuthorization(
              fastify,
              request,
              reply,
              walletLinkEnded
                ? { ...result, request: withoutAction(result.request) }
                : result
            ),
          });
        }
      }
    }
  );

  fastify.post(
    '/interaction/v1-rc.0/:interactionId/cancel',
    {
      bodyLimit: WEBAUTHN_CREATE_BODY_LIMIT,
      onRequest: [requireOwnPost, countPost],
      schema: {
        description: `Cancel the interaction with the CSRF value of the step read: the client gets access_denied. Needs the realm origin and the flow cookie. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 403, 410, 413, 415, 429],
      },
      config: { surface: 'browser', rateLimit: answerRateLimit },
    },
    async (request, reply) => {
      const { fields, parsed } = answerBodyOf(request);
      checkAnswerBodySize(fields, parsed.bytes);
      if (
        typeof fields !== 'object' ||
        fields === null ||
        Array.isArray(fields) ||
        Object.keys(fields).some((name) => name !== 'csrf')
      ) {
        throw new BadRequestError(
          'A cancel carries its CSRF value and nothing else.'
        );
      }
      const result = await cancelInteraction(
        request,
        reply,
        interactionIdOf(request),
        {
          csrf: memberOf(fields, 'csrf'),
        }
      );
      // Another answer holds the turn: the page goes back to the step as it
      // now is, where the person can cancel again. A JSON cancel gets that
      // page as its redirect, the one result the contract gives a cancel.
      if (result.kind === 'stale') {
        return respond(request, reply, parsed.encoding, {
          location: ceremonyPageUrl(request),
        });
      }
      return respond(request, reply, parsed.encoding, {
        location:
          result.purpose === 'logout'
            ? await cancelLogout(fastify, request, result)
            : result.purpose === 'account'
              ? cancelAccountInteraction(request, result)
              : result.purpose === 'admin_enrolment'
                ? // Nothing was stored, and the enrolment URL works until it expires (#621).
                  adminEnrolmentEndUrl(fastify, request, 'cancelled')
                : result.purpose === 'approval'
                  ? // Nothing was decided: the approval stays pending until it expires (#617).
                    approvalEndUrl(
                      fastify,
                      request,
                      approvalEnding(result.request, 'cancelled')
                    )
                  : result.purpose === 'device'
                    ? // Nothing was decided: the user code works until it expires (#660).
                      cancelDeviceInteraction(fastify, request)
                    : result.purpose === 'account_setup'
                      ? // Nothing was stored, and the set-up link works until it expires (#1388).
                        accountEndUrl(fastify, request, 'cancelled')
                      : result.purpose === 'mailed_pass'
                        ? // Nothing was reset or registered, and the pass still
                          // carries a start (#637).
                          accountEndUrl(fastify, request, 'cancelled')
                        : await cancelAuthorization(
                            fastify,
                            request,
                            result.request
                          ),
      });
    }
  );

  fastify.post(
    '/interaction/v1-rc.0/:interactionId/locale',
    {
      bodyLimit: WEBAUTHN_CREATE_BODY_LIMIT,
      onRequest: [requireOwnPost, countPost],
      schema: {
        description: `Choose the language of the interaction's pages (#1365) with the CSRF value of the step read: every later step read returns it as \`chosenLocale\`. It answers no step. Needs the realm origin and the flow cookie. A form post gets 303 to the ceremony page. ${contract}`,
        tags: ['Interaction'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 403, 410, 413, 415, 429],
      },
      config: { surface: 'browser', rateLimit: answerRateLimit },
    },
    async (request, reply) => {
      const { fields, parsed } = answerBodyOf(request);
      checkAnswerBodySize(fields, parsed.bytes);
      const choice = localeChoiceOf(fields);
      const result = await setInteractionLocale(
        request,
        interactionIdOf(request),
        choice
      );
      // Another answer holds the turn: nothing was written, and the page
      // reads the step as it now is, where the person can choose again.
      if (result.kind === 'stale')
        return respondStale(request, reply, parsed.encoding);
      return respond(request, reply, parsed.encoding, { view: result.view });
    }
  );
}
