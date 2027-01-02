/**
 * The few names of the Interaction API contract the ceremony app's server
 * code needs, written out so the server bundle does not carry the contract
 * library (which builds the whole OpenAPI document when it loads).
 * `contract.test.ts` holds each equal to `@qauth-labs/shared-interaction-contract`.
 */

/** An interaction id: 43 base64url characters, 32 random bytes (`ceremonyPagePath`'s check). */
export const INTERACTION_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** `INTERACTION_API_PREFIX`: where the operations of this version of the API are. */
export const INTERACTION_API_PREFIX = '/interaction/v1-rc.0';

/**
 * The start page of `interactionId` (`ceremonyPagePath`), which this app
 * serves: a link to it loads the page of the current step again.
 */
export function startPagePath(interactionId: string): string {
  return `/ui/interaction/${interactionId}`;
}

/** The step read's member, and the answer's, that carries the step's CSRF value (`Csrf`). */
export const CSRF_MEMBER = 'csrf';

/** The answer's member that names the step it answers (`AnswerRequest.type`). */
export const ANSWER_TYPE_MEMBER = 'type';

/** How a page without JavaScript posts an answer or a cancel: a plain HTML form post. */
export const FORM_ENCODING = 'application/x-www-form-urlencoded';

/**
 * Where a form posts the answer to the current step of `interactionId`
 * (`interactions.answer`): the auth server, on the realm origin the page was
 * served from, so the browser sends the flow cookie with it.
 */
export function answerPath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/answer`;
}

/** Where a form posts the cancel of `interactionId` (`interactions.cancel`). */
export function cancelPath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/cancel`;
}

/**
 * Where the language picker posts the language a person chose for the pages
 * of `interactionId` (`interactions.locale.set`, #1365), with the step's CSRF
 * value, as a plain form post: the auth server keeps it on the interaction and
 * sends the browser back to the page, which the next step read shows in it.
 */
export function localePath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/locale`;
}

/** The language choice's member that names the language (`LocaleRequest.locale`). */
export const LOCALE_MEMBER = 'locale';

/**
 * Where a page without JavaScript downloads the codes of a new recovery-code
 * set of `interactionId` (`interactions.recoveryCodes.get`, #650): a plain
 * link to the auth server, on the realm origin, so the browser sends the flow
 * cookie with it. The first of this read and the personal read takes the
 * codes.
 */
export function recoveryCodesPath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/recovery-codes`;
}

/**
 * The QR code of the `totp_setup` step of `interactionId`
 * (`interactions.qrCode.get`, #654): an SVG image the auth server draws from
 * the step's `otpauth://` URI, on the realm origin, so the browser sends the
 * flow cookie with it and this app's server never reads the secret. The path
 * holds the interaction id alone.
 */
export function qrCodePath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/qr-code`;
}

/**
 * The key of the `totp_setup` step of `interactionId` as plain text
 * (`interactions.totpKey.get`, #654), which a page without JavaScript links
 * to for manual entry: a read of the realm origin with the flow cookie, as
 * the QR code is. The path holds the interaction id alone.
 */
export function totpKeyPath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/totp-key`;
}

/**
 * Where the request of the `device_confirm` step of `interactionId` came from,
 * as plain text (`interactions.deviceDetails.get`, #661), which the
 * confirmation links to for a page without JavaScript: a read of the realm
 * origin with the flow cookie, as the TOTP key's is. The path holds the
 * interaction id alone.
 */
export function deviceDetailsPath(interactionId: string): string {
  return `${INTERACTION_API_PREFIX}/${interactionId}/device-details`;
}

/** `RECOVERY_CODES_FILE_NAME`: the name the download is saved under. */
export const RECOVERY_CODES_FILE_NAME = 'recovery-codes.txt';

/**
 * `TRACE_ID_PATTERN`: what a `trace_id` may hold, printable ASCII but space,
 * `"`, `<` and `>`. The contract writes it with two ranges across
 * punctuation (`#-;`, `?-~`); here each character is named, so the class
 * reads without counting code points. The test compares the two on every
 * character.
 */
export const TRACE_ID_PATTERN =
  /^[!#$%&'()*+,\-./0-9:;=?@A-Z[\\\]^_`a-z{|}~]+$/;

/** `TRACE_ID_MAX_LENGTH`. */
export const TRACE_ID_MAX_LENGTH = 128;

/** `isTraceId`: whether a value is one a `trace_id` can carry. */
export function isTraceId(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= TRACE_ID_MAX_LENGTH &&
    TRACE_ID_PATTERN.test(value)
  );
}

/**
 * The error page's codes (`ERROR_PAGE_CODES`) that `/ui/error` has a page of
 * its own for: every one the contract has (#708, #1374), the endings of an
 * admin enrolment, of an approval (#622), of a device's code entry (#661) and
 * of an account ceremony no app started (#709) among them. Any other code
 * shows the general page, as the contract allows.
 */
export const ERROR_PAGE_CODE = {
  interactionExpired: 'interaction_expired',
  authorizationRefused: 'authorization_refused',
  tooManyRequests: 'too_many_requests',
  logoutRefused: 'logout_refused',
  logoutFinished: 'logout_finished',
  adminEnrolmentRefused: 'admin_enrolment_refused',
  adminEnrolmentFinished: 'admin_enrolment_finished',
  approvalRefused: 'approval_refused',
  approvalFinished: 'approval_finished',
  deviceFinished: 'device_finished',
  accountFinished: 'account_finished',
} as const;

/** The members of the error page's query (`ERROR_PAGE_PARAMETERS`) that `/ui/error` reads. */
export const ERROR_PAGE_PARAMETER = {
  code: 'code',
  traceId: 'trace_id',
  signedOut: 'signed_out',
  host: 'host',
  accounts: 'accounts',
  reason: 'reason',
  enrolled: 'enrolled',
  signedIn: 'signed_in',
  result: 'result',
  operationOf: 'operation_of',
} as const;

/**
 * `ADMIN_ENROLMENT_PAGE_PATH`: the page the break-glass CLI's enrolment URL
 * opens (#621, #622), `/ui/admin-enrolment#token=…`, which this app serves.
 */
export const ADMIN_ENROLMENT_PAGE_PATH = '/ui/admin-enrolment';

/**
 * `ADMIN_ENROLMENT_START_PATH`: where the enrolment page posts the token, as a
 * plain form: the auth server's start, outside `/ui/`, on the realm origin.
 */
export const ADMIN_ENROLMENT_START_PATH = '/auth/admin-enrolment';

/** The start's one member: the token of the URL's fragment. */
export const ADMIN_ENROLMENT_TOKEN_MEMBER = 'token';
