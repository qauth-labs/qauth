import { STATUS_CODES } from 'node:http';

import { FIELD_ERROR_REASONS } from '@qauth-labs/shared-account-contract';
import { PASSWORD_REJECTION_REASONS } from '@qauth-labs/shared-validation';
import { z } from 'zod';

/**
 * RFC 9457 problem details: the error format of the admin, account and
 * developer APIs and of every other route that is not an OAuth protocol
 * endpoint (ADR-019 Decision 7, ADR-018 §5; #506, #513).
 *
 * This module holds the parts every such route shares: the media type, the
 * `Problem` schema the OpenAPI document references, the published `code`
 * values with their problem types, and the helper a route schema uses to
 * declare its error responses. `error-classes.ts` maps each domain error class
 * to its code, and the error handler (`plugins/error-handler.ts`) builds the
 * documents. The OAuth protocol endpoints answer `oauth-error.ts`'s shape.
 */

/** RFC 9457 §3: the media type of a problem details document in JSON. */
export const PROBLEM_MEDIA_TYPE = 'application/problem+json';

/**
 * Where the problem types are documented: one heading per type on the docs
 * site's problem types page. A document's `type` is this base followed by the
 * type's slug, `https://docs.qauth.dev/reference/problem-types/#not-found`, so
 * a person who reads one in a log can open it (RFC 9457 §3.1.1). A client never
 * dereferences it, and branches on `code`.
 */
export const PROBLEM_TYPE_BASE =
  'https://docs.qauth.dev/reference/problem-types/#';

/**
 * A path of the Interaction API (ADR-019 Decision 6, #592): a
 * `/interaction/v<N>` segment pair, or a release candidate of it, anywhere in
 * the path, so a path the router decodes or resolves to one counts too.
 */
const INTERACTION_API_PATH =
  /\/interaction\/v[1-9][0-9]*(?:-rc\.(?:0|[1-9][0-9]*))?(?:\/|$)/;

/** `path` percent-decoded, or as it is when it is not valid percent-encoding. */
function decodedPath(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

/** The codes whose document is bare wherever it is sent; see {@link isBareProblem}. */
const BARE_CODES: ReadonlySet<string> = new Set([
  'interaction_expired',
  'already_shown',
  'insufficient_user_authentication',
  'delegated_token_refused',
]);

/**
 * Whether a problem document says nothing about the request beyond its code:
 * no `instance`, no `detail` and no `errors`.
 *
 * - Every document on the Interaction API's paths. Its contract allows no
 *   prose in an error (`libs/shared/interaction-contract`, `problems.ts`), and
 *   its paths hold the interaction id, a secret an `instance` or a "no route
 *   serves" `detail` would echo. A path counts as the client sent it and
 *   percent-decoded, as the router reads it (`/%69nteraction/v1-rc%2E0/…`).
 * - `interaction_expired` wherever it is sent: an unknown, expired or finished
 *   interaction and a flow cookie that does not bind it get the same bytes.
 * - `already_shown` wherever it is sent (#650): a shown-once read refused
 *   after the show, on a path that holds the interaction id.
 * - The account API guard's two refusals wherever they are sent (#663):
 *   `insufficient_user_authentication`, whose document carries `max_age`
 *   beside its code, and `delegated_token_refused`. The account contract's
 *   problem document allows no prose (`libs/shared/account-contract`).
 *
 * @param urls - the raw request-target and, for a routed request, the route's
 *   own path; a query is ignored
 */
export function isBareProblem(
  code: string,
  ...urls: readonly (string | undefined)[]
): boolean {
  if (BARE_CODES.has(code)) return true;
  return urls.some((url) => {
    if (url === undefined) return false;
    const queryAt = url.indexOf('?');
    const path = queryAt === -1 ? url : url.slice(0, queryAt);
    return (
      INTERACTION_API_PATH.test(path) ||
      INTERACTION_API_PATH.test(decodedPath(path))
    );
  });
}

/**
 * One published `code`: the status it is sent with, its problem type's slug
 * and title, and what it means.
 *
 * The `title` is the problem type's own (RFC 9457 §3.1.3): it names the type,
 * not the occurrence, so every document with this code carries the same one.
 * The `detail` of a document says what went wrong in this request.
 */
export interface ProblemCodeEntry {
  readonly status: number;
  readonly type: string;
  readonly title: string;
  readonly description: string;
}

/**
 * Every `code` a problem document can carry, with the status it is sent with
 * and its problem type.
 *
 * The values are part of the 1.0 stability promise (ADR-018 §5): a code keeps
 * its meaning within a major version and a minor release may add codes, so a
 * client treats a code it does not know by its HTTP status. The same holds for
 * each type's slug. The error handler sends no other value: an error whose
 * class the registry (`error-classes.ts`) does not list is sent with the code
 * of its status ({@link codeForStatus}). Each code is sent with the status its
 * entry lists, except `bad_request` and `internal_error`, which are also sent
 * with any 4xx and any 5xx status that has no code of its own. The docs site
 * publishes this table on `reference/problem-types.md`, and a test keeps the
 * page equal to it.
 */
export const PROBLEM_CODES = {
  bad_request: {
    status: 400,
    type: 'bad-request',
    title: 'Bad request',
    description:
      'The request is malformed and no more specific code applies. Also sent with any other 4xx status that has no code of its own.',
  },
  validation_error: {
    status: 400,
    type: 'validation-error',
    title: 'Validation error',
    description:
      'The request does not match the schema of the operation. `errors` names each field.',
  },
  invalid_request: {
    status: 400,
    type: 'invalid-request',
    title: 'Invalid request',
    description:
      'A parameter of an OAuth or OpenID request is missing, repeated or not valid (RFC 6749 §5.2).',
  },
  invalid_scope: {
    status: 400,
    type: 'invalid-scope',
    title: 'Invalid scope',
    description:
      'A requested scope is unknown, malformed or not allowed (RFC 6749 §5.2).',
  },
  invalid_grant: {
    status: 400,
    type: 'invalid-grant',
    title: 'Invalid grant',
    description:
      'An authorization grant or refresh token is not valid, has expired or was issued to another client (RFC 6749 §5.2).',
  },
  invalid_target: {
    status: 400,
    type: 'invalid-target',
    title: 'Invalid target',
    description:
      'A requested `resource` is not one the grant allows (RFC 8707 §2.2).',
  },
  invalid_authorization_details: {
    status: 400,
    type: 'invalid-authorization-details',
    title: 'Invalid authorization details',
    description:
      'The `authorization_details` are of an unknown type, malformed, or more than the client may have (RFC 9396 §5 and §6).',
  },
  actor_unauthorized: {
    status: 400,
    type: 'actor-unauthorized',
    title: 'Actor not authorized',
    description:
      'The agent that asks may not act in this delegation: the `spawn_allowlist` of the agent type it was started by does not name it (draft-ietf-oauth-actor-profile-00 §9).',
  },
  unauthorized_client: {
    status: 400,
    type: 'unauthorized-client',
    title: 'Unauthorized client',
    description:
      'The client may not use this grant or this response type (RFC 6749 §5.2).',
  },
  unsupported_grant_type: {
    status: 400,
    type: 'unsupported-grant-type',
    title: 'Unsupported grant type',
    description:
      'The server does not support the `grant_type` (RFC 6749 §5.2).',
  },
  invalid_client_metadata: {
    status: 400,
    type: 'invalid-client-metadata',
    title: 'Invalid client metadata',
    description:
      'A client metadata value is not valid or not allowed (RFC 7591 §3.2.2).',
  },
  invalid_redirect_uri: {
    status: 400,
    type: 'invalid-redirect-uri',
    title: 'Invalid redirect URI',
    description:
      'A redirect URI is not valid or not allowed (RFC 7591 §3.2.2).',
  },
  use_dpop_nonce: {
    status: 400,
    type: 'use-dpop-nonce',
    title: 'Use DPoP nonce',
    description:
      'The DPoP proof carries no nonce, or an old one (RFC 9449 §8). The `DPoP-Nonce` header holds the nonce the next proof must carry.',
  },
  invalid_cursor: {
    status: 400,
    type: 'invalid-cursor',
    title: 'Invalid cursor',
    description:
      'The `cursor` does not parse, or it belongs to another list, or to another realm’s event stream.',
  },
  invalid_verification_token: {
    status: 400,
    type: 'invalid-verification-token',
    title: 'Invalid verification token',
    description:
      'The email verification token in the request is not valid, or has expired.',
  },
  invalid_csrf_token: {
    status: 400,
    type: 'invalid-csrf-token',
    title: 'Invalid CSRF token',
    description:
      "A cookie-authenticated request that changes state carries no CSRF token, or not the browser session's.",
  },
  invalid_answer: {
    status: 400,
    type: 'invalid-answer',
    title: 'Invalid answer',
    description:
      'An Interaction API answer does not match the schema of the step it names, names a step the interaction does not offer, or repeats a field.',
  },
  invalid_current_password: {
    status: 400,
    type: 'invalid-current-password',
    title: 'Invalid current password',
    description:
      'The current password a password change names is wrong. It counts on the account’s failure ladder, as a failed sign-in does.',
  },
  invalid_code: {
    status: 400,
    type: 'invalid-code',
    title: 'Invalid code',
    description:
      'A one-time code in the request is wrong, expired or used, such as the first TOTP code of an enrolment or a code mailed to an address. It counts on the account’s failure ladder for that code.',
  },
  unauthorized: {
    status: 401,
    type: 'unauthorized',
    title: 'Unauthorized',
    description:
      'The request carries no credentials: no access token on a route that takes one, or no valid browser session on a route that takes the session cookie.',
  },
  access_token_expired: {
    status: 401,
    type: 'access-token-expired',
    title: 'Access token expired',
    description: 'The access token has expired.',
  },
  invalid_access_token: {
    status: 401,
    type: 'invalid-access-token',
    title: 'Invalid access token',
    description:
      'The access token is not valid, is not valid for this operation, or names no active user.',
  },
  invalid_credentials: {
    status: 401,
    type: 'invalid-credentials',
    title: 'Invalid credentials',
    description:
      'The identifier or the credential is wrong. The answer does not say which.',
  },
  invalid_client: {
    status: 401,
    type: 'invalid-client',
    title: 'Invalid client',
    description: 'Client authentication failed (RFC 6749 §5.2).',
  },
  invalid_dpop_proof: {
    status: 401,
    type: 'invalid-dpop-proof',
    title: 'Invalid DPoP proof',
    description:
      'The DPoP proof is missing or not valid for this request (RFC 9449 §7.1).',
  },
  insufficient_user_authentication: {
    status: 401,
    type: 'insufficient-user-authentication',
    title: 'Insufficient user authentication',
    description:
      'The operation needs fresh authentication and the sign-in behind the token is too old or lacks the account’s strongest bound factor (RFC 9470 §3). `max_age` and the `WWW-Authenticate` challenge say how fresh the next sign-in must be.',
  },
  forbidden: {
    status: 403,
    type: 'forbidden',
    title: 'Forbidden',
    description:
      'The caller is authenticated but may not perform the operation.',
  },
  approval_required: {
    status: 403,
    type: 'approval-required',
    title: 'Approval required',
    description:
      'The admin operation is a security operation and runs only with a fresh approval bound to it. The request did not run.',
  },
  delegated_token_refused: {
    status: 403,
    type: 'delegated-token-refused',
    title: 'Delegated token refused',
    description:
      'The token is an act-chain token (RFC 8693 `act`), and the operation changes a credential, an identifier, the contact address or a linked account, or deletes the account: only the person may do that (ADR-019 Decision 7).',
  },
  disabled_by_realm: {
    status: 403,
    type: 'disabled-by-realm',
    title: 'Disabled by realm',
    description:
      'The realm’s policy does not let a person do this themselves, such as deleting the account or changing the sign-in address. An admin can.',
  },
  resource_outside_ceiling: {
    status: 403,
    type: 'resource-outside-ceiling',
    title: 'Resource outside ceiling',
    description:
      'The access token does not reach a resource a credential was asked for: no object of its `authorization_details` has all of the `resources` in its `locations` (ADR-014 §9).',
  },
  permission_outside_ceiling: {
    status: 403,
    type: 'permission-outside-ceiling',
    title: 'Permission outside ceiling',
    description:
      'The access token does not hold a permission a credential was asked for: no object of its `authorization_details` that reaches the `resources` has all of the `permissions` in its `actions` (ADR-014 §9).',
  },
  outside_registered_rights: {
    status: 403,
    type: 'outside-registered-rights',
    title: 'Outside registered rights',
    description:
      'The agent type is not registered for what a credential was asked for, or is not any more. Only an operator changes that.',
  },
  no_identity: {
    status: 403,
    type: 'no-identity',
    title: 'No identity',
    description:
      'The server has no identity on the platform to get a credential from for this agent.',
  },
  binding_not_assigned: {
    status: 403,
    type: 'binding-not-assigned',
    title: 'Binding not assigned',
    description:
      'The agent’s identity on the platform is not assigned to the agent’s present owner (ADR-014 §13).',
  },
  account_not_listed: {
    status: 403,
    type: 'account-not-listed',
    title: 'Account not listed',
    description:
      'The resource is on an account of the platform that the agent’s owner did not list (ADR-016 §2).',
  },
  approval_only: {
    status: 403,
    type: 'approval-only',
    title: 'Approval only',
    description:
      'The agent’s owner keeps the resource closed to agents until they approve a request for it (ADR-016 §3).',
  },
  not_found: {
    status: 404,
    type: 'not-found',
    title: 'Not found',
    description:
      'The resource does not exist, or the caller may not know that it exists.',
  },
  method_not_allowed: {
    status: 405,
    type: 'method-not-allowed',
    title: 'Method not allowed',
    description: 'The resource does not support the method.',
  },
  conflict: {
    status: 409,
    type: 'conflict',
    title: 'Conflict',
    description:
      'The request conflicts with the current state of the resource.',
  },
  approval_unavailable: {
    status: 409,
    type: 'approval-unavailable',
    title: 'Approval unavailable',
    description:
      "The security operation needs another admin's approval, a second admin's where the realm makes it mandatory, and no other admin can give one now: none is eligible (ADR-019 Decision 7). Nothing was filed and the operation did not run. The detail points at the break-glass runbook.",
  },
  plan_changed: {
    status: 409,
    type: 'plan-changed',
    title: 'Plan changed',
    description:
      'The import plan the request names by its digest is no longer the plan of the file against the realm: the realm, or the file, changed since the dry run. Nothing was applied; plan the import again and review what changed.',
  },
  already_exists: {
    status: 409,
    type: 'already-exists',
    title: 'Already exists',
    description: 'A resource with the same unique value already exists.',
  },
  email_already_verified: {
    status: 409,
    type: 'email-already-verified',
    title: 'Email address already verified',
    description: 'The email address is already verified.',
  },
  verification_token_used: {
    status: 409,
    type: 'verification-token-used',
    title: 'Verification token used',
    description: 'The email verification token has already been used.',
  },
  last_credential: {
    status: 409,
    type: 'last-credential',
    title: 'Last credential',
    description:
      'The change would leave the account with no way to sign in, such as removing the only passkey of a passkey-only account.',
  },
  second_factor_required: {
    status: 409,
    type: 'second-factor-required',
    title: 'Second factor required',
    description:
      'The change would remove the last second factor while the realm’s policy requires one for the account.',
  },
  verification_token_expired: {
    status: 410,
    type: 'verification-token-expired',
    title: 'Verification token expired',
    description: 'The email verification token has expired.',
  },
  cursor_expired: {
    status: 410,
    type: 'cursor-expired',
    title: 'Cursor expired',
    description:
      'The `cursor` of an event stream has missed an event: retention has deleted an event after it, of a category the read covers. Read again from `earliest` and accept the gap.',
  },
  interaction_expired: {
    status: 410,
    type: 'interaction-expired',
    title: 'Interaction expired',
    description:
      'The interaction is unknown, expired or finished, the flow cookie does not belong to it, or a finish came after the browser session its sign-in started had ended. The answer does not say which.',
  },
  already_shown: {
    status: 410,
    type: 'already-shown',
    title: 'Already shown',
    description:
      'What the read asks for is not shown now: a new recovery-code set’s codes after the first read took them, or once their step is no longer current (#650); the TOTP set-up’s QR code or key once its step is no longer current (#654); where a device’s request came from, as text, once its confirmation is no longer current (#661). The interaction goes on.',
  },
  request_timeout: {
    status: 408,
    type: 'request-timeout',
    title: 'Request timeout',
    description:
      'The request did not arrive whole within the time the server waits for it.',
  },
  precondition_failed: {
    status: 412,
    type: 'precondition-failed',
    title: 'Precondition failed',
    description:
      'The `If-Match` value does not match the current `ETag` of the resource.',
  },
  content_too_large: {
    status: 413,
    type: 'content-too-large',
    title: 'Content too large',
    description: 'The request body is larger than the server accepts.',
  },
  uri_too_long: {
    status: 414,
    type: 'uri-too-long',
    title: 'URI too long',
    description:
      'A segment of the request path is longer than the server accepts.',
  },
  unsupported_media_type: {
    status: 415,
    type: 'unsupported-media-type',
    title: 'Unsupported media type',
    description:
      'The media type of the request body is not one the operation accepts.',
  },
  misdirected_request: {
    status: 421,
    type: 'misdirected-request',
    title: 'Misdirected request',
    description:
      'The server does not answer for the host the request names, or not for this operation on that host.',
  },
  unprocessable_content: {
    status: 422,
    type: 'unprocessable-content',
    title: 'Unprocessable content',
    description:
      'The request is well formed, but its content cannot be applied, such as a merge patch whose result fails the schema of the resource.',
  },
  weak_password: {
    status: 422,
    type: 'weak-password',
    title: 'Weak password',
    description:
      'The new password does not meet the password policy. `reasons` lists why (`too_short`, `too_long`, `blocklisted`, `too_weak`, and `breached` for a password on the breach list). Outside the account API, `errors` carries a message for each, then any feedback, under `/password`.',
  },
  sandbox_ceiling: {
    status: 422,
    type: 'sandbox-ceiling',
    title: 'Sandbox ceiling',
    description:
      'The realm is a sandbox realm, whose environment ceiling is staging or production, never development. `errors` names `/posture/maxEnvironmentLaxity`.',
  },
  precondition_required: {
    status: 428,
    type: 'precondition-required',
    title: 'Precondition required',
    description: 'The update needs an `If-Match` header.',
  },
  too_many_requests: {
    status: 429,
    type: 'too-many-requests',
    title: 'Too many requests',
    description:
      'The caller has sent too many requests. `Retry-After`, when present, says when to try again.',
  },
  request_header_fields_too_large: {
    status: 431,
    type: 'request-header-fields-too-large',
    title: 'Request header fields too large',
    description: 'The request headers are larger than the server accepts.',
  },
  internal_error: {
    status: 500,
    type: 'internal-error',
    title: 'Internal error',
    description:
      'The server failed. `trace_id` finds the failure in the server log. Also sent with any other 5xx status that has no code of its own.',
  },
  upstream_unavailable: {
    status: 502,
    type: 'upstream-unavailable',
    title: 'Upstream unavailable',
    description:
      'The platform gave no credential that can be handed out: it did not answer, does not know the resource, takes no more calls for now or refused. No credential works because of this request.',
  },
  service_unavailable: {
    status: 503,
    type: 'service-unavailable',
    title: 'Service unavailable',
    description:
      'The server cannot answer now, for example while a dependency is down or it is too busy. `Retry-After`, when present, says when to try again.',
  },
} as const satisfies Record<string, ProblemCodeEntry>;

export type ProblemCode = keyof typeof PROBLEM_CODES;

/** The `type` URI of a published code: {@link PROBLEM_TYPE_BASE} and its slug. */
export function problemTypeUri(code: ProblemCode): string {
  return `${PROBLEM_TYPE_BASE}${PROBLEM_CODES[code].type}`;
}

/** The code a status gets when the error carries no published code of its own. */
const STATUS_FALLBACK_CODES: Readonly<Record<number, ProblemCode>> = {
  400: 'bad_request',
  401: 'unauthorized',
  403: 'forbidden',
  404: 'not_found',
  405: 'method_not_allowed',
  408: 'request_timeout',
  409: 'conflict',
  412: 'precondition_failed',
  413: 'content_too_large',
  414: 'uri_too_long',
  415: 'unsupported_media_type',
  421: 'misdirected_request',
  422: 'unprocessable_content',
  428: 'precondition_required',
  429: 'too_many_requests',
  431: 'request_header_fields_too_large',
  500: 'internal_error',
  503: 'service_unavailable',
};

/** Whether `value` is a published {@link ProblemCode}. */
export function isProblemCode(value: unknown): value is ProblemCode {
  return typeof value === 'string' && Object.hasOwn(PROBLEM_CODES, value);
}

/**
 * The published code for a status: its own entry, else `bad_request` for any
 * other 4xx and `internal_error` for anything else. The two fallbacks are the
 * only codes sent with a status other than the one their entry lists: a 406 is
 * sent as `bad_request`, a 504 as `internal_error`.
 */
export function codeForStatus(status: number): ProblemCode {
  return (
    STATUS_FALLBACK_CODES[status] ??
    (status >= 400 && status < 500 ? 'bad_request' : 'internal_error')
  );
}

/**
 * The code a problem document carries for an error the registry does not
 * list: the error's own `code`, in lower case, when it is published for this
 * status, else the code of the status. A framework code (`FST_ERR_*`) or an
 * internal one never reaches the wire.
 */
export function problemCodeFor(
  errorCode: unknown,
  status: number
): ProblemCode {
  const code =
    typeof errorCode === 'string' ? errorCode.toLowerCase() : errorCode;
  if (isProblemCode(code) && PROBLEM_CODES[code].status === status) return code;
  return codeForStatus(status);
}

/** The id under which the OpenAPI document holds {@link problemSchema}. */
export const PROBLEM_SCHEMA_ID = 'Problem';

/** The reference every error response of a family operation carries. */
export const PROBLEM_SCHEMA_REF = `#/components/schemas/${PROBLEM_SCHEMA_ID}`;

/**
 * Why a new password was refused, in a `weak_password` document's `reasons`:
 * the password policy's reasons (#634), and `breached` for a password on the
 * breach list, as the account API names it (#1107). A later release may add
 * reasons.
 */
const WEAK_PASSWORD_REASONS = [
  ...PASSWORD_REJECTION_REASONS,
  'breached',
] as const;

/**
 * One field the request got wrong. `pointer` is an RFC 6901 JSON Pointer into
 * the part of the request that failed: the body, or the object of query or
 * path parameters (`/limit`). `reason` is one of the account API contract's
 * (`FIELD_ERROR_REASONS`): a console words its own message from it, in the
 * person's language, and never shows `message`.
 */
export const problemFieldErrorSchema = z.object({
  pointer: z.string(),
  message: z.string(),
  reason: z
    .string()
    .optional()
    .meta({
      'x-extensible-enum': [...FIELD_ERROR_REASONS],
      description:
        'Why the field was refused, for a program: sent for a value the realm’s user profile schema refuses. A later release may add reasons, and send one for other fields.',
    }),
});

/**
 * The problem details document (RFC 9457 §3) with QAuth's two extension
 * members, `code` and `trace_id` (ADR-019 Decision 7).
 *
 * `trace_id` is the one snake_case member outside the OAuth and OIDC names:
 * ADR-019 fixed its name. `code` is declared with `x-extensible-enum`, not
 * `enum`, because the list grows in minor releases and a response enum that
 * grows is a break to the stable-surface check (`stable-surface/README.md`).
 *
 * Registered under {@link PROBLEM_SCHEMA_ID}, so a route that uses it gets a
 * `$ref` to one shared component instead of a copy (see `openapi-options.ts`).
 *
 * A loose object: the published schema does not refuse members it does not
 * name (no `additionalProperties: false`). RFC 9457 §3.2 lets a problem type
 * define extension members, and a client ignores those it does not know.
 */
export const problemSchema = z
  .looseObject({
    type: z.string().meta({
      description: `The problem type: \`${PROBLEM_TYPE_BASE}\` followed by the type's slug.`,
    }),
    title: z.string(),
    status: z.int().min(400).max(599),
    detail: z.string().optional(),
    instance: z.string().optional(),
    code: z.string().meta({ 'x-extensible-enum': Object.keys(PROBLEM_CODES) }),
    trace_id: z.string(),
    errors: z.array(problemFieldErrorSchema).optional(),
    reasons: z
      .array(
        z.string().meta({ 'x-extensible-enum': [...WEAK_PASSWORD_REASONS] })
      )
      .optional()
      .meta({
        description:
          'For `weak_password`: why the new password was refused, in the order checked. A later release may add reasons.',
      }),
    max_age: z.int().min(0).optional().meta({
      description:
        'For `insufficient_user_authentication`: the `max_age` of the challenge (RFC 9470 §3), in seconds. Send the person to the authorization endpoint with it, then repeat the call.',
    }),
  })
  .meta({
    id: PROBLEM_SCHEMA_ID,
    description:
      'RFC 9457 problem details. Branch on `code`, never on `title` or `detail`. `trace_id` is the id the server logged the request under. `errors` lists each field the request got wrong. `reasons` lists why a new password was refused (`weak_password`). `max_age` says how fresh the next sign-in must be (`insufficient_user_authentication`).',
  });

export type ProblemDocument = z.infer<typeof problemSchema>;

/** The status phrase of RFC 9110 §15 for `status`, as `title` and as a response description. */
export function statusTitle(status: number): string {
  return STATUS_CODES[status] ?? 'Error';
}

/**
 * The `response` entries for the error statuses an operation declares, each
 * one `application/problem+json` with the shared {@link problemSchema}:
 *
 * ```ts
 * schema: { response: { 200: realmSchema, ...problemResponses(401, 403, 404) } }
 * ```
 *
 * The content-type form also selects the serializer: the error handler sets
 * `Content-Type: application/problem+json`, and Fastify serializes the body
 * with the schema declared for that status and media type.
 */
export function problemResponses<const Statuses extends readonly number[]>(
  ...statuses: Statuses
) {
  const entries = statuses.map((status) => [
    status,
    {
      description: statusTitle(status),
      content: { [PROBLEM_MEDIA_TYPE]: { schema: problemSchema } },
    },
  ]);
  return Object.fromEntries(entries) as Record<
    Statuses[number],
    {
      description: string;
      content: { [PROBLEM_MEDIA_TYPE]: { schema: typeof problemSchema } };
    }
  >;
}
