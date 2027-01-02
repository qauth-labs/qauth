import { SsfRequestError } from '@qauth-labs/fastify-plugin-ssf';
import {
  ActorUnauthorizedError,
  BadRequestError,
  EmailAlreadyVerifiedError,
  ForbiddenError,
  InvalidAuthorizationDetailsError,
  InvalidClientError,
  InvalidClientMetadataError,
  InvalidConfigurationError,
  InvalidCredentialsError,
  InvalidCsrfTokenError,
  InvalidDpopProofError,
  InvalidGrantError,
  InvalidRedirectUriError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  InvalidTokenError,
  JWTExpiredError,
  JWTInvalidError,
  JWTKeyUncheckedError,
  MisdirectedRequestError,
  MissingAccessTokenError,
  NotFoundError,
  PqcHbsSigningBusyError,
  PqcSignatureUnavailableError,
  PreconditionFailedError,
  PreconditionRequiredError,
  ProviderAlreadyRegisteredError,
  ProviderNotRegisteredError,
  ResourceRegistrationsUnavailableError,
  SandboxPairingError,
  TemporarilyUnavailableError,
  TokenAlreadyUsedError,
  TokenExpiredError,
  TooManyRequestsError,
  UnauthorizedClientError,
  UniqueConstraintError,
  UnsupportedGrantTypeError,
  UseDpopNonceError,
  WeakPasswordError,
} from '@qauth-labs/shared-errors';

import { PlanChangedError } from '../admin/imports/errors';
import { AccountAdministrationConflictError } from '../helpers/account-administration-errors';
import { AccountDeletionConflictError } from '../helpers/account-deletion-errors';
import {
  AccountFactorConflictError,
  AccountNotVerifiedError,
  AddressChangeConflictError,
  AgentHandleConflictError,
  AgentOwnerDeletionError,
  DelegatedTokenRefusedError,
  DisabledByRealmError,
  InsufficientUserAuthenticationError,
  InvalidCodeError,
  InvalidCurrentPasswordError,
  LastCredentialError,
  PasskeyRequiredError,
  SecondFactorRequiredError,
  SecurityLogReportConflictError,
  SelfDeletionConflictError,
} from '../helpers/account-operation-errors';
import { AccountVerificationConflictError } from '../helpers/account-verification-errors';
import {
  ClientManagedByDocumentError,
  ClientOfServiceAccountError,
  ServiceAccountRolesConflictError,
} from '../helpers/admin-client-errors';
import { AdministrationConflictError } from '../helpers/administration-errors';
import {
  CursorExpiredError,
  InvalidCursorError,
  SandboxCeilingError,
  UnprocessableContentError,
  UnsupportedMediaTypeError,
} from '../helpers/api-request-errors';
import {
  ApprovalRequiredError,
  ApprovalStateError,
  ApprovalUnavailableError,
} from '../helpers/approval-required';
import { CimdClientRefusedError } from '../helpers/cimd-errors';
import {
  ClientSecretLimitError,
  LastClientSecretError,
} from '../helpers/client-secret-rules';
import { DeviceGrantError } from '../helpers/device-grant-error';
import {
  AlreadyShownError,
  ContentTooLargeError,
  InvalidAnswerError,
} from '../helpers/interaction-errors';
import { InteractionExpiredError } from '../helpers/interaction-expired';
import { PluginKeyConflictError } from '../helpers/plugin-key-errors';
import { RealmKeyConflictError } from '../helpers/realm-key-errors';
import { RealmLifecycleConflictError } from '../helpers/realm-lifecycle-errors';
import { SsfNotFoundError, SsfStreamExistsError } from '../helpers/ssf-errors';
import {
  WebhookDeliveryPendingError,
  WebhookSubscriptionDisabledError,
} from '../helpers/webhook-errors';
import type { OAuthErrorCode } from './oauth-error';
import { PROBLEM_CODES, type ProblemCode, problemTypeUri } from './problem';

/**
 * THE ERROR REGISTRY (#513): what each domain error class of
 * `@qauth-labs/shared-errors` answers, in either error format.
 *
 * - `code` is the class's problem code, and through {@link PROBLEM_CODES} its
 *   status, problem type and title. A problem document carries exactly these.
 * - `oauthError` is the `error` an OAuth protocol endpoint answers when the
 *   class reaches it. An OAuth error class names its own token.
 *
 * One table keeps the codes stable: they are part of the 1.0 promise (ADR-018
 * §5), so a class is mapped here once, never at a throw site. A test fails
 * when a class of the package has no entry. The classes a route or a server
 * library defines itself are mapped the same way, in {@link APP_ERROR_CLASSES}.
 *
 * A class's own `code` member is its published code in upper case, and a test
 * keeps the two equal. Six were renamed before they froze into the 1.0 promise
 * (2026-10-26): `jwt_invalid` and `jwt_expired` became `invalid_access_token`
 * and `access_token_expired`, the one-time token's `invalid_token`,
 * `token_expired` and `token_already_used` became
 * `invalid_verification_token`, `verification_token_expired` and
 * `verification_token_used`, and `unique_constraint_violation` became
 * `already_exists`. The exceptions are the server-side failures, whose code
 * says nothing a caller may act on (`internal_error`), and the shed request
 * (`service_unavailable`).
 */

/** A class of `@qauth-labs/shared-errors`, whatever its constructor takes. */
export type DomainErrorClass = abstract new (...args: never[]) => Error;

/** What one domain error class answers. */
export interface ErrorClassEntry {
  readonly errorClass: DomainErrorClass;
  readonly code: ProblemCode;
  readonly oauthError: OAuthErrorCode;
}

/** The registry, one entry per class, in the package's order. */
export const ERROR_CLASSES: readonly ErrorClassEntry[] = [
  // Common errors.
  {
    errorClass: BadRequestError,
    code: 'bad_request',
    oauthError: 'invalid_request',
  },
  {
    errorClass: ForbiddenError,
    code: 'forbidden',
    oauthError: 'access_denied',
  },
  {
    errorClass: InvalidConfigurationError,
    code: 'internal_error',
    oauthError: 'server_error',
  },
  {
    errorClass: InvalidCsrfTokenError,
    code: 'invalid_csrf_token',
    oauthError: 'invalid_request',
  },
  {
    errorClass: MisdirectedRequestError,
    code: 'misdirected_request',
    oauthError: 'invalid_request',
  },
  {
    errorClass: NotFoundError,
    code: 'not_found',
    oauthError: 'invalid_request',
  },
  // The pool that makes the hash-based signatures cannot take one more
  // (#1248): a 503 with Retry-After, and no token.
  {
    errorClass: PqcHbsSigningBusyError,
    code: 'service_unavailable',
    oauthError: 'temporarily_unavailable',
  },
  // The ML-DSA-65 signature store cannot be read (#1187): a 503, as any
  // check the server could not make.
  {
    errorClass: PqcSignatureUnavailableError,
    code: 'service_unavailable',
    oauthError: 'temporarily_unavailable',
  },
  // The registrations of a plain ML-DSA token's audiences cannot be read
  // (#1850): the same 503.
  {
    errorClass: ResourceRegistrationsUnavailableError,
    code: 'service_unavailable',
    oauthError: 'temporarily_unavailable',
  },
  {
    errorClass: PreconditionFailedError,
    code: 'precondition_failed',
    oauthError: 'invalid_request',
  },
  {
    errorClass: PreconditionRequiredError,
    code: 'precondition_required',
    oauthError: 'invalid_request',
  },
  {
    errorClass: TemporarilyUnavailableError,
    code: 'service_unavailable',
    oauthError: 'temporarily_unavailable',
  },
  {
    errorClass: TooManyRequestsError,
    code: 'too_many_requests',
    oauthError: 'temporarily_unavailable',
  },

  // Database errors.
  {
    errorClass: UniqueConstraintError,
    code: 'already_exists',
    oauthError: 'invalid_request',
  },
  // A rule of the paired sandbox realm (#554): a second sandbox, a sandbox
  // of a sandbox or of the operator realm, a live realm deleted before its
  // sandbox. A refused ceiling reaches the caller as `sandbox_ceiling`.
  {
    errorClass: SandboxPairingError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },

  // Authentication errors.
  {
    errorClass: ActorUnauthorizedError,
    code: 'actor_unauthorized',
    oauthError: 'actor_unauthorized',
  },
  {
    errorClass: EmailAlreadyVerifiedError,
    code: 'email_already_verified',
    oauthError: 'invalid_request',
  },
  {
    errorClass: InvalidAuthorizationDetailsError,
    code: 'invalid_authorization_details',
    oauthError: 'invalid_authorization_details',
  },
  {
    errorClass: InvalidClientError,
    code: 'invalid_client',
    oauthError: 'invalid_client',
  },
  {
    errorClass: InvalidClientMetadataError,
    code: 'invalid_client_metadata',
    oauthError: 'invalid_client_metadata',
  },
  {
    errorClass: InvalidCredentialsError,
    code: 'invalid_credentials',
    oauthError: 'invalid_grant',
  },
  {
    errorClass: InvalidDpopProofError,
    code: 'invalid_dpop_proof',
    oauthError: 'invalid_dpop_proof',
  },
  {
    errorClass: InvalidGrantError,
    code: 'invalid_grant',
    oauthError: 'invalid_grant',
  },
  {
    errorClass: InvalidRedirectUriError,
    code: 'invalid_redirect_uri',
    oauthError: 'invalid_redirect_uri',
  },
  {
    errorClass: InvalidRequestError,
    code: 'invalid_request',
    oauthError: 'invalid_request',
  },
  {
    errorClass: InvalidScopeError,
    code: 'invalid_scope',
    oauthError: 'invalid_scope',
  },
  {
    errorClass: InvalidTargetError,
    code: 'invalid_target',
    oauthError: 'invalid_target',
  },
  {
    errorClass: InvalidTokenError,
    code: 'invalid_verification_token',
    oauthError: 'invalid_request',
  },
  {
    errorClass: JWTExpiredError,
    code: 'access_token_expired',
    oauthError: 'invalid_token',
  },
  {
    errorClass: JWTInvalidError,
    code: 'invalid_access_token',
    oauthError: 'invalid_token',
  },
  {
    errorClass: JWTKeyUncheckedError,
    code: 'invalid_access_token',
    oauthError: 'invalid_token',
  },
  // No credentials (RFC 6750 §3.1): `unauthorized`, not `invalid_access_token`.
  // An OAuth resource's body still needs an `error`, and userinfo's has
  // always been `invalid_token`.
  {
    errorClass: MissingAccessTokenError,
    code: 'unauthorized',
    oauthError: 'invalid_token',
  },
  {
    errorClass: ProviderAlreadyRegisteredError,
    code: 'internal_error',
    oauthError: 'server_error',
  },
  {
    errorClass: ProviderNotRegisteredError,
    code: 'internal_error',
    oauthError: 'server_error',
  },
  {
    errorClass: TokenAlreadyUsedError,
    code: 'verification_token_used',
    oauthError: 'invalid_request',
  },
  {
    errorClass: TokenExpiredError,
    code: 'verification_token_expired',
    oauthError: 'invalid_request',
  },
  {
    errorClass: UnauthorizedClientError,
    code: 'unauthorized_client',
    oauthError: 'unauthorized_client',
  },
  {
    errorClass: UnsupportedGrantTypeError,
    code: 'unsupported_grant_type',
    oauthError: 'unsupported_grant_type',
  },
  {
    errorClass: UseDpopNonceError,
    code: 'use_dpop_nonce',
    oauthError: 'use_dpop_nonce',
  },
  {
    errorClass: WeakPasswordError,
    code: 'weak_password',
    oauthError: 'invalid_request',
  },
];

/**
 * The error classes defined outside `@qauth-labs/shared-errors` that reach the
 * error handler, each with the code it answers (#513): the refusal of a
 * cookie-authenticated route without a browser session, and the Shared Signals
 * Framework transmitter's refusals (SSF 1.0 §8.1 defines no error body, so its
 * routes answer problem documents), the admin pipeline's refusal of a
 * security operation that carries no approval, an approval's refused move,
 * a refused realm policy update, a sandbox realm's ceiling among them, the
 * account API's step-up challenge and act-chain refusal, its password
 * change's wrong current password, its removals' refusals and its
 * authenticator-app enrolment's. Each code is one the problem types page
 * publishes, for the status the class carries.
 *
 * A test fails when an error class of the app that declares a `statusCode` has
 * no entry here.
 */
export const APP_ERROR_CLASSES: readonly ErrorClassEntry[] = [
  // The device authorization grant's answers at the token endpoint (RFC 8628
  // §3.5, #659). An OAuth endpoint answers the class's own `error`, its
  // message; the entry's `oauthError` is never read for it.
  {
    errorClass: DeviceGrantError,
    code: 'bad_request',
    oauthError: 'authorization_pending',
  },
  // The admin pipeline's approval gate (#511): a security operation that
  // carries no approval never runs.
  {
    errorClass: ApprovalRequiredError,
    code: 'approval_required',
    oauthError: 'access_denied',
  },
  // The approval engine (#512): a move an approval cannot make from where it
  // stands.
  {
    errorClass: ApprovalStateError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // The two-admin rule (#521): the operation needs another admin's approval
  // and no other admin can give one, so nothing is filed or run.
  {
    errorClass: ApprovalUnavailableError,
    code: 'approval_unavailable',
    oauthError: 'invalid_request',
  },
  // An operator's verification of an account that is disabled, or that an
  // operator already verified (#1052).
  {
    errorClass: AccountVerificationConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // An admin's deletion of a service account's account, or of an account
  // that holds an admin grant (#681) or owns an agent (#1664).
  {
    errorClass: AccountDeletionConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // An admin's change of an account refused as the account or the realm
  // stands (#1322): a service account's account, an admin's switch, or an
  // invitation the realm cannot mail.
  {
    errorClass: AccountAdministrationConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // The administration of admins refused as the realm, the account or the
  // role stands (#1320).
  {
    errorClass: AdministrationConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A realm lifecycle operation on the operator realm, or a removal of a
  // realm's issuer host, which is permanent (#694).
  {
    errorClass: RealmLifecycleConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // An admin change of a client whose settings come from its Client ID
  // Metadata Document (ADR-012 Decision 3, #632): the answer names it.
  {
    errorClass: ClientManagedByDocumentError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A CIMD client whose metadata document was refused, at the authorization
  // endpoint and the consent step (CIMD -03 §5, §6.1, #1178): `invalid_client`
  // on the OAuth endpoint, a 400 everywhere.
  {
    errorClass: CimdClientRefusedError,
    code: 'invalid_request',
    oauthError: 'invalid_client',
  },
  // A realm-file import whose plan moved since the dry run, or that names
  // another plan than the realm's (#531): nothing was applied.
  {
    errorClass: PlanChangedError,
    code: 'plan_changed',
    oauthError: 'invalid_request',
  },
  // An admin change or deletion of a service account's client (#522).
  {
    errorClass: ClientOfServiceAccountError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A service-account role assigned to a client whose tokens would never
  // carry it (#1511).
  {
    errorClass: ServiceAccountRolesConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A third secret added to a client, or a client's only secret retired
  // (#606): a client holds one or two.
  {
    errorClass: ClientSecretLimitError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  {
    errorClass: LastClientSecretError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A provider plugin's key import or switch the realm's keys or the
  // plugin's state do not allow as they stand (#1073).
  {
    errorClass: PluginKeyConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A rotation or a retirement of a realm's key that its keys do not allow as
  // they stand (#1510).
  {
    errorClass: RealmKeyConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A test event or a redelivery for a disabled webhook subscription (#537,
  // #538).
  {
    errorClass: WebhookSubscriptionDisabledError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A redelivery of a webhook delivery that has not finished (#538).
  {
    errorClass: WebhookDeliveryPendingError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // The Interaction API's one refusal of a request at an interaction (#592):
  // unknown, expired, finished or not bound to the browser's flow cookie.
  {
    errorClass: InteractionExpiredError,
    code: 'interaction_expired',
    oauthError: 'invalid_request',
  },
  // The Interaction API's refusals of an answer's body (#616): one that does
  // not match its step, and one over its size bound (ADR-017 Decision 7).
  {
    errorClass: InvalidAnswerError,
    code: 'invalid_answer',
    oauthError: 'invalid_request',
  },
  // A shown-once read after the show (#650): a recovery-code set's codes.
  {
    errorClass: AlreadyShownError,
    code: 'already_shown',
    oauthError: 'invalid_request',
  },
  {
    errorClass: ContentTooLargeError,
    code: 'content_too_large',
    oauthError: 'invalid_request',
  },
  // The list and update conventions of the account and developer APIs
  // (#506, #524): a cursor another list issued or that does not parse, and a
  // merge patch whose result fails the resource's schema (a realm policy
  // update the schema or a rule refuses too, #529), and an update sent as
  // another media type than a merge patch.
  {
    errorClass: InvalidCursorError,
    code: 'invalid_cursor',
    oauthError: 'invalid_request',
  },
  {
    errorClass: CursorExpiredError,
    code: 'cursor_expired',
    oauthError: 'invalid_request',
  },
  {
    errorClass: UnprocessableContentError,
    code: 'unprocessable_content',
    oauthError: 'invalid_request',
  },
  {
    errorClass: UnsupportedMediaTypeError,
    code: 'unsupported_media_type',
    oauthError: 'invalid_request',
  },
  // A realm policy update that would give a sandbox realm the `development`
  // ceiling (#554).
  {
    errorClass: SandboxCeilingError,
    code: 'sandbox_ceiling',
    oauthError: 'invalid_request',
  },
  // The account API's operation guard (#663, ADR-017 Decision 8): the RFC
  // 9470 step-up challenge, and the refusal of an act-chain token on an
  // operation that takes none (ADR-019 Decision 7).
  {
    errorClass: InsufficientUserAuthenticationError,
    code: 'insufficient_user_authentication',
    oauthError: 'invalid_token',
  },
  {
    errorClass: DelegatedTokenRefusedError,
    code: 'delegated_token_refused',
    oauthError: 'access_denied',
  },
  // An account change that would leave no way to sign in (#670): unlinking
  // the last upstream account of an account that holds nothing else.
  {
    errorClass: LastCredentialError,
    code: 'last_credential',
    oauthError: 'invalid_request',
  },
  // A removal that would leave no second factor where the realm's policy
  // requires one (#1108): the account API's passkey removal.
  {
    errorClass: SecondFactorRequiredError,
    code: 'second_factor_required',
    oauthError: 'invalid_request',
  },
  // The account API's password change with a wrong current password (#1107).
  {
    errorClass: InvalidCurrentPasswordError,
    code: 'invalid_current_password',
    oauthError: 'invalid_request',
  },
  // The account API's authenticator-app enrolment (#1109): a first code that
  // is not the enrolment's, and a change the account's sign-in methods do
  // not allow as they stand (an app bound already, no second factor to
  // stand recovery codes in for).
  {
    errorClass: InvalidCodeError,
    code: 'invalid_code',
    oauthError: 'invalid_request',
  },
  {
    errorClass: AccountFactorConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // The account API's address change (#690): one the account's addresses
  // do not take as they stand, and a sign-in address change the realm keeps
  // for an admin.
  {
    errorClass: AddressChangeConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  {
    errorClass: DisabledByRealmError,
    code: 'disabled_by_realm',
    oauthError: 'access_denied',
  },
  // The account API's deletion (#692) of an account only an admin deletes, and
  // of one that owns an agent (#1664).
  {
    errorClass: SelfDeletionConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  {
    errorClass: AgentOwnerDeletionError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A passkey approval of an account operation (#1665) the account cannot file:
  // it is not verified, or it holds no passkey that approves.
  {
    errorClass: AccountNotVerifiedError,
    code: 'account_not_verified',
    oauthError: 'access_denied',
  },
  {
    errorClass: PasskeyRequiredError,
    code: 'passkey_required',
    oauthError: 'invalid_request',
  },
  // An agent's handle (#1664) that is taken in the realm, or fixed.
  {
    errorClass: AgentHandleConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // A "this wasn't me" on an entry the security log does not let be
  // reported (#689).
  {
    errorClass: SecurityLogReportConflictError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
  // `@qauth-labs/server-ssf`, through the SSF plugin: a stream request the
  // protocol refuses. Its message, which echoes no value, is the `detail`.
  {
    errorClass: SsfRequestError,
    code: 'bad_request',
    oauthError: 'invalid_request',
  },
  {
    errorClass: SsfNotFoundError,
    code: 'not_found',
    oauthError: 'invalid_request',
  },
  {
    errorClass: SsfStreamExistsError,
    code: 'conflict',
    oauthError: 'invalid_request',
  },
];

/** Every entry the error handler reads: the package's classes, then the app's own. */
const ALL_ERROR_CLASSES: readonly ErrorClassEntry[] = [
  ...ERROR_CLASSES,
  ...APP_ERROR_CLASSES,
];

/** What a problem document says about one error class. */
export interface ProblemDescription {
  readonly code: ProblemCode;
  readonly status: number;
  readonly type: string;
  readonly title: string;
}

/** The registry entry for `error`'s class, or `undefined` for an error no entry lists. */
export function errorClassEntryOf(error: unknown): ErrorClassEntry | undefined {
  if (!(error instanceof Error)) return undefined;
  // Exact class first, so a subclass registered after its parent still wins.
  return (
    ALL_ERROR_CLASSES.find((entry) => error.constructor === entry.errorClass) ??
    ALL_ERROR_CLASSES.find((entry) => error instanceof entry.errorClass)
  );
}

/** The status, type, title and code a problem document carries for `code`. */
export function describeProblem(code: ProblemCode): ProblemDescription {
  const { status, title } = PROBLEM_CODES[code];
  return { code, status, type: problemTypeUri(code), title };
}
