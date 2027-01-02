/**
 * The two refusals of the account API's operation guard (#663,
 * `account-operation-guard.ts`), each answered by the error handler as the
 * account contract defines it (`libs/shared/account-contract`, `rules.ts`).
 *
 * Neither document carries prose: no `detail` and no `instance`, as the
 * contract's problem document allows none (`isBareProblem`). The messages are
 * for the log only.
 *
 * Kept free of imports so the registry, and with it the error handler, can
 * load them without loading the guard and its repositories.
 */

/**
 * The step-up challenge of RFC 9470 §3: `401` with the
 * `insufficient_user_authentication` problem document, which carries
 * {@link maxAge} as `max_age`, and the challenge
 * `Bearer error="insufficient_user_authentication", max_age="<maxAge>"` (the
 * `DPoP` scheme for a DPoP-bound token, with its `algs`).
 *
 * `maxAge` is the full window, 300 seconds, when the sign-in behind the token
 * is too old, and `0` when it is recent but lacks the account's strongest
 * bound factor: either way the caller sends the person to the authorization
 * endpoint with that `max_age` and repeats the call with the new token.
 */
export class InsufficientUserAuthenticationError extends Error {
  readonly statusCode = 401;
  readonly code = 'INSUFFICIENT_USER_AUTHENTICATION';
  /** The challenge's `max_age`, in whole seconds. */
  readonly maxAge: number;

  constructor(maxAge = 0) {
    super(
      'The operation needs a fresh sign-in with the account’s strongest bound factor.'
    );
    this.name = 'InsufficientUserAuthenticationError';
    this.maxAge = Number.isSafeInteger(maxAge) && maxAge >= 0 ? maxAge : 0;
  }
}

/**
 * The refusal of an act-chain token (RFC 8693 `act`) on an operation that
 * takes none (ADR-019 Decision 7): `403`, the `delegated_token_refused`
 * problem document. Thrown before any fresh-authentication check, so a
 * delegated caller never gets a challenge it cannot meet.
 */
export class DelegatedTokenRefusedError extends Error {
  readonly statusCode = 403;
  readonly code = 'DELEGATED_TOKEN_REFUSED';

  constructor() {
    super(
      'The operation takes no act-chain token: only the person may do this.'
    );
    this.name = 'DelegatedTokenRefusedError';
  }
}

/**
 * A change the account API refuses because it would leave the account with
 * no way to sign in (#670): `409`, the `last_credential` problem document,
 * such as unlinking the only upstream account of an account that holds no
 * other credential.
 */
export class LastCredentialError extends Error {
  readonly statusCode = 409;
  readonly code = 'LAST_CREDENTIAL';

  constructor() {
    super('The change would leave the account with no way to sign in.');
    this.name = 'LastCredentialError';
  }
}

/**
 * A removal the account API refuses because it would leave the account
 * without the second factor the realm's MFA policy requires of it (#1108):
 * `409`, the `second_factor_required` problem document, such as removing the
 * only passkey of an account that holds no authenticator app while the realm
 * requires a second factor.
 */
export class SecondFactorRequiredError extends Error {
  readonly statusCode = 409;
  readonly code = 'SECOND_FACTOR_REQUIRED';

  constructor() {
    super(
      'The change would remove the last second factor the realm requires of the account.'
    );
    this.name = 'SecondFactorRequiredError';
  }
}

/**
 * A password change whose current password is wrong (#1107): `400`, the
 * `invalid_current_password` problem document. The wrong password counted on
 * the account's failure ladder, as a failed sign-in does. A reset that
 * replaced the password while the change was made is answered the same: the
 * password the caller named is no longer the account's.
 */
export class InvalidCurrentPasswordError extends Error {
  readonly statusCode = 400;
  readonly code = 'INVALID_CURRENT_PASSWORD';

  constructor() {
    super('The current password is not the account’s password.');
    this.name = 'InvalidCurrentPasswordError';
  }
}

/**
 * A one-time code the account API refuses (#1109): `400`, the `invalid_code`
 * problem document, such as a first code that is not the started
 * authenticator-app enrolment's secret's. Nothing was bound, and the
 * enrolment waits for another code.
 */
export class InvalidCodeError extends Error {
  readonly statusCode = 400;
  readonly code = 'INVALID_CODE';

  constructor() {
    super('The code is not valid for this enrolment.');
    this.name = 'InvalidCodeError';
  }
}

/**
 * An account change the account's sign-in methods do not allow as they stand
 * (#1109): `409`, the `conflict` problem document, such as an
 * authenticator-app enrolment for an account that holds one, or a
 * regeneration of recovery codes for an account with no second factor and
 * no passkey. The message names why, for the log only.
 */
export class AccountFactorConflictError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(reason: string) {
    super(`The account's sign-in methods do not allow the change: ${reason}.`);
    this.name = 'AccountFactorConflictError';
  }
}

/**
 * A "this wasn't me" the security log does not take (#689): `409`, the
 * `conflict` problem document, for an entry that is no sign-in, one that
 * names no browser session, the sign-in of the session the token came
 * through, or one reported already. The message names why, for the log only.
 */
export class SecurityLogReportConflictError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(reason: string) {
    super(`The security log entry cannot be reported: ${reason}.`);
    this.name = 'SecurityLogReportConflictError';
  }
}

/**
 * An address change the account does not take as it stands (#690): `409`,
 * the `conflict` problem document, such as a sign-in address change of an
 * account that signs in without one, a contact address for an account whose
 * contact address is its sign-in address, the address the account has
 * already, or an address another account's password took since the change
 * started. The message names why, for the log only.
 */
export class AddressChangeConflictError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(reason: string) {
    super(`The account's addresses do not allow the change: ${reason}.`);
    this.name = 'AddressChangeConflictError';
  }
}

/**
 * A person's deletion of an account only an admin deletes, whatever the
 * realm's policy says (#692): `409`, the `conflict` problem document, for one
 * that holds an admin role or owns a client a service account uses.
 */
export class SelfDeletionConflictError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor() {
    super(
      'Only an admin deletes this account: it holds an admin role or a service account’s client.'
    );
    this.name = 'SelfDeletionConflictError';
  }
}

/**
 * A person's deletion of an account that owns an agent (#1664): `409`, the
 * `conflict` problem document. Nobody deletes it until the deletion says what
 * becomes of its agents (#1715); an admin gets the same answer
 * (`AccountDeletionConflictError`).
 */
export class AgentOwnerDeletionError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor() {
    super('The account owns an agent, so it is not deleted.');
    this.name = 'AgentOwnerDeletionError';
  }
}

/**
 * A handle an agent cannot have (#1664): `409`, the `conflict` problem document.
 *
 * - `handle_taken`: another agent of the realm has it, or had it and is gone.
 *   The two are one answer, so that nobody learns of an agent that is gone.
 * - `handle_fixed`: the agent was bound to a platform once, and keeps the handle
 *   it was bound under. The agent's own `handleFixed` says so to its owner.
 */
export class AgentHandleConflictError extends Error {
  readonly statusCode = 409;
  readonly code = 'CONFLICT';

  constructor(refusal: 'handle_taken' | 'handle_fixed') {
    super(
      refusal === 'handle_taken'
        ? 'The handle is taken in this realm.'
        : 'The handle of an agent does not change once it was bound to a platform.'
    );
    this.name = 'AgentHandleConflictError';
  }
}

/**
 * A change the realm's policy keeps for an admin (#690): `403`, the
 * `disabled_by_realm` problem document, such as a sign-in address change
 * where the realm's `accounts.allowIdentifierChange` is off, or a person's
 * deletion of their account where `accounts.allowSelfDeletion` is (#692).
 */
export class DisabledByRealmError extends Error {
  readonly statusCode = 403;
  readonly code = 'DISABLED_BY_REALM';

  constructor(what: string) {
    super(
      `The realm's policy does not let a person do this themselves: ${what}.`
    );
    this.name = 'DisabledByRealmError';
  }
}

/**
 * An operation or an approval that only a verified account may have (#1665;
 * ADR-015 Decision 8): `403`, the `account_not_verified` problem document. Which
 * proof the account lacks is in the event, never in the answer.
 */
export class AccountNotVerifiedError extends Error {
  readonly statusCode = 403;
  readonly code = 'ACCOUNT_NOT_VERIFIED';

  constructor() {
    super(
      'The account is not verified: the identity it was created with is not proved.'
    );
    this.name = 'AccountNotVerifiedError';
  }
}

/**
 * An approval filed for an account with no passkey to give it with (#1665;
 * ADR-014 Decision 15): `409`, the `passkey_required` problem document. A new
 * passkey, bound after a sign-in with the password alone, is none until its
 * window ends, and a server with passkeys off takes none.
 */
export class PasskeyRequiredError extends Error {
  readonly statusCode = 409;
  readonly code = 'PASSKEY_REQUIRED';

  constructor() {
    super('The account holds no passkey it could approve the operation with.');
    this.name = 'PasskeyRequiredError';
  }
}
