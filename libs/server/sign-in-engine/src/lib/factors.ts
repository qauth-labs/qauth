import {
  type OfferedStep,
  type StepName,
  transactionAmr,
} from '@qauth-labs/server-step-grammar';

import type {
  BoundFactor,
  FactorType,
  MfaMode,
  RealmSignInPolicy,
  SignInAccount,
  SignInMethod,
} from './ports';

/**
 * The downgrade rule, the MFA policy (ADR-017 Decision 4) and the allowed
 * methods (ADR-020 §2 B), as pure functions of the account, the transaction
 * and the policy the round runs under: the stricter of the realm's and the
 * client's (`effectiveSignInPolicy`).
 */

/**
 * How strong each first factor is: a passkey above a password. A second
 * factor is not ranked: the MFA policy asks for it, the downgrade rule does
 * not. An upstream sign-in ranks with the password: {@link UPSTREAM_STRENGTH}.
 */
export const FIRST_FACTOR_STRENGTH: Readonly<
  Partial<Record<FactorType, number>>
> = Object.freeze({
  password: 1,
  passkey: 2,
});

/**
 * How strong a sign-in through an upstream identity provider is (#639): with
 * the password, below a passkey (ADR-017 Decision 4, decided 2026-10-23). An
 * account that holds a passkey proves it after its upstream sign-in, whatever
 * the MFA policy says.
 */
export const UPSTREAM_STRENGTH = 1;

/**
 * Whether a factor is new at `now` (#1064; ADR-017 Decision 8, amended
 * 2026-11-12): bound after a sign-in that proved only the password, inside
 * the realm's window.
 */
export function isNewFactor(factor: BoundFactor, now: number): boolean {
  return factor.newUntil !== undefined && now < factor.newUntil;
}

/**
 * The account as the rules that guard it against its password read it
 * (#1064): every factor that is not new. A new factor signs in as usual, but
 * it is not the account's strongest factor for the downgrade rule, the TOTP
 * owed after a first factor, a reset or a forced password update. Disabled
 * factors stay, as they always count as bound.
 */
export function settledAccount(
  account: SignInAccount,
  now: number
): SignInAccount {
  if (!account.factors.some((factor) => isNewFactor(factor, now)))
    return account;
  return Object.freeze({
    ...account,
    factors: Object.freeze(
      account.factors.filter((factor) => !isNewFactor(factor, now))
    ),
  });
}

/**
 * Whether the account holds a factor beyond its password: a passkey or a
 * second factor, disabled or not (a disabled factor still counts as bound).
 */
export function holdsFactorBeyondPassword(account: SignInAccount): boolean {
  return account.factors.some((factor) => factor.type !== 'password');
}

/**
 * Whether a reset of the account's password must prove another factor first
 * (ADR-017 Decision 8, amended 2026-11-12; #1064): the account holds a
 * factor beyond its password that is not new at `now`. A mailbox alone, an
 * email code or a mailed link, never stands in for one. The engine's own
 * reset reads this, and so does every other path that replaces a password
 * on a mailbox's word alone.
 */
export function resetOwesFactorBeyondPassword(
  account: SignInAccount,
  now: number
): boolean {
  return holdsFactorBeyondPassword(settledAccount(account, now));
}

/** The strength of one factor type: 0 for a factor the downgrade rule does not rank. */
export function factorStrength(factor: FactorType | undefined): number {
  return factor === undefined ? 0 : (FIRST_FACTOR_STRENGTH[factor] ?? 0);
}

/**
 * The strength of the account's strongest bound first factor. A disabled
 * factor counts: disabling one never lowers what a sign-in must prove.
 */
export function strongestBoundFactor(account: SignInAccount): number {
  let strongest = 0;
  for (const factor of account.factors)
    strongest = Math.max(strongest, factorStrength(factor.type));
  return strongest;
}

/**
 * The strength of the strongest first factor the transaction proved.
 * `factorOf` names the factor each step proves: the engine passes its
 * handlers', so a step and its rank have one source. An `upstream` step
 * proves {@link UPSTREAM_STRENGTH}.
 */
export function provenFactorStrength(
  verified: readonly OfferedStep[],
  factorOf: (step: StepName) => FactorType | undefined
): number {
  let strongest = 0;
  for (const step of verified) {
    const strength =
      step.step === 'upstream'
        ? UPSTREAM_STRENGTH
        : factorStrength(factorOf(step.step));
    strongest = Math.max(strongest, strength);
  }
  return strongest;
}

/** Whether a mode asks this account for a second factor. `optional` lets the person choose, so it asks nothing. */
function requires(mode: MfaMode, account: SignInAccount): boolean {
  return (
    mode === 'required' || (mode === 'required_for_admins' && account.admin)
  );
}

/** Whether the round's policy requires a second factor of this account. */
export function secondFactorRequired(
  policy: Pick<RealmSignInPolicy, 'mfa'>,
  account: SignInAccount
): boolean {
  return requires(policy.mfa, account);
}

/**
 * The sign-in method each step proves or binds (ADR-020 §2 B, #1504): what
 * the round's allowed methods decide about the step. A reset is the
 * password's, since it sets one. A step not listed here belongs to no
 * method: the identifier, the email code, the second factors, a recovery
 * code. `new_password` is not listed either, because what it is for decides:
 * a registration, a reset or a forced update, each with its own gate.
 */
const METHOD_OF_STEP: Readonly<Partial<Record<StepName, SignInMethod>>> =
  Object.freeze({
    password: 'password',
    password_reset: 'password',
    webauthn_get: 'passkey',
    webauthn_create: 'passkey',
    upstream: 'upstream',
  });

/** Whether the round's policy allows `step`: its method is allowed, or it belongs to none. */
export function stepAllowed(
  policy: Pick<RealmSignInPolicy, 'methods'>,
  step: StepName
): boolean {
  const method = METHOD_OF_STEP[step];
  return method === undefined || policy.methods.includes(method);
}

/** Whether the transaction's `amr` carries `mfa`: the only way to meet a policy that requires a second factor. */
export function provesMfa(verified: readonly OfferedStep[]): boolean {
  return transactionAmr(verified)?.includes('mfa') ?? false;
}
