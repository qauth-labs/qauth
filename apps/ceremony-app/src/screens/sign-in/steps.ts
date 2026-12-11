import type { StepName } from '@qauth-labs/shared-interaction-client';

import { CONSENT_STEP } from '../consent/steps';

/**
 * The steps the sign-in screens show or offer, by their full step name. The
 * generated client's `StepName` holds each one to the contract.
 */
export const IDENTIFIER_STEP: StepName = 'urn:qauth:ia:identifier:v1-rc.0';
export const PASSWORD_STEP: StepName = 'urn:qauth:ia:password:v1-rc.0';

/** "Use another account" (#548): a new interaction for the same request, no session ends. */
export const ADD_ACCOUNT_STEP: StepName = 'urn:qauth:ia:add_account:v1-rc.0';
/** "Create account" (#1079): the sign-in becomes a registration. */
export const REGISTER_STEP: StepName = 'urn:qauth:ia:register:v1-rc.0';
/** "I have an account" (#1079): beside a registration's address step, back to the sign-in. */
export const SIGN_IN_STEP: StepName = 'urn:qauth:ia:sign_in:v1-rc.0';
/** "Forgot password?": the reset's first step. */
export const PASSWORD_RESET_STEP: StepName = 'urn:qauth:ia:password_reset:v1-rc.0';
/** The realm's upstream identity providers, beside the first step. */
export const UPSTREAM_STEP: StepName = 'urn:qauth:ia:upstream:v1-rc.0';

/**
 * The sign-in methods "Try another way" may list, the strongest first as the
 * engine orders its alternatives (ADR-017 Decision 4): a step here that the
 * read offers as an alternative is a method; every other alternative is a path
 * the screens show on their own (a switch, a reset, a registration, the
 * upstream providers) or none at all.
 */
export const METHOD_STEPS: readonly StepName[] = [
  'urn:qauth:ia:webauthn_get:v1-rc.0',
  'urn:qauth:ia:totp:v1-rc.0',
  PASSWORD_STEP,
  'urn:qauth:ia:recovery_code:v1-rc.0',
];

/** Whether the read offers `step` beside its current step. */
export function offers(alternatives: readonly string[], step: StepName): boolean {
  return alternatives.includes(step);
}

/**
 * The read's alternatives that "Try another way" lists, in the read's order
 * (strongest first). Before a first factor succeeds the engine offers every
 * account the same list, so this one is the same too; after it, the list is
 * that account's remaining methods.
 */
export function methodAlternatives(alternatives: readonly string[]): StepName[] {
  return alternatives.filter((step): step is StepName =>
    (METHOD_STEPS as readonly string[]).includes(step)
  );
}

/**
 * The steps whose pages load the sign-in script (`enhance/sign-in.js`): the
 * sign-in screens', and the consent's (#630), whose page names the signed-in
 * account once the script has read it. The start page's route names it in
 * its head for these alone.
 */
export const SIGN_IN_SCRIPT_STEPS: ReadonlySet<string> = new Set([
  IDENTIFIER_STEP,
  PASSWORD_STEP,
  CONSENT_STEP,
]);
