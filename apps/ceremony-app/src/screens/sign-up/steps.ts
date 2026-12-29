import type {
  Interaction,
  StepName,
} from '@qauth-labs/shared-interaction-client';

import { IDENTIFIER_STEP, offers, SIGN_IN_STEP } from '../sign-in/steps';

/**
 * The steps of a registration (#640) and of an account's verification (#638)
 * that the sign-up screens show (#644), by their full step name. The
 * generated client's `StepName` holds each one to the contract. The code and
 * new-password screens serve the reset and the forced password update too
 * (#645), and the bot challenge a sign-in as well as a registration (#643).
 */
export const EMAIL_CODE_STEP =
  'urn:qauth:ia:email_code:v1-rc.0' satisfies StepName;
export const NEW_PASSWORD_STEP =
  'urn:qauth:ia:new_password:v1-rc.0' satisfies StepName;
export const CAPTCHA_STEP = 'urn:qauth:ia:captcha:v1-rc.0' satisfies StepName;
export const WEBAUTHN_CREATE_STEP =
  'urn:qauth:ia:webauthn_create:v1-rc.0' satisfies StepName;

/**
 * Whether the read is a registration's passkey-first offer (#655): the
 * passkey creation, with the address step offered beside it. Beside
 * `webauthn_create` the Interaction API offers `identifier` only as a passkey
 * sign-up's way to an email address, never as the account switch
 * (`interaction-switch.ts`), so an enrolment after a sign-in, or the passkey a
 * recovery code binds, is never read as a sign-up. A realm that allows no
 * password (`signIn.methods`, #1504) takes no address: there the way back to
 * the sign-in (`sign_in`), which only a registration's first step has, says so.
 */
export function isPasskeyFirstRegistration(interaction: {
  readonly step: string;
  readonly alternatives: readonly string[];
}): boolean {
  return (
    interaction.step === WEBAUTHN_CREATE_STEP &&
    (offers(interaction.alternatives, IDENTIFIER_STEP) ||
      offers(interaction.alternatives, SIGN_IN_STEP))
  );
}

/**
 * Whether the read is a step of a registration, for the page's title: the
 * address step beside `sign_in`, the passkey-first offer, a registration's
 * code (eight digits to verify the account) or a new account's password.
 */
export function isRegistrationStep(
  interaction: Pick<Interaction, 'step' | 'alternatives' | 'params'>
): boolean {
  const code = interaction.params[EMAIL_CODE_STEP];
  return (
    (interaction.step === IDENTIFIER_STEP &&
      offers(interaction.alternatives, SIGN_IN_STEP)) ||
    isPasskeyFirstRegistration(interaction) ||
    (interaction.step === EMAIL_CODE_STEP &&
      code?.purpose === 'verify_account' &&
      code.length === 8) ||
    (interaction.step === NEW_PASSWORD_STEP &&
      interaction.params[NEW_PASSWORD_STEP]?.purpose === 'register')
  );
}
