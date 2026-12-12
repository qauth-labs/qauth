import type { Interaction, StepName } from '@qauth-labs/shared-interaction-client';

import { IDENTIFIER_STEP, offers, PASSWORD_RESET_STEP } from '../sign-in/steps';
import { EMAIL_CODE_STEP, NEW_PASSWORD_STEP } from '../sign-up/steps';

/** The account's passkey, asked for as a factor. */
export const WEBAUTHN_GET_STEP = 'urn:qauth:ia:webauthn_get:v1-rc.0' satisfies StepName;

/** A code from the account's authenticator app, asked for as a factor. */
export const TOTP_STEP = 'urn:qauth:ia:totp:v1-rc.0' satisfies StepName;

/** How many digits a TOTP code has: the contract fixes it (ADR-020). */
export const TOTP_DIGITS = 6;

/**
 * Whether the read asks for a factor beyond the password with no account
 * switch beside it: a password reset's factor step (#642, #645), where there
 * is no account to leave. A reset never takes an email code in its place
 * (ADR-017 Decision 8): the engine offers the account's other factors and a
 * recovery code beside it, nothing else.
 *
 * A sign-in's second factor offers the switch ("Not you?"), and its screens
 * are the passkey screens' (#652) and the TOTP screens' (#654); until then it
 * shows the error page. The sign-ins that offer no switch (the account page's
 * sign-in and the fresh sign-in before a sensitive change, a set-up the app
 * asked for, an upstream link) get the factor page too: the read does not say
 * which flow it is, so the page says nothing that is the reset's alone, and
 * keeps the sign-in's title.
 */
export function isFactorWithoutSwitch(interaction: {
  readonly step: string;
  readonly alternatives: readonly string[];
}): boolean {
  return (
    (interaction.step === WEBAUTHN_GET_STEP || interaction.step === TOTP_STEP) &&
    !offers(interaction.alternatives, IDENTIFIER_STEP)
  );
}

/**
 * Whether the read is a step of a password reset, for the page's title:
 * "Forgot password" (`password_reset`), the reset's code (`email_code` with
 * `recovery`, which offers no account switch; a forced update's code does)
 * and its new password (`new_password` with `reset`). Not its factor page,
 * which a sign-in with no switch shows too (`isFactorWithoutSwitch`).
 */
export function isResetStep(
  interaction: Pick<Interaction, 'step' | 'alternatives' | 'params'>
): boolean {
  return (
    interaction.step === PASSWORD_RESET_STEP ||
    (interaction.step === EMAIL_CODE_STEP &&
      interaction.params[EMAIL_CODE_STEP]?.purpose === 'recovery' &&
      !offers(interaction.alternatives, IDENTIFIER_STEP)) ||
    (interaction.step === NEW_PASSWORD_STEP &&
      interaction.params[NEW_PASSWORD_STEP]?.purpose === 'reset')
  );
}
