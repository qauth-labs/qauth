import type {
  Interaction,
  WebauthnCreateParams,
  WebauthnGetParams,
} from '@qauth-labs/shared-interaction-client';

import { WEBAUTHN_GET_STEP } from '../reset/steps';
import { IDENTIFIER_STEP, offers, PASSWORD_STEP } from '../sign-in/steps';
import { WEBAUTHN_CREATE_STEP } from '../sign-up/steps';

/**
 * Whether the read is the passkey-first offer of a sign-in (#651, #652): the
 * first response with no `login_hint`, `webauthn_get` preferred, with the
 * password and the identifier step beside it. The transaction holds no
 * identifier yet, so the page asks for the address, not the password, beside
 * the passkey; the password page follows the address.
 */
export function isPasskeyFirst(interaction: Pick<Interaction, 'step' | 'alternatives'>): boolean {
  return (
    interaction.step === WEBAUTHN_GET_STEP &&
    offers(interaction.alternatives, IDENTIFIER_STEP) &&
    offers(interaction.alternatives, PASSWORD_STEP)
  );
}

/** The `webauthn_get` step's params in the read, the current step's or an alternative's. */
export function assertionParams(
  interaction: Pick<Interaction, 'params'>
): WebauthnGetParams | undefined {
  return interaction.params[WEBAUTHN_GET_STEP];
}

/** The `webauthn_create` step's params in the read. */
export function creationParams(
  interaction: Pick<Interaction, 'params'>
): WebauthnCreateParams | undefined {
  return interaction.params[WEBAUTHN_CREATE_STEP];
}
