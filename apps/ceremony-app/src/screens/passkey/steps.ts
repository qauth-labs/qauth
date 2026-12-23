import type {
  Interaction,
  WebauthnCreateParams,
  WebauthnGetParams,
} from '@qauth-labs/shared-interaction-client';

import { WEBAUTHN_GET_STEP } from '../reset/steps';
import {
  IDENTIFIER_STEP,
  offers,
  PASSWORD_STEP,
  REGISTER_STEP,
  UPSTREAM_STEP,
} from '../sign-in/steps';
import { WEBAUTHN_CREATE_STEP } from '../sign-up/steps';
import { WALLET_STEP } from '../wallet/steps';

/** The ways the server offers beside a sign-in's first step alone, before anyone is named. */
const FIRST_STEP_WAYS = [REGISTER_STEP, UPSTREAM_STEP, WALLET_STEP] as const;

/**
 * Whether the read is the passkey-first offer of a sign-in (#651, #652): the
 * first response with no `login_hint`, `webauthn_get` preferred, with the
 * password and the identifier step beside it. The transaction holds no
 * identifier yet, so the page asks for the address, not the password, beside
 * the passkey; the password page follows the address.
 *
 * A realm that allows no password (`signIn.methods`, #1504) offers no
 * identifier step either, as an address would lead to the passkey again.
 * There a way only a first step has, "Create account", an upstream provider
 * or a wallet, tells it apart. With none of them the read is the same as an
 * account's passkey asked for as a factor, and its page serves both
 * (`reset/factor-screen.tsx`).
 */
export function isPasskeyFirst({
  step,
  alternatives,
}: Pick<Interaction, 'step' | 'alternatives'>): boolean {
  if (step !== WEBAUTHN_GET_STEP) return false;
  return offers(alternatives, PASSWORD_STEP)
    ? offers(alternatives, IDENTIFIER_STEP)
    : FIRST_STEP_WAYS.some((way) => offers(alternatives, way));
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
