import type {
  DeviceCodeParams,
  DeviceConfirmParams,
  Interaction,
  StepName,
} from '@qauth-labs/shared-interaction-client';

/**
 * The code entry of the device authorization grant (#660, #661; RFC 8628
 * §3.3): the person types the code their device shows.
 */
export const DEVICE_CODE_STEP =
  'urn:qauth:ia:device_code:v1-rc.0' satisfies StepName;

/** The confirmation that always follows it, also after `verification_uri_complete`. */
export const DEVICE_CONFIRM_STEP =
  'urn:qauth:ia:device_confirm:v1-rc.0' satisfies StepName;

/** The longest code the answer takes (the contract's `user_code`): room for spaces and dashes. */
export const USER_CODE_MAX_LENGTH = 32;

/** A code as a device shows it, for the field's hint: RFC 8628's own example, which no device gets. */
export const USER_CODE_EXAMPLE = 'WDJB-MJHT';

/** The `device_code` step's params in the read: how many letters the code has. */
export function deviceCodeParams(
  interaction: Pick<Interaction, 'params'>
): DeviceCodeParams | undefined {
  return interaction.params[DEVICE_CODE_STEP];
}

/** The `device_confirm` step's params in the read: the code to compare, and when it was asked for. */
export function deviceConfirmParams(
  interaction: Pick<Interaction, 'params'>
): DeviceConfirmParams | undefined {
  return interaction.params[DEVICE_CONFIRM_STEP];
}
