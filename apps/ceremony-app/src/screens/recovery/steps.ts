import type {
  Interaction,
  StepName,
} from '@qauth-labs/shared-interaction-client';

/** "Use a recovery code" (#650): one code in place of a lost second factor. */
export const RECOVERY_CODE_STEP =
  'urn:qauth:ia:recovery_code:v1-rc.0' satisfies StepName;

/** "Save your recovery codes" (#650): a new set, shown once. */
export const RECOVERY_CODES_STEP =
  'urn:qauth:ia:recovery_codes:v1-rc.0' satisfies StepName;

/**
 * An example of a code's shape, for the field's format line: the contract's
 * own example, four groups of four base32 characters.
 */
export const RECOVERY_CODE_EXAMPLE = 'k7qd-2mvw-x4ra-p6tn';

/**
 * The longest a typed code may be (the contract's `recovery_code`): a code
 * with a space or a dash between any two characters.
 */
export const RECOVERY_CODE_MAX_LENGTH = 39;

/**
 * Whether a read already took the set's codes (#650): the step's params say
 * `shown`. A reload draws the page that says so, with no list and no download.
 */
export function codesShown(
  interaction: Pick<Interaction, 'step' | 'params'>
): boolean {
  if (interaction.step !== RECOVERY_CODES_STEP) return false;
  return interaction.params?.[RECOVERY_CODES_STEP]?.shown === true;
}
