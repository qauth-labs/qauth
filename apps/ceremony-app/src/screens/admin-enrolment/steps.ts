import type {
  AdminEnrolmentParams,
  Interaction,
  StepName,
} from '@qauth-labs/shared-interaction-client';

/**
 * The one-time enrolment of an admin account the break-glass CLI created
 * (#621, #622; ADR-019 Decision 7): the step its enrolment page starts, which
 * registers the account's first passkey.
 */
export const ADMIN_ENROLMENT_STEP =
  'urn:qauth:ia:admin_enrolment:v1-rc.0' satisfies StepName;

/** The `admin_enrolment` step's params in the read: the passkey's creation options. */
export function enrolmentParams(
  interaction: Pick<Interaction, 'params'>
): AdminEnrolmentParams | undefined {
  return interaction.params[ADMIN_ENROLMENT_STEP];
}
