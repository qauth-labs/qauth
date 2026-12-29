import type { StepName } from '@qauth-labs/shared-interaction-client';

/** The confirmation of an RP-initiated logout (#675): its full step name. */
export const LOGOUT_CONFIRM_STEP =
  'urn:qauth:ia:logout_confirm:v1-rc.0' satisfies StepName;
