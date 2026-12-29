import type { StepName } from '@qauth-labs/shared-interaction-client';

/** Setting up an authenticator app (#653, #654): a new secret, bound after its first code. */
export const TOTP_SETUP_STEP =
  'urn:qauth:ia:totp_setup:v1-rc.0' satisfies StepName;
