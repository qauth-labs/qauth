import type { StepName } from '@qauth-labs/shared-interaction-client';

/**
 * The set-up of an account an admin created (#1388; ADR-019 Decision 7): the
 * one step its mailed or copied link opens, which sets the account's first
 * password or passkey.
 */
export const ACCOUNT_SETUP_STEP =
  'urn:qauth:ia:account_setup:v1-rc.0' satisfies StepName;
