import type { StepName } from '@qauth-labs/shared-interaction-client';

/** Whether an identity a provider proved, and no account holds, starts an account or joins one (#670). */
export const UPSTREAM_LINK_STEP =
  'urn:qauth:ia:upstream_link:v1-rc.0' satisfies StepName;
