import type { StepName } from '@qauth-labs/shared-interaction-client';

/** The account chooser (`prompt=select_account`, #657): its full step name. */
export const SELECT_ACCOUNT_STEP =
  'urn:qauth:ia:select_account:v1-rc.0' satisfies StepName;
