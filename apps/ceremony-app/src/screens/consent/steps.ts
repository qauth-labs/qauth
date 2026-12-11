import type { StepName } from '@qauth-labs/shared-interaction-client';

/**
 * The consent step (#629, #630): an authorization request's allow or deny, and
 * the device authorization grant's, which reuses it (#661). The generated
 * client's `StepName` holds it to the contract.
 */
export const CONSENT_STEP = 'urn:qauth:ia:consent:v1-rc.0' satisfies StepName;
