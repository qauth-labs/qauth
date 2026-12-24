import type { StepName } from '@qauth-labs/shared-interaction-client';

/**
 * The person's profile details (#1506; ADR-020 fork E): sign-up, the first
 * sign-in through an upstream provider and profile completion share it.
 */
export const PROFILE_STEP = 'urn:qauth:ia:profile:v1-rc.0' satisfies StepName;
