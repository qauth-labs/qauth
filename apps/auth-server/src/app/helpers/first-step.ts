import { stepUrn } from '@qauth-labs/shared-interaction-contract';

import { IDENTIFIER_STEP, type InteractionStep } from './interaction-record';
import { WALLET_STEP } from './wallet-steps';

/** The `upstream` step's name (`urn:qauth:ia:upstream:v1-rc.0`, #639). */
const UPSTREAM_STEP = stepUrn('upstream');

/** The ways to sign in that need no address, in the order a first step prefers them. */
const WITHOUT_ADDRESS = [UPSTREAM_STEP, WALLET_STEP] as const;

/**
 * A sign-in's first step for a realm that allows neither a password nor a
 * passkey (`signIn.methods`, #1504): an address leads to no factor there, so
 * the identifier step gives its place to the upstream providers beside it, or
 * to the wallet sign-in, and the rest stays beside that. `null` when the step
 * is no identifier step, or nothing beside it can take its place.
 *
 * It reads no account, so the first step stays the same for every account
 * (ADR-017 Decision 4).
 */
export function withoutIdentifierStep(
  step: InteractionStep
): InteractionStep | null {
  if (step.name !== IDENTIFIER_STEP) return null;
  const first = WITHOUT_ADDRESS.find((name) =>
    step.alternatives.includes(name)
  );
  if (first === undefined) return null;
  const alternativeParams = { ...step.alternativeParams };
  const params = alternativeParams[first] ?? {};
  delete alternativeParams[first];
  return {
    name: first,
    params: { ...params },
    alternatives: step.alternatives.filter((name) => name !== first),
    ...(Object.keys(alternativeParams).length === 0
      ? {}
      : { alternativeParams }),
  };
}
