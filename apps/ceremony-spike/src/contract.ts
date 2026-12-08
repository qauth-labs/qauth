/**
 * The few Interaction API names the spike's fixture and stub use, written out
 * so the stub runs under Node's type stripping and the client bundle carries
 * no contract code. `contract.test.ts` holds each equal to
 * `@qauth-labs/shared-interaction-contract`, the contract the real auth server
 * serves (#616).
 */

/** `INTERACTION_API_PREFIX`: the versioned path of the Interaction API. */
export const INTERACTION_API_PREFIX = '/interaction/v1-rc.0';

/** `CEREMONY_PAGE_PREFIX`: the ceremony page of an interaction, `/ui/interaction/{id}`. */
export const CEREMONY_PAGE_PREFIX = '/ui/interaction/';

/** `FLOW_COOKIE_NAME`: the cookie that binds an interaction to its browser. */
export const FLOW_COOKIE_NAME = '__Host-qauth_flow';

/**
 * What every QAuth cookie's name starts with (`__Host-qauth_flow`,
 * `__Host-qauth_session`, …): the proxy strips them from `/ui/*`, and the app
 * refuses a request that still carries one (ADR-019 Decision 5).
 */
export const QAUTH_COOKIE_PREFIX = '__Host-qauth_';

/** An interaction id: 43 base64url characters (`ceremonyPagePath`'s check). */
export const INTERACTION_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;

/** `stepUrn(name)`: a step's name on the wire. */
export function stepUrn(name: string): string {
  return `urn:qauth:ia:${name}:v1-rc.0`;
}

export const IDENTIFIER_STEP = stepUrn('identifier');
export const PASSWORD_STEP = stepUrn('password');

/**
 * The wallet sign-in's waiting step. The contract has no wallet step yet: the
 * wallet pages move to the ceremony app later (#620). The stub uses this name
 * so the spike can check the QR page's polling script under the policy.
 */
export const WALLET_STEP = stepUrn('wallet_presentation');

/**
 * The step read's members the fixture renders from: part of the contract's
 * `Interaction`. The steps it renders have empty `params`.
 */
export interface StepRead {
  readonly step: string;
  readonly error?: string;
  readonly csrf: string;
  readonly formAction?: string;
  readonly expiresAt: string;
}
