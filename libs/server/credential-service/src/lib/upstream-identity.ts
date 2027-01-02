/**
 * WHOM A CREDENTIAL IS GOT FROM (ADR-014 §9 and §13, #1716): the identity QAuth has
 * on an outside platform, such as an app there. Which one it is gets decided before
 * the adapter is called.
 */

/** The claims of an app assertion, the one thing that is signed with an identity's key. */
export interface AppAssertionClaims {
  /** The identity's {@link UpstreamIdentity.upstreamId}. */
  readonly iss: string;
  readonly iat: number;
  readonly exp: number;
}

/** An identity on a platform. Its key stays where it is: QAuth asks for a signature. */
export interface UpstreamIdentity {
  /** The platform's id of it. */
  readonly upstreamId: string;
  /** The config of the adapter for it, as it was written. */
  readonly config: unknown;
  /** Sign an app assertion with the key of this identity. */
  signAppAssertion(claims: AppAssertionClaims): Promise<string>;
}

/** The identity an adapter gets credentials from in a realm, for a tree that names no agent. */
export type FindUpstreamIdentity = (asked: {
  readonly realmId: string;
  readonly adapter: string;
}) => Promise<UpstreamIdentity | undefined>;
