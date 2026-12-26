/**
 * The verification half of a sign-in method (ADR-003): what every provider
 * QAuth registers implements, and what an AuthMethod extends.
 *
 * The auth engine depends only on this contract: it resolves a provider by
 * `type`, calls `verify()`, and upserts the attributes from
 * `extractAttributes()`. It contains no provider-specific logic, so new
 * providers are added without changing the engine.
 *
 * EXPERIMENTAL as part of this package, the plugin API of ADR-018 §4: it may
 * change in a minor release.
 *
 * @see https://docs.qauth.dev/reference/records/adr/003-credential-provider-interface/
 */

/**
 * Level of assurance for a verified identity, aligned with eIDAS Levels of
 * Assurance (LoA) and ISO/IEC 29115. Propagated downstream as the OIDC `acr`
 * claim; `'low'` credentials (e.g. self-asserted email/password) carry no `acr`
 * claim per ADR-003.
 *
 * @experimental
 */
export type AssuranceLevel = 'low' | 'substantial' | 'high'; // eIDAS LoA / ISO 29115

/**
 * The result of a successful {@link CredentialProvider.verify} call: a
 * provider-scoped subject identifier, the assurance level of the verification,
 * and the raw claims the provider observed.
 *
 * @experimental
 */
export interface VerifiedIdentity {
  /**
   * Subject identifier as known to the upstream provider (e.g. the normalized
   * email for password, a DID for a wallet). Never used directly as the token
   * `sub` — the engine maps it to the internal `users.id`.
   */
  externalSub: string;
  /** Assurance level of this verification (eIDAS LoA / ISO 29115). */
  assuranceLevel: AssuranceLevel;
  /** Unprocessed claims exactly as returned by the provider, before extraction. */
  rawClaims: Record<string, unknown>;
  /**
   * When the provider last authenticated the person, in epoch milliseconds,
   * as the provider vouches for it (an ID token's `auth_time`): not when it
   * answered. Absent when it does not say, and the sign-in then never counts
   * as a new one where a new one is needed.
   */
  authenticatedAt?: number;
}

/**
 * A single normalized user attribute derived from a {@link VerifiedIdentity},
 * ready to be upserted into `user_attributes`. Trust ordering during claim
 * resolution is driven by `source` and `verified`.
 *
 * @experimental
 */
export interface UserAttribute {
  /**
   * Origin of the attribute (e.g. `'self_reported'`, `'wallet'`,
   * `'oidc_google'`). Drives trust ordering during claim resolution.
   */
  source: string;
  /** Attribute key (e.g. `'email'`). */
  attrKey: string;
  /** Attribute value. */
  attrValue: string;
  /** Whether the provider verified this attribute. */
  verified: boolean;
  /** Optional expiry after which the attribute must be re-verified. */
  expiresAt?: Date;
}

/**
 * Strategy interface implemented by every authentication method (ADR-003).
 *
 * @experimental
 */
export interface CredentialProvider {
  /**
   * Stable discriminator the server's provider registry registers and
   * resolves this provider by (e.g. `'password'`, `'wallet'`).
   */
  readonly type: string;
  /**
   * Verify the provider-specific `input` and resolve a normalized
   * {@link VerifiedIdentity}. Implementations reject on verification failure.
   */
  verify(input: unknown): Promise<VerifiedIdentity>;
  /**
   * Derive normalized {@link UserAttribute} rows from a successful verification
   * result, ready to be upserted into `user_attributes`.
   */
  extractAttributes(result: VerifiedIdentity): UserAttribute[];
}
