import { z } from 'zod';

/** The longest `label` an upstream credential keeps: an email address's own bound. */
export const UPSTREAM_ACCOUNT_LABEL_MAX_LENGTH = 254;

/**
 * The `credential_data` JSONB shape of a credential an upstream identity
 * provider holds (#639): a `user_credentials` row whose `provider_type` is the
 * provider's AuthMethod type (`oidc_<alias>`, or a plugin's type) and whose
 * `external_sub` is the provider's subject. This module is its only owner:
 * nothing else may hand-roll the object.
 *
 * - `kind` is {@link UPSTREAM_CREDENTIAL_KIND}, which tells such a row apart
 *   whatever its type.
 * - `iss` is the issuer that named the subject (an OpenID Connect
 *   provider's ID token `iss`; a plugin's `rawClaims.iss`, which the
 *   AuthMethod contract requires). The sign-in flow writes it on every
 *   credential it creates and refuses an identity without one; a later
 *   sign-in whose issuer differs, and a row without one, is refused: a
 *   subject is the provider's only together with its issuer (OpenID Connect
 *   Core 1.0 §5.7).
 * - `verified` is whether the account counts as verified: `true` when the
 *   provider's verified switch was on as the account was created (ADR-020
 *   §3), `false` until QAuth verified the address itself.
 * - `label` is what the person knows the identity by, such as the email
 *   address the provider gave (#1507): text for the account's own list of its
 *   linked accounts. The provider said it once, as the credential was
 *   created, and nothing verified it: no lookup, no match and no token reads
 *   it. Absent when the provider gave none that can be shown, and on a
 *   credential older than it.
 *
 * Keys are snake_case, like every `credential_data` shape. Deliberately NOT
 * `.strict()`: a later change may add a sibling key, and today's binary must
 * keep reading the row then.
 */
export const upstreamCredentialDataSchema = z.object({
  kind: z.literal('upstream'),
  iss: z.string().min(1).max(2048).optional(),
  verified: z.boolean(),
  label: z.string().min(1).max(UPSTREAM_ACCOUNT_LABEL_MAX_LENGTH).optional(),
});

export type UpstreamCredentialData = z.infer<
  typeof upstreamCredentialDataSchema
>;

/** The `kind` of an upstream provider's credential data. */
export const UPSTREAM_CREDENTIAL_KIND = 'upstream';

/** Whether `credentialData` claims to be an upstream provider's, well formed or not. */
export function isUpstreamCredentialData(credentialData: unknown): boolean {
  return (
    typeof credentialData === 'object' &&
    credentialData !== null &&
    (credentialData as Record<string, unknown>)['kind'] ===
      UPSTREAM_CREDENTIAL_KIND
  );
}
