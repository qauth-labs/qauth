import { EMAIL_ATTR_KEY } from '@qauth-labs/fastify-plugin-federation';
import { isValidEmail } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { trustedAttributeOf } from './trusted-attributes';

/**
 * Trust-ordered OIDC email claim resolution (ADR-002, issue #229).
 *
 * The BREAKING #229 semantics in one place: `email`/`email_verified` resolve
 * exclusively from VERIFIED `user_attributes` rows using the ADR-002 trust
 * order (`wallet > oidc_* > self_reported`, expiry-aware — see
 * `trustedAttributeOf`), where a row a method the plugin loader built
 * from an upstream OpenID Connect preset wrote ranks with `oidc_*` by its
 * recorded provenance (#671), on every role alike. When no verified email
 * attribute exists, BOTH claims are OMITTED entirely — never null, never
 * present-but-false. There is deliberately no compatibility flag.
 *
 * A `wallet` row is asserted only while the realm still trusts the issuer it
 * rests on (`isWalletAttributeIssuerStillTrusted`, ANT-2026-ULJIA4P4). The
 * issuer-trust gate otherwise runs at presentation only, and none of the sites
 * below presents anything. A row that fails it is treated as absent, so the
 * next source in the trust order answers. Revocation is NOT re-checked here,
 * because that would put a status-list fetch on every token grant; the
 * account's next wallet sign-in withdraws a revoked credential's rows.
 *
 * A verified address is asserted only when it passes `emailSchema`, the rule
 * the check of an access token applies to its `email` (#1848). An upstream
 * provider's address is stored as it was sent, and one outside the rule would
 * make the server refuse its own token. BOTH claims are then omitted; no source
 * of lower trust answers in its place.
 *
 * The pair is typed with `email_verified: true` as a literal: an email claim
 * is only ever asserted for a verified value, so email-present-plus-
 * verified-false is unrepresentable at compile time. Presence IS the
 * verification signal (OIDC Core 1.0 §5.1).
 *
 * Release is a separate question, decided by the granted scopes: the pair
 * reaches a token or a response only under the `email` scope (OIDC Core §5.4).
 * Every emission site therefore calls {@link resolveEmailClaimsForScopes}:
 * authorization_code (access + ID token from ONE call), refresh rotation,
 * RFC 8693 token exchange, the RFC 7523 jwt-bearer grant, and userinfo. The
 * login-time verified-account gate (`accounts.requireVerifiedAccount`) is a
 * separate control and does not read this.
 */
export type EmailClaims =
  | { email: string; email_verified: true }
  | Record<string, never>;

/** The OIDC scope that releases `email` / `email_verified` (OIDC Core §5.4). */
export const EMAIL_SCOPE = 'email';

/**
 * The email claims a token or response with `grantedScopes` may carry: the
 * trust-ordered pair of {@link resolveEmailClaims} when `email` was granted,
 * nothing otherwise. The attribute lookup is skipped when the scope is absent.
 *
 * This is the one rule for every emission site, access tokens included
 * (ANT-2026-2O0T72HY, decided 2026-10-19). An access token is a JWT the client
 * can read, so a claim gated in the ID token and at userinfo but not in the
 * access token would be gated nowhere.
 */
export async function resolveEmailClaimsForScopes(
  fastify: FastifyInstance,
  user: EmailClaimsSubject,
  grantedScopes: Iterable<string>
): Promise<EmailClaims> {
  for (const scope of grantedScopes) {
    if (scope === EMAIL_SCOPE) {
      return resolveEmailClaims(fastify, user);
    }
  }
  return {};
}

/**
 * The account whose email claims are resolved: the row the caller already
 * read in the request's realm (#489). Its realm decides which wallet issuers
 * are still trusted, so no second lookup by the bare id is made.
 */
export interface EmailClaimsSubject {
  readonly id: string;
  readonly realmId: string;
}

export async function resolveEmailClaims(
  fastify: FastifyInstance,
  user: EmailClaimsSubject
): Promise<EmailClaims> {
  const email = await trustedAttributeOf(fastify, user, EMAIL_ATTR_KEY);
  if (email === undefined) return {};
  if (!isValidEmail(email)) {
    // Never the address: it is personal data.
    fastify.log.debug(
      { userId: user.id },
      'email claims left out: the verified address is not one a token may carry'
    );
    return {};
  }
  return { email, email_verified: true };
}
