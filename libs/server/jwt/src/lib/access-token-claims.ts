import {
  agentTaskDetailsSchema,
  emailSchema,
} from '@qauth-labs/shared-validation';
import { z } from 'zod';

import type { JWTPayload } from '../types/jwt-service';

/**
 * Runtime claim-shape validation for verified access tokens.
 *
 * `jose`'s {@link jwtVerify} verifies the JWT *signature* and the registered
 * temporal/issuer/audience claims — it does NOT assert that application claims
 * have the shape this server expects. A token can therefore be cryptographically
 * valid yet carry, say, a numeric `sub` or an `email` that is not a string. Casting
 * such a payload with `as string` (the previous behaviour) silently mis-types it
 * and pushes the corruption downstream.
 *
 * This schema runs AFTER signature verification and rejects a malformed-but-signed
 * token, so consumers always receive a well-typed {@link JWTPayload}. It is kept
 * intentionally minimal and aligned with the QAuth token claim model:
 *
 * - `sub` is the only always-present claim (RFC 7519 §4.1.2).
 * - `email` / `email_verified` are OMITTED for client_credentials tokens, so they
 *   are optional; when present they must be a well-formed email / boolean. What
 *   an address is, `emailSchema` alone says: the auth server puts only what it
 *   accepts into a token, so no token it issues is refused here for its address
 *   (#1848).
 * - All registered/optional claims are validated only for type, not presence,
 *   except `sub`.
 *
 * Unknown claims are passed through untouched (`.passthrough()` semantics via
 * `.loose()`) — this validator narrows the claims QAuth consumes, it is not an
 * allowlist of permitted claims.
 */
const actClaimSchema: z.ZodType<NonNullable<JWTPayload['act']>> = z.lazy(() =>
  // Loose, as an exchange copies an inherited actor with the members it does
  // not know (ADR-014 §3, #1700).
  z.looseObject({
    sub: z.string(),
    // What tells an admin's act chain from an agent's (#523, #1700): an admin
    // is named with its client, an agent with its profile.
    iss: z.string().optional(),
    sub_profile: z.string().optional(),
    client_id: z.string().optional(),
    act: actClaimSchema.optional(),
  })
);

export const accessTokenClaimsSchema = z.looseObject({
  // RFC 7519 §4.1.2 — subject. Always present on tokens this server mints.
  sub: z.string(),
  // OIDC identity claims. Omitted entirely for client_credentials tokens, so
  // optional; a present-but-malformed value is rejected rather than coerced.
  email: emailSchema.optional(),
  email_verified: z.boolean().optional(),
  // OAuth client identifier (`client_id` claim).
  client_id: z.string().optional(),
  // The name the client declared (#1148): display text, never verified.
  client_name: z.string().optional(),
  // Space-separated granted scopes (omitted when none granted).
  scope: z.string().optional(),
  // RFC 8707 audience — single or multiple.
  aud: z.union([z.string(), z.array(z.string())]).optional(),
  // RFC 8693 §4.1 delegation actor (nested chain).
  act: actClaimSchema.optional(),
  // RFC 9449 §6.1 confirmation of a DPoP-bound token: the key's base64url
  // SHA-256 thumbprint. A `cnf` without a well-formed `jkt` is refused rather
  // than read as unbound: a resource that ignored it would accept the token
  // as a bearer token, the downgrade RFC 9449 §7.2 forbids.
  cnf: z
    .looseObject({
      jkt: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
    })
    .optional(),
  // RFC 9068 §2.2.1 (#662): when the user signed in, in epoch seconds, and
  // the RFC 8176 methods. A malformed value is refused rather than read as
  // no sign-in: an operation that asks for a fresh one reads both.
  auth_time: z.number().int().nonnegative().optional(),
  amr: z.array(z.string()).optional(),
  // The browser session behind an account API token (#663). A malformed
  // value is refused rather than read as no session.
  sid: z.string().min(1).optional(),
  // The Authority Tree the token belongs to (ADR-014 §1, #1679), a UUID. A
  // malformed value is refused rather than read as no tree: an exchange would
  // start a new tree, which revoking the first would not reach.
  tree_id: z.uuid().optional(),
  // What the person approved the agent for (ADR-014 §5, #1695), the claim of
  // rfc9396@rfc9396 §9.1. A malformed value, or a type this release does not
  // know, is refused rather than read as a token that says nothing of its rights.
  authorization_details: agentTaskDetailsSchema.optional(),
  // Registered temporal/issuer claims.
  iat: z.number().optional(),
  exp: z.number().optional(),
  iss: z.string().optional(),
  // RFC 7519 §4.1.7 unique token id (RFC 7009 revocation support).
  jti: z.string().optional(),
  // Token-use marker (token-confusion defence).
  token_use: z.string().optional(),
});

export type AccessTokenClaims = z.infer<typeof accessTokenClaimsSchema>;
