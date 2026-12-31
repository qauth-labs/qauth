import { boundedArray } from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { OAUTH_SCOPE_PARAM_MAX_LENGTH } from '../constants/security';
import { exactUrl } from './common';

/** Most redirect URIs a client may register, as in dynamic registration. */
export const CLIENT_REDIRECT_URIS_MAX = 20;
/** Most scopes a client may hold. */
export const CLIENT_SCOPES_MAX = 100;
/**
 * One scope, no longer than the `scope` parameter it would be requested in.
 * Bounded so a stored row cannot be inflated through it; the handler then
 * de-duplicates the list and checks it against the realm's allowlist.
 */
export const clientScopeSchema = z.string().max(OAUTH_SCOPE_PARAM_MAX_LENGTH);
/** Most grant types a client may list, as in dynamic registration. */
export const CLIENT_GRANT_TYPES_MAX = 8;
/** Most response types a client may list, as in dynamic registration. */
export const CLIENT_RESPONSE_TYPES_MAX = 4;

/**
 * Client-management API schemas (issue #85, task 2.2.1).
 *
 * These power the developer portal's client-management screens. Payloads are
 * app-specific (not RFC 6749/7591 wire formats), so fields are camelCase per
 * the project's API-design convention.
 *
 * The shared response shape below is the foundation the rest of Phase 2.2
 * (#86 create, #87 get-one, #88 update, #89 delete, #90 regenerate-secret)
 * builds on. It deliberately exposes only safe, non-sensitive fields:
 * `client_secret_hash` is NEVER serialized here.
 */

/**
 * A single OAuth client as returned by the management API. Safe fields only —
 * the secret hash and any internal-only columns are intentionally omitted.
 */
export const clientSchema = z.object({
  id: z.uuid(),
  clientId: z.string(),
  name: z.string(),
  description: z.string().nullable(),
  redirectUris: z.array(z.string()),
  scopes: z.array(z.string()),
  grantTypes: z.array(z.string()),
  responseTypes: z.array(z.string()),
  tokenEndpointAuthMethod: z.string(),
  /** The owner's on/off switch; `PATCH` may set it either way. */
  enabled: z.boolean(),
  /**
   * Whether an operator has suspended the client (ANT-2026-DR5XI3LV). A
   * suspended client is refused wherever a disabled one is, whatever
   * `enabled` says. Read-only: only the operator sets or lifts it, never this
   * API.
   */
  suspended: z.boolean(),
  requirePkce: z.boolean(),
  /**
   * The client's EFFECTIVE deployment environment (ADR-008 §7) — the stricter
   * of the client's declared `environment` and its realm's
   * `max_environment_laxity` ceiling, resolved server-side via
   * `resolveEnvironmentPolicy`. Read-only: it is never accepted on create/update
   * (those schemas omit it), so a developer cannot self-relax their posture
   * through this API. The developer portal reads it to label the client.
   */
  environment: z.enum(['development', 'staging', 'production']),
  /**
   * Whether static developer API keys (#97/#98) may be minted for this client,
   * resolved from the same effective-environment policy (`development` only).
   * Read-only and derived — exposed so the portal can gate the API-keys create
   * form without re-deriving the rule. A `403` from the mint endpoint remains
   * the authoritative defense-in-depth check.
   */
  staticApiKeysAllowed: z.boolean(),
  createdAt: z.number(),
  updatedAt: z.number(),
  lastUsedAt: z.number().nullable(),
});

/**
 * A single OAuth client (safe fields).
 */
export type Client = z.infer<typeof clientSchema>;

/**
 * Response body for `GET /api/clients` — the authenticated developer's clients.
 */
export const listClientsResponseSchema = z.object({
  clients: z.array(clientSchema),
});

/**
 * Response type for `GET /api/clients`.
 */
export type ListClientsResponse = z.infer<typeof listClientsResponseSchema>;

/**
 * The OAuth grant types an authenticated developer may put on their own client
 * through `POST`/`PATCH /api/clients`. `password`/`implicit` were removed in
 * OAuth 2.1, so they are intentionally absent.
 *
 * This is NOT a mirror of the `grant_type` pg enum, despite what this comment
 * used to claim — it is a deliberate subset of it, and the two diverge on
 * purpose:
 *
 *   - `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693, ADR-007 §2)
 *     is admitted (#381). This path is strictly more trusted than DCR, where
 *     the same grant is now accepted, so refusing it here would leave an
 *     authenticated developer less capable than an anonymous registrant. The
 *     grant confers no authority on its own: `handleTokenExchange` still
 *     requires a valid subject token, preserves-or-narrows scope and audience,
 *     and clamps reserved `agent:*` scopes to the operator-set
 *     `max_agent_mode`.
 *   - `urn:ietf:params:oauth:grant-type:jwt-bearer` (ID-JAG, ADR-011) is in the
 *     pg enum but NOT here, for the same reason it is absent from DCR: it
 *     depends on the operator-set `ID_JAG_TRUSTED_ISSUERS` allowlist, so a
 *     developer adding it to their own client would be recording a capability
 *     they cannot reach. Provision it through the seed manifest.
 *   - `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628, #659) is
 *     admitted: a developer turns it on for their own device client, public or
 *     confidential. It stays off DCR and CIMD (see `dynamicClientRegistrationRequestSchema`
 *     in `schemas/oauth.ts`), where no account answers for the client.
 */
export const grantTypeSchema = z.enum([
  'authorization_code',
  'refresh_token',
  'client_credentials',
  'urn:ietf:params:oauth:grant-type:token-exchange',
  'urn:ietf:params:oauth:grant-type:device_code',
]);

/**
 * Supported response types. OAuth 2.1 only retains `code` (implicit removed).
 */
export const responseTypeSchema = z.enum(['code']);

/**
 * Supported token-endpoint client-authentication methods (mirrors the
 * `token_endpoint_auth_method` pg enum).
 */
export const tokenEndpointAuthMethodSchema = z.enum([
  'client_secret_post',
  'client_secret_basic',
  'private_key_jwt',
  'none',
]);

/**
 * Request body for `POST /api/clients` (issue #86).
 *
 * The developer never supplies `client_id` or `client_secret` — both are
 * server-generated. `developerId`/`realmId` are derived from the access token
 * and the default realm, never the request body (prevents mass-assignment).
 *
 * `redirectUris` and the grant/response-type combination are validated for
 * RFC 7591/OAuth 2.1 consistency in the route handler (shared with the update
 * path). Defaults mirror the dynamic-client-registration policy:
 * authorization_code + refresh_token, `code`, public client (PKCE).
 *
 * The arrays carry the dynamic-client-registration bounds too (20 redirect
 * URIs, 8 grant types, 4 response types), plus 100 scopes, and each length is
 * checked before any element ({@link boundedArray}). The management guard is a
 * `preHandler`, so this schema runs for callers with no token.
 */
export const createClientRequestSchema = z.object({
  name: z.string().min(1).max(255),
  description: z.string().max(2000).nullish(),
  redirectUris: boundedArray(
    z.array(exactUrl()),
    CLIENT_REDIRECT_URIS_MAX
  ).prefault([]),
  scopes: boundedArray(z.array(clientScopeSchema), CLIENT_SCOPES_MAX).prefault(
    []
  ),
  grantTypes: boundedArray(
    z.array(grantTypeSchema).nonempty(),
    CLIENT_GRANT_TYPES_MAX
  ).optional(),
  responseTypes: boundedArray(
    z.array(responseTypeSchema),
    CLIENT_RESPONSE_TYPES_MAX
  ).optional(),
  tokenEndpointAuthMethod: tokenEndpointAuthMethodSchema.optional(),
});

/**
 * Request type for `POST /api/clients`.
 */
export type CreateClientRequest = z.infer<typeof createClientRequestSchema>;

/**
 * Response body for `POST /api/clients` — the only place (besides
 * regenerate-secret) the plaintext `client_secret` is ever returned. The
 * developer must persist it now; it is unrecoverable afterwards because only
 * the argon2id hash is stored. Public clients
 * (`tokenEndpointAuthMethod === 'none'`) get no `clientSecret`.
 */
export const createClientResponseSchema = clientSchema.extend({
  clientSecret: z.string().optional(),
});

/**
 * Response type for `POST /api/clients`.
 */
export type CreateClientResponse = z.infer<typeof createClientResponseSchema>;

/**
 * Request body for `PATCH /api/clients/:id` (issue #88).
 *
 * Every field is optional (partial update). Identity and secret columns
 * (`clientId`, `clientSecretHash`, `developerId`, `realmId`) are intentionally
 * absent — they can never be mutated through this endpoint. At least one field
 * must be present. `enabled` may be set either way; an operator's suspension
 * is a separate, read-only field this schema does not accept.
 */
export const updateClientRequestSchema = z
  .object({
    name: z.string().min(1).max(255),
    description: z.string().max(2000).nullable(),
    redirectUris: boundedArray(z.array(exactUrl()), CLIENT_REDIRECT_URIS_MAX),
    scopes: boundedArray(z.array(clientScopeSchema), CLIENT_SCOPES_MAX),
    grantTypes: boundedArray(
      z.array(grantTypeSchema).nonempty(),
      CLIENT_GRANT_TYPES_MAX
    ),
    responseTypes: boundedArray(
      z.array(responseTypeSchema),
      CLIENT_RESPONSE_TYPES_MAX
    ),
    tokenEndpointAuthMethod: tokenEndpointAuthMethodSchema,
    enabled: z.boolean(),
  })
  .partial()
  .refine((body) => Object.keys(body).length > 0, {
    message: 'At least one field must be provided',
  });

/**
 * Request type for `PATCH /api/clients/:id`.
 */
export type UpdateClientRequest = z.infer<typeof updateClientRequestSchema>;

/**
 * Response body for `POST /api/clients/:id/regenerate-secret` (issue #90).
 *
 * Returns the safe projection plus the freshly issued plaintext `clientSecret`
 * exactly once. Regeneration is only meaningful for confidential clients, so
 * `clientSecret` is always present here.
 */
export const regenerateSecretResponseSchema = clientSchema.extend({
  clientSecret: z.string(),
});

/**
 * Response type for `POST /api/clients/:id/regenerate-secret`.
 */
export type RegenerateSecretResponse = z.infer<
  typeof regenerateSecretResponseSchema
>;
