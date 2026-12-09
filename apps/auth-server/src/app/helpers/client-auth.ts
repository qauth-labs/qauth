import { Argon2QueueFullError } from '@qauth-labs/fastify-plugin-password';
import {
  InvalidClientError,
  InvalidScopeError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import { ADMIN_API_AUDIENCE, isReservedAudience } from '@qauth-labs/shared-validation';
import type { FastifyBaseLogger, FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';

import { isSelfRegisteredClient, mayHoldAdminAudience } from './admin-audience';
import {
  authenticateClientAssertion,
  type ClientAssertionCredentials,
  type ClientAssertionRealm,
} from './client-assertion';
import { cimdUnavailableError, isAgentClient, resolveClient } from './client-resolution';
import { isClientUsable } from './client-status';
import { systemClientId } from './oauth-client';
import { type AgentMode, findExceedingAgentScopes, parseAgentMode } from './scope-modes';

export { mayHoldAdminAudience };

/** Maximum length of a single audience URI (defensive cap, RFC 8707 leaves this open). */
const AUDIENCE_ENTRY_MAX_LENGTH = 256;
/** Maximum number of audience entries per client (defensive cap to bound JWT size). */
const AUDIENCE_MAX_ENTRIES = 20;

const audienceSchema = z
  .array(z.string().min(1).max(AUDIENCE_ENTRY_MAX_LENGTH))
  .max(AUDIENCE_MAX_ENTRIES);

/**
 * `Retry-After`, in seconds, of a client-secret check shed because the Argon2
 * queue was full (#751). Short on purpose: a shed check costs the server no
 * hash, so an early retry is cheap, and at the default limit a full queue
 * drains in about a second.
 */
export const SHED_CLIENT_SECRET_RETRY_AFTER_SECONDS = 1;

/**
 * Minimal OAuth client view used by helper functions in this file.
 * Mirrors the shape returned by `fastify.repositories.oauthClients.findByClientId`
 * without forcing a direct dependency on `@qauth-labs/infra-db`.
 */
export type OAuthClientLike = {
  id: string;
  clientId: string;
  /**
   * `oauth_clients.name`: the name the client declared, which access tokens
   * carry as `client_name` (#1148). Optional for older callers; every stored
   * row carries it.
   */
  name?: string;
  clientSecretHash: string;
  enabled: boolean;
  /**
   * Operator-only suspension (ANT-2026-DR5XI3LV). Optional for older callers;
   * every stored row carries it. Read through `isClientUsable`.
   */
  suspended?: boolean;
  /**
   * When an operator last suspended the client, in epoch ms; `null` when
   * never (#1111, migration 0085). What the client was issued before it is
   * refused, through `clientCredentialRefusal`. Optional for older callers;
   * every stored row carries it.
   */
  notValidBefore?: number | null;
  grantTypes: string[];
  scopes: string[];
  /**
   * #891 the scopes the `client_credentials` grant may issue, out of
   * {@link scopes}: a client that also signs users in lists only those it
   * needs as itself, so it gets no token without a user for its users' scopes.
   * Operator-set through the seed manifest only. NULL, or absent for older
   * callers, ⇒ any scope of `scopes`, except for a CIMD client (#956), which
   * then gets none. Read through `clientCredentialsScopeAllowlist` in
   * `routes/oauth/token.ts`.
   */
  clientCredentialsScopes?: string[] | null;
  audience: string[] | null;
  /**
   * ADR-011 (#434) the foreign parties this client may name in an ID-JAG: mint
   * targets (authorization server and MCP server) and the resources it may
   * redeem an assertion for. Operator-set through the seed manifest only.
   * Optional for older callers; absent ⇒ no target (deny). Read through
   * `idJagTargetAllowlist` in `routes/oauth/token.ts`, never `audience`.
   */
  idJagTargets?: string[];
  /**
   * RFC 9449 §5.2 `dpop_bound_access_tokens` (#480): while `DPOP_ENABLED` is
   * on, the token endpoint refuses this client's requests that carry no DPoP
   * proof. Operator-set through the seed manifest only. Optional for older
   * callers; absent ⇒ DPoP stays optional for the client.
   */
  dpopBoundAccessTokens?: boolean;
  /**
   * #632 the client's own access and refresh token lifetimes, in seconds,
   * which an admin sets only shorter than the realm's: the token endpoint
   * takes the shorter of each and the realm's (`withClientTokenLifetimes`).
   * NULL, or absent for older callers, ⇒ the realm's.
   */
  accessTokenLifespanSeconds?: number | null;
  refreshTokenLifespanSeconds?: number | null;
  /**
   * #750 the client's own introspection budget per `INTROSPECT_RATE_WINDOW`,
   * which an admin sets. NULL, or absent for older callers, ⇒ the
   * deployment's `INTROSPECT_CLIENT_RATE_LIMIT`. Read through
   * `introspectionBudgetOf` in `helpers/introspection-budget.ts`.
   */
  introspectionRateLimit?: number | null;
  /**
   * Token endpoint auth method (RFC 7591). `'none'` identifies public
   * clients (PKCE, native/SPA) that present only `client_id` at /token.
   * When absent we conservatively treat the client as confidential.
   *
   * `'private_key_jwt'` (RFC 7523 §2.2, #384) selects assertion-based
   * authentication. The method is EXCLUSIVE: it is checked on both paths, so a
   * `private_key_jwt` client cannot authenticate with its stored secret and a
   * `client_secret_*` client cannot authenticate with an assertion.
   */
  tokenEndpointAuthMethod?: string;
  /**
   * RFC 7591 §2 inline JWK Set holding the client's PUBLIC assertion-signing
   * keys (#384). Absent/null for every client that authenticates with a shared
   * secret or is public — i.e. every pre-existing client. MUTUALLY EXCLUSIVE
   * with {@link jwksUri}; a record carrying both authenticates nothing.
   */
  jwks?: { keys: Record<string, unknown>[] } | null;
  /**
   * RFC 7591 §2 https URL of the client's JWK Set — the by-reference
   * alternative to {@link jwks}. Dereferenced only through the SSRF-guarded
   * fetcher, and only for a client already resolved by `client_id`.
   */
  jwksUri?: string | null;
  /**
   * ADR-017 Decision 2 (#631): the operator-set first-party profile and its
   * policy, and the developer that owns the client, which
   * `resolveFirstPartyProfile` reads. The token endpoint reads them for the
   * administrative consent's refresh rule (#958). Optional for older
   * callers; a client view without them is not first party (fail-closed).
   */
  firstPartyProfile?: string | null;
  firstPartyPolicy?: unknown;
  developerId?: string | null;
  /**
   * ADR-007 §2 (#182) self-asserted agent classification. Optional here so
   * the structural type stays a superset of older callers; absent ⇒ NOT an
   * agent (fail-closed via {@link isAgentClient}). Read by the token-exchange
   * grant (#183) via `isAgentClient` — one of several gates; never trusted on
   * its own (subject-token verification + confidential auth also required).
   */
  isAgent?: boolean;
  /**
   * ADR-007 §2 (#184) server-side maximum agent scope mode. NULL/absent ⇒ no
   * agent-mode scope is permitted (default-deny). This is operator-set
   * server state, NOT client input — it is the independent server-side
   * criterion that, together with `isAgent`, gates agent-mode scopes.
   */
  maxAgentMode?: AgentMode | null;
  /**
   * ADR-008 §2 (#196/#197) the client's declared environment / policy profile.
   * Optional + may arrive as a raw string from the DB column; the policy
   * resolver fails safe to `production` for any absent / unknown value, so an
   * older caller that omits it is treated as production (the hardened default).
   * Consumed via `resolveEnvironmentPolicy(client, realm)` at the token-issuance
   * checkpoint — never re-derived inline. OPERATOR-SET, never self-asserted.
   */
  environment?: string | null;
  /**
   * How the client was registered: `registrationType` is `cimd` for a client
   * resolved from a Client ID Metadata Document and `dynamic` for one
   * registered at `/oauth/register`. Optional for older callers; every stored
   * row carries the column.
   */
  metadata?: Record<string, unknown> | null;
  /** When `/oauth/register` registered the client; null for any other client. */
  dynamicRegisteredAt?: number | null;
  /**
   * The client's registered redirect URIs. Optional for older callers; every
   * stored row and every CIMD-resolved client carries them. Read by the
   * refresh grant through `isBrowserBasedClient` (#928), which treats a
   * public client without any as browser-based.
   */
  redirectUris?: string[];
  /**
   * `id_token_signed_response_alg` (#1241): the algorithm of the client's ID
   * tokens; `null` (or absent) for the realm's rule.
   */
  idTokenSignedResponseAlg?: string | null;
};

/**
 * Credentials extracted from an OAuth client authentication request.
 * RFC 6749 2.3.1 — either `client_secret_post` (body) or
 * `client_secret_basic` (HTTP Basic Authorization header).
 */
export interface ExtractedClientCredentials {
  clientId: string;
  clientSecret: string;
  method: 'client_secret_post' | 'client_secret_basic';
}

/**
 * Parse `Authorization: Basic <b64>` header per RFC 6749 2.3.1.
 * Values are `application/x-www-form-urlencoded`-decoded after base64 decoding
 * — in that encoding, spaces are represented as `+` (not `%20`), so we
 * translate `+` → ` ` before calling decodeURIComponent.
 *
 * Returns null if the header is missing or not Basic-scheme.
 */
function parseBasicAuthHeader(
  authHeader: string | undefined
): { clientId: string; clientSecret: string } | null {
  if (!authHeader) return null;
  const match = authHeader.match(/^Basic\s+([A-Za-z0-9+/]+={0,2})$/);
  if (!match) return null;
  try {
    const decoded = Buffer.from(match[1], 'base64').toString('utf8');
    const sep = decoded.indexOf(':');
    if (sep === -1) return null;
    const clientId = decodeURIComponent(decoded.slice(0, sep).replace(/\+/g, ' '));
    const clientSecret = decodeURIComponent(decoded.slice(sep + 1).replace(/\+/g, ' '));
    if (!clientId || !clientSecret) return null;
    return { clientId, clientSecret };
  } catch {
    return null;
  }
}

/**
 * Extract client credentials from an OAuth token/introspection request.
 *
 * RFC 6749 Section 2.3 is explicit: "The authorization server MUST NOT accept
 * more than one mechanism of client authentication in any given request."
 * So when the Authorization header carries Basic credentials, the body MUST
 * NOT also carry a `client_secret`, and any `client_id` in the body must
 * match the one decoded from the header.
 */
export function extractClientCredentials(
  request: FastifyRequest,
  bodyClientId: string | undefined,
  bodyClientSecret: string | undefined
): ExtractedClientCredentials {
  const basic = parseBasicAuthHeader(request.headers.authorization);

  if (basic) {
    // Reject any additional body-based auth material — RFC 6749 2.3.
    if (bodyClientSecret || (bodyClientId && bodyClientId !== basic.clientId)) {
      throw new InvalidClientError();
    }
    return {
      clientId: basic.clientId,
      clientSecret: basic.clientSecret,
      method: 'client_secret_basic',
    };
  }

  if (bodyClientId && bodyClientSecret) {
    return {
      clientId: bodyClientId,
      clientSecret: bodyClientSecret,
      method: 'client_secret_post',
    };
  }

  throw new InvalidClientError();
}

/**
 * Look up and authenticate a confidential OAuth client by shared secret.
 * Throws `InvalidClientError` (RFC 6749 5.2 `invalid_client`) regardless of
 * which check failed — timing-safe padding handled upstream.
 *
 * The client's registered `token_endpoint_auth_method` is checked BEFORE the
 * secret: a `private_key_jwt` client (#384) must not be able to fall back to
 * secret-based authentication. That matters concretely — every client row
 * carries a real `client_secret_hash` regardless of method (the seed script
 * generates one unconditionally), so without this gate a client provisioned
 * for assertions would remain authenticable with a secret it was never
 * supposed to use, and the stronger method would be a suggestion rather than a
 * requirement. Public clients (`'none'`) are likewise rejected here: their
 * stored hash is a non-verifiable sentinel, so this is an explicit denial
 * rather than a reliance on the sentinel never matching.
 *
 * The secret check is shed rather than queued (#751): when
 * `PASSWORD_HASH_QUEUE_LIMIT` Argon2 jobs already wait for a thread, it throws
 * {@link TemporarilyUnavailableError} (503 with `Retry-After`) before any hash
 * is computed, and counts the refusal. Only a client that exists, is usable
 * and authenticates with a secret gets that far; every other request is the
 * same `invalid_client` as before.
 *
 * `options.beforeSecretCheck`, when given, runs with the client found, once
 * it may authenticate with a secret, and before its secret is hashed: a
 * caller refuses there what it would refuse after the check anyway, such as
 * a client past its introspection budget (#750), without paying for the
 * hash. What it throws, the call throws.
 */
export async function authenticateClient(
  fastify: FastifyInstance,
  realmId: string,
  creds: ExtractedClientCredentials,
  options: { beforeSecretCheck?: (client: OAuthClientLike) => Promise<void> } = {}
): Promise<OAuthClientLike> {
  const client = await fastify.repositories.oauthClients.findByClientId(realmId, creds.clientId);
  // A disabled or operator-suspended client authenticates nothing.
  if (!client || !isClientUsable(client)) {
    throw new InvalidClientError();
  }
  if (!acceptsClientSecret(client.tokenEndpointAuthMethod)) {
    throw new InvalidClientError();
  }
  await options.beforeSecretCheck?.(client);
  let valid: boolean;
  try {
    valid = await fastify.passwordHasher.verifyPassword(
      client.clientSecretHash,
      creds.clientSecret,
      { shedWhenQueueFull: true }
    );
  } catch (error) {
    if (!(error instanceof Argon2QueueFullError)) throw error;
    fastify.metrics.clientSecretChecksShed.inc();
    // The error handler logs `details` on the request's line, with its id.
    throw new TemporarilyUnavailableError(SHED_CLIENT_SECRET_RETRY_AFTER_SECONDS, {
      reason: 'argon2_queue_full',
      realmId,
      clientId: client.clientId,
      queued: error.queued,
      queueLimit: error.queueLimit,
    });
  }
  if (!valid) {
    throw new InvalidClientError();
  }
  return client;
}

/**
 * Whether a registered `token_endpoint_auth_method` is one that authenticates
 * with a shared secret.
 *
 * An ABSENT method stays confidential-by-default, preserving the behaviour of
 * every row provisioned before the column had a value. Only the two secret
 * methods and "unset" qualify — anything else (today `'none'` and
 * `'private_key_jwt'`) is denied, so a method QAuth does not implement can
 * never fall through to the secret path.
 */
function acceptsClientSecret(method: string | undefined): boolean {
  return (
    method === undefined ||
    method === null ||
    method === 'client_secret_basic' ||
    method === 'client_secret_post'
  );
}

/**
 * Authenticate a client for grant types that permit public clients:
 * `authorization_code` (PKCE-bound) and `refresh_token` (ownership-bound).
 *
 * OAuth 2.1 §4.1.3 / §4.3.1 / RFC 6749 §6: confidential clients present
 * full credentials (same rules as `authenticateClient`); public clients
 * (`token_endpoint_auth_method: 'none'`) present only `client_id`.
 *
 * Returns the client row regardless of confidential-vs-public
 * classification. The caller MUST still enforce the grant-specific
 * binding — PKCE `code_verifier` for authorization_code, refresh-token
 * ownership + rotation for refresh_token.
 */
export async function authenticateClientPublicOrConfidential(
  fastify: FastifyInstance,
  realm: ClientAssertionRealm,
  request: FastifyRequest,
  bodyClientId: string | undefined,
  bodyClientSecret: string | undefined
): Promise<OAuthClientLike> {
  // Determine whether the request carries any secret material (Basic
  // header or body client_secret). If it does, run the confidential
  // authentication path — mixing auth modes must remain rejected.
  const hasBasic = /^Basic\s/i.test(request.headers.authorization ?? '');
  if (hasBasic || bodyClientSecret) {
    const creds = extractClientCredentials(request, bodyClientId, bodyClientSecret);
    return authenticateClient(fastify, realm.id, creds);
  }

  // Public-client path: only `client_id` supplied. Resolve via the shared
  // pre-registered → CIMD chain. A CIMD client (https-URL client_id) is
  // materialised here too, so a direct token call whose authorize-time row
  // was never created (or whose document cache expired) still resolves.
  // A CIMD client is public unless its metadata document registered a key set
  // for `private_key_jwt` (#384, CIMD §6.2); such a client is confidential and
  // is rejected below for arriving with no credential at all.
  if (!bodyClientId) {
    throw new InvalidClientError();
  }
  const { client, failure } = await resolveClient(fastify, realm, bodyClientId);
  // CIMD -03 §6.1 (#1178): a metadata document that could not be fetched now,
  // with no valid copy kept, is a 503, not a refused client.
  if (failure === 'transient') throw cimdUnavailableError();
  if (!client || !isClientUsable(client)) {
    throw new InvalidClientError();
  }
  if (client.tokenEndpointAuthMethod !== 'none') {
    // Confidential client missing its secret.
    throw new InvalidClientError();
  }
  // `ResolvedClient` is a structural superset of `OAuthClientLike`, so the
  // resolved row is assignable directly — no cast required.
  return client;
}

/**
 * The client-authentication parameters a token-endpoint request may carry,
 * mirroring the shared `clientAuthenticationFields` in `schemas/oauth.ts`.
 * Every grant body is assignable to this shape.
 */
export interface ClientAuthenticationParams {
  client_id?: string;
  client_secret?: string;
  client_assertion_type?: string;
  client_assertion?: string;
}

/**
 * Which authentication mechanism a request is ATTEMPTING, decided before any
 * credential is checked.
 *
 * `'none'` means no credential of any kind was presented — valid only for a
 * registered public client on a grant that permits one.
 */
export type AttemptedClientAuthMethod = 'secret' | 'private_key_jwt' | 'none';

/**
 * Classify the authentication mechanism a request is attempting, rejecting any
 * request that attempts more than one.
 *
 * RFC 6749 §2.3 is explicit: "The authorization server MUST NOT accept more
 * than one mechanism of client authentication in any given request." That rule
 * exists to stop credential-substitution games — a caller must not be able to
 * present a secret AND an assertion and have the server keep trying until
 * something passes. So this counts the mechanisms present and refuses as soon
 * as there is more than one, BEFORE anything is verified.
 *
 * `client_assertion_type` and `client_assertion` must be presented TOGETHER
 * (RFC 7521 §4.2); either one alone is a malformed attempt, not an absent one,
 * and is rejected rather than silently downgraded to the public-client path.
 */
export function classifyClientAuthentication(
  request: FastifyRequest,
  params: ClientAuthenticationParams
): AttemptedClientAuthMethod {
  const hasBasic = /^Basic\s/i.test(request.headers.authorization ?? '');
  const hasSecret = hasBasic || Boolean(params.client_secret);
  const hasAssertionType = Boolean(params.client_assertion_type);
  const hasAssertion = Boolean(params.client_assertion);

  if ((hasAssertionType || hasAssertion) && hasSecret) {
    throw new InvalidClientError();
  }
  if (hasAssertionType !== hasAssertion) {
    // Exactly one half of the assertion pair — malformed, never "no credential".
    throw new InvalidClientError();
  }
  if (hasAssertion) {
    return 'private_key_jwt';
  }
  if (hasSecret) {
    return 'secret';
  }
  return 'none';
}

/** Options for {@link authenticateClientRequest}. */
export interface ClientAuthenticationOptions {
  /**
   * Whether the grant permits a registered PUBLIC client
   * (`token_endpoint_auth_method: 'none'`) to authenticate with nothing but a
   * `client_id`. True for `authorization_code` (PKCE-bound) and
   * `refresh_token` (ownership-bound); false for every machine grant, where
   * the absence of a credential must be `invalid_client`.
   */
  allowPublic: boolean;
  /**
   * Runs with the client found, once it may authenticate with the mechanism
   * the request presents, and before that credential is checked: before the
   * secret is hashed ({@link authenticateClient}'s `beforeSecretCheck`), or
   * before the assertion's key set is read and its signature verified
   * ({@link authenticateClientAssertion}'s `beforeSignatureCheck`). A caller
   * refuses there what it would refuse after the check anyway (#750). It does
   * not run for a request that presents no credential.
   */
  beforeCredentialCheck?: (client: OAuthClientLike) => Promise<void>;
  /**
   * Authenticate an assertion only from a client stored by registration or
   * by the operator, never from a CIMD client, whose document is then not
   * fetched ({@link authenticateClientAssertion}'s `storedClientsOnly`). A
   * secret is always checked against a stored client.
   */
  storedClientsOnly?: boolean;
}

/**
 * Authenticate the client of a token, revocation or introspection request
 * (#626) by whichever mechanism it presented — the single entry point that
 * covers all three.
 *
 * Dispatch is by what the REQUEST carries, and the mechanism is then checked
 * against what the CLIENT is registered for. Those are two separate gates on
 * purpose: the first refuses a request that mixes mechanisms, the second
 * refuses a mechanism the client is not provisioned for. Together they mean
 * adding `private_key_jwt` cannot make any existing client easier to
 * authenticate — a `client_secret_*` client is rejected on the assertion path
 * (it fails the registered-method check inside
 * {@link authenticateClientAssertion}) and a `private_key_jwt` client is
 * rejected on the secret path (it fails {@link acceptsClientSecret} inside
 * {@link authenticateClient}).
 *
 * Every failure is {@link InvalidClientError} (RFC 6749 §5.2 `invalid_client`)
 * so the caller keeps a single audit-log + error shape.
 */
export async function authenticateClientRequest(
  fastify: FastifyInstance,
  realm: ClientAssertionRealm,
  request: FastifyRequest,
  params: ClientAuthenticationParams,
  options: ClientAuthenticationOptions
): Promise<OAuthClientLike> {
  const method = classifyClientAuthentication(request, params);

  if (method === 'private_key_jwt') {
    // `classifyClientAuthentication` guarantees both fields are present.
    const creds: ClientAssertionCredentials = {
      clientId: params.client_id,
      assertionType: params.client_assertion_type as string,
      assertion: params.client_assertion as string,
      method: 'private_key_jwt',
    };
    return authenticateClientAssertion(fastify, realm, creds, {
      beforeSignatureCheck: options.beforeCredentialCheck,
      storedClientsOnly: options.storedClientsOnly,
    });
  }

  if (method === 'secret') {
    const creds = extractClientCredentials(request, params.client_id, params.client_secret);
    return authenticateClient(fastify, realm.id, creds, {
      beforeSecretCheck: options.beforeCredentialCheck,
    });
  }

  // No credential presented.
  if (!options.allowPublic) {
    throw new InvalidClientError();
  }
  return authenticateClientPublicOrConfidential(
    fastify,
    realm,
    request,
    params.client_id,
    params.client_secret
  );
}

/**
 * The error a refused client authentication answers with: the bare
 * `invalid_client`, its reason sent to the operator's log instead
 * (ANT-2026-MW7I4DS4). Any other error is returned as it is.
 *
 * {@link authenticateClientAssertion} attaches a reason to its
 * `invalid_client` (the secret path throws bare on purpose), and the error
 * handler renders it as `error_description`. Told to a caller that did not
 * authenticate, it is an oracle: which client ids are registered and enabled,
 * how they authenticate, and what a `jwks_uri` fetch found, the address a
 * blocked name resolved to included. The revocation and introspection
 * endpoints answer with this, as the token endpoint does (#626).
 */
export function withoutClientAuthenticationReason(
  log: FastifyBaseLogger,
  request: Pick<FastifyRequest, 'id'>,
  endpoint: string,
  error: unknown
): unknown {
  if (!(error instanceof InvalidClientError) || !error.errorDescription) return error;
  log.warn(
    { reqId: request.id, endpoint, reason: error.errorDescription },
    'client authentication refused'
  );
  return new InvalidClientError();
}

/**
 * Agent context consumed by the scope-mode cap (ADR-007 §2, #184). Carries
 * exactly the two server-side inputs the cap needs:
 *   - `isAgent` — the fail-closed classification (pass `isAgentClient(client)`).
 *   - `maxAgentMode` — the operator-set ceiling (NULL ⇒ no agent mode).
 */
export interface AgentScopeContext {
  isAgent: boolean;
  maxAgentMode: AgentMode | null;
}

/**
 * Build the {@link AgentScopeContext} for a resolved client, applying the
 * fail-closed accessor and parsing the stored cap. A non-agent client, or a
 * client whose stored `maxAgentMode` is null / unknown, yields a context that
 * denies every reserved agent-mode scope.
 *
 * `maxAgentMode` may arrive as a string from the DB column; {@link parseAgentMode}
 * fails closed to `null` for any unrecognised value.
 */
export function toAgentScopeContext(
  client: { isAgent?: boolean; maxAgentMode?: string | AgentMode | null } | null | undefined
): AgentScopeContext {
  return {
    isAgent: isAgentClient(client),
    maxAgentMode: parseAgentMode(client?.maxAgentMode ?? null),
  };
}

/**
 * Reject any reserved agent-mode scope (`agent:readonly|admin|exec`) that the
 * client may not hold (ADR-007 §2, #184). Runs as a deny-by-default gate in
 * front of the ordinary allowlist: a reserved-mode scope is permitted ONLY
 * when the client is a verified agent AND the mode is within its server-side
 * cap. See `scope-modes.ts` for the full trust-boundary rationale.
 *
 * Throws `InvalidScopeError` (RFC 6749 §5.2 `invalid_scope`) — the same error
 * shape `validateScopes` raises — so callers need no new error handling.
 */
export function enforceAgentScopeCap(
  requestedScopes: readonly string[],
  agent: AgentScopeContext
): void {
  const exceeding = findExceedingAgentScopes(requestedScopes, agent.isAgent, agent.maxAgentMode);
  if (exceeding.length > 0) {
    throw new InvalidScopeError(`${exceeding.join(' ')} exceeds the client's agent scope mode`);
  }
}

/**
 * Compute the reserved agent-mode scopes (`agent:readonly|admin|exec`) in a
 * raw, space-delimited scope string that a client may NOT hold (ADR-007 §2,
 * #184). A thin façade over {@link toAgentScopeContext} + the cap check so the
 * redirect-based issuance routes (`/oauth/authorize`, `/ui/consent`) enforce
 * the cap identically without each re-implementing the split + deny logic —
 * the consent route in particular MUST share this so the authorization_code
 * path is enforced where the code is actually minted, not only pre-consent.
 *
 * Returns the offending scopes (empty ⇒ within policy). Does NOT throw —
 * these routes signal failure with an `invalid_scope` redirect, not an
 * exception. Fail-closed via `toAgentScopeContext` (non-agent / null / unknown
 * cap ⇒ every `agent:*` scope is reported).
 */
export function findExceedingAgentScopesForClient(
  requestedScopeString: string | undefined,
  client: { isAgent?: boolean; maxAgentMode?: string | AgentMode | null } | null | undefined
): string[] {
  const requested = (requestedScopeString ?? '').split(/\s+/).filter((s) => s.length > 0);
  const ctx = toAgentScopeContext(client);
  return findExceedingAgentScopes(requested, ctx.isAgent, ctx.maxAgentMode);
}

/**
 * Validate that every requested scope is in the client's allowed list.
 * Empty allowed-list means "no custom scopes configured" — we accept nothing
 * (safer default for machine grants).
 *
 * When an {@link AgentScopeContext} is supplied, the reserved agent-mode
 * scopes are additionally gated by {@link enforceAgentScopeCap} BEFORE the
 * allowlist check, so a capped agent can never obtain a higher mode and a
 * non-agent client can never obtain any agent-mode scope (default-deny). The
 * parameter is optional so existing two-argument callers compile unchanged;
 * callers that resolve a full client SHOULD pass `toAgentScopeContext(client)`.
 *
 * Returns the validated list (may be empty). Throws `InvalidScopeError`
 * (RFC 6749 5.2 `invalid_scope`, HTTP 400) when any requested scope is
 * outside the client's allowlist or exceeds its agent scope mode.
 */
export function validateScopes(
  requestedScopeString: string | undefined,
  allowedScopes: string[],
  agent?: AgentScopeContext
): string[] {
  if (!requestedScopeString || requestedScopeString.trim().length === 0) {
    return [];
  }
  // De-duplicated, and checked against a Set: a repeated name is granted once,
  // and the check stays linear however many scopes the client holds.
  const requested = [...new Set(requestedScopeString.split(/\s+/).filter((s) => s.length > 0))];
  // Deny-by-default agent-mode cap first: an agent-mode scope that the client
  // may not hold is rejected even if it also appears in the raw allowlist.
  if (agent) {
    enforceAgentScopeCap(requested, agent);
  }
  const allowed = new Set(allowedScopes);
  const disallowed = requested.filter((s) => !allowed.has(s));
  if (disallowed.length > 0) {
    throw new InvalidScopeError(`${disallowed.join(' ')} not permitted for this client`);
  }
  return requested;
}

/**
 * Resolve the `aud` JWT claim for a client.
 *
 * Precedence (RFC 8707 §2 then RFC 8707 light-mode fallback):
 *   1. `resource` — resource indicators bound to the grant (auth code /
 *      refresh token) or sent with a client_credentials request. When
 *      present, overrides the pre-configured client audience so tokens
 *      are always scoped to the caller-requested resource.
 *   2. `client.audience` — configured per-client in the DB (machine
 *      clients that don't send `resource`).
 *   3. `client.clientId` — last-resort light-mode default.
 *
 * Validates the stored JSONB shape at read time for (2); falls back to
 * (3) when the stored value is malformed (belt-and-braces beside the DB
 * CHECK constraint).
 */
export function resolveAudience(client: OAuthClientLike, resource?: string[]): string | string[] {
  if (resource && resource.length > 0) {
    return resource.length === 1 ? resource[0] : resource;
  }
  const parsed = audienceSchema.safeParse(client.audience);
  if (!parsed.success || parsed.data.length === 0) {
    return client.clientId;
  }
  return parsed.data.length === 1 ? parsed.data[0] : parsed.data;
}

/**
 * The `aud` of a token a user grant issues: the authorization code and the
 * refresh token grants (#509, ADR-019 Decision 7).
 *
 * As {@link resolveAudience}, except that a client's default audience, used
 * when neither the request nor the grant's binding names a `resource`, leaves
 * out the QAuth API audiences (`urn:qauth:aud:`). A family audience reaches a
 * user's token only when the client names it with the RFC 8707 `resource`
 * parameter, so the consent the user gave covers it: consent binds the
 * resources, not the client's defaults. When nothing else is left, the token's
 * `aud` is the client id, as for a client with no audience.
 *
 * The system client keeps its default: `/auth/login` mints the developer
 * portal's token from it without a `resource`. `client_credentials` keeps its
 * default too: no user consents to it.
 */
export function resolveUserGrantAudience(
  client: OAuthClientLike,
  resource?: string[]
): string | string[] {
  if (resource !== undefined && resource.length > 0) return resolveAudience(client, resource);
  const audience = userGrantDefaultAudience(client);
  if (audience.length === 0) return client.clientId;
  return audience.length === 1 ? audience[0] : [...audience];
}

/**
 * The `aud` a user grant's token gets from the client's configured audience,
 * when the request names no `resource` ({@link resolveUserGrantAudience}):
 * empty when the token's `aud` is the client id instead (no audience, a
 * malformed one, or only QAuth API audiences). The consent step shows it
 * (#629), so the screen names exactly where the token may be used.
 */
export function userGrantDefaultAudience(
  client: Pick<OAuthClientLike, 'clientId' | 'audience'>
): readonly string[] {
  const parsed = audienceSchema.safeParse(client.audience);
  if (!parsed.success) return [];
  // The system client keeps its default: `/auth/login` mints the developer
  // portal's token from it without a `resource`.
  if (client.clientId === systemClientId()) return parsed.data;
  return parsed.data.filter((value) => !isReservedAudience(value));
}

/**
 * Whether the client's own `audience` lists the admin API's audience while
 * the client may not hold it ({@link mayHoldAdminAudience}): what the token
 * endpoint's refusal names, so an operator reads that the method, not the
 * audience, is what to change.
 */
export function listsAdminAudienceWithoutPrivateKey(
  client: Pick<
    OAuthClientLike,
    'audience' | 'metadata' | 'dynamicRegisteredAt' | 'tokenEndpointAuthMethod'
  >
): boolean {
  if (mayHoldAdminAudience(client) || isSelfRegisteredClient(client)) return false;
  const parsed = audienceSchema.safeParse(client.audience);
  return parsed.success && parsed.data.includes(ADMIN_API_AUDIENCE);
}

/**
 * The QAuth-defined audiences (`urn:qauth:aud:`, #509) in `aud` that the
 * client's own `audience` does not list.
 *
 * Every grant takes a token's `aud` from an RFC 8707 `resource` value when the
 * request names one, and nothing else stops a client from naming an API
 * family's audience there (ADR-019 Decision 7). The token endpoint therefore
 * issues such an audience only to a client an operator set up to list it, and
 * refuses `invalid_target` when this returns anything. It reads the client's
 * stored `audience`, never the client id: a client whose id happens to be a
 * reserved value lists nothing by that.
 *
 * A self-registered client (CIMD or dynamic registration) lists nothing,
 * whatever its row holds: neither registration stores an `audience`, so a row
 * that holds a reserved one was written some other way, and it fails closed.
 *
 * A client that does not authenticate with `private_key_jwt` lists no admin
 * audience either, whatever its row holds (#522, {@link mayHoldAdminAudience}):
 * every grant, the authorization endpoint and the consent step refuse it the
 * admin API's audience, and the token endpoint withholds the admin scopes,
 * which only a client that lists that audience gets (`admin-issuance.ts`).
 */
export function unlistedReservedAudiences(
  client: Pick<
    OAuthClientLike,
    'audience' | 'metadata' | 'dynamicRegisteredAt' | 'tokenEndpointAuthMethod'
  >,
  aud: string | readonly string[]
): string[] {
  const parsed = isSelfRegisteredClient(client)
    ? undefined
    : audienceSchema.safeParse(client.audience);
  const listed = new Set(parsed?.success ? parsed.data : []);
  if (!mayHoldAdminAudience(client)) listed.delete(ADMIN_API_AUDIENCE);
  return [aud].flat().filter((value) => isReservedAudience(value) && !listed.has(value));
}
