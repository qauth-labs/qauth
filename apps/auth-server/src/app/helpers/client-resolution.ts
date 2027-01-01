import { randomBytes } from 'node:crypto';

import {
  InvalidClientError,
  InvalidRequestError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import type { AgentRights } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import { MIN_RESPONSE_TIME_MS } from '../constants';
import {
  CIMD_TRANSIENT_RETRY_AFTER_SECONDS,
  CimdAddressFailure,
  CimdClientIdMismatchError,
  CimdTransientFailure,
  fetchAndValidateCimdDocument,
  isCimdClientId,
  isConfusableCimdClientId,
  toCimdClientInsert,
} from './cimd';
import { CimdClientRefusedError } from './cimd-errors';
import {
  admitNewCimdClient,
  CimdNewClientLimitError,
  mayCacheUnusedCimdDocument,
} from './cimd-new-clients';
import { cimdPolicyOf } from './cimd-policy';
import { isCimdClient } from './client-kind';
import type { RealmRow } from './request-realm';
import type { AgentMode } from './scope-modes';
import { ensureMinimumResponseTime } from './timing';

/**
 * Unified OAuth client resolution implementing the MCP 2025-11-25 client
 * priority order: **pre-registered (DB) → CIMD → DCR/manual**.
 *
 * - A pre-registered client_id (opaque string OR a URL already stored as a
 *   persisted client) always wins — an operator-provisioned record takes
 *   precedence over an on-demand metadata fetch. A previously-resolved CIMD
 *   client is itself a persisted row, so the second authorize for the same
 *   client_id short-circuits here without re-fetching unless its document
 *   cache has expired (`upsertCimdClient` then refreshes it).
 * - Otherwise, a URL-formatted client_id (https + path) is resolved as a
 *   CIMD client: fetched + validated (SSRF-guarded) then idempotently
 *   materialised into a row so the auth-code / refresh-token / audit foreign
 *   keys are satisfied.
 * - Anything else is an unknown client → `invalid_client`.
 *
 * RFC 7591 Dynamic Client Registration remains the documented fallback: a
 * DCR-registered client is simply a pre-registered record by the time it
 * reaches this resolver, so it is handled by the first branch.
 *
 * The returned object is the persisted `OAuthClient` row (structural
 * superset of `OAuthClientLike`), so the authorize / token / consent code
 * paths treat CIMD and pre-registered clients identically.
 */
export interface ResolvedClient {
  id: string;
  clientId: string;
  clientSecretHash: string;
  /** The owner's on/off switch (`PATCH /api/clients/:id`). */
  enabled: boolean;
  /**
   * Operator-only suspension (ANT-2026-DR5XI3LV). Never written by any route
   * and never by CIMD re-resolution. Read through `isClientUsable` (`helpers/client-status.ts`).
   */
  suspended: boolean;
  grantTypes: string[];
  responseTypes: string[];
  scopes: string[];
  audience: string[] | null;
  /**
   * ADR-011 (#434) ID-JAG mint targets and redeemable resources. Operator-set
   * through the seed manifest only; `[]` for every DCR, developer-API and CIMD
   * row, which denies both ID-JAG paths.
   */
  idJagTargets: string[];
  /**
   * RFC 9449 §5.2 `dpop_bound_access_tokens` (#480): refuse a token request
   * without a DPoP proof while `DPOP_ENABLED` is on. Operator-set through the
   * seed manifest only; `false` for every DCR, developer-API and CIMD row.
   */
  dpopBoundAccessTokens: boolean;
  redirectUris: string[];
  /**
   * OpenID Connect RP-Initiated Logout 1.0 §3.1 (#675): where the end-session
   * route may send the browser after a logout, matched exactly; `[]` never
   * redirects.
   */
  postLogoutRedirectUris: string[];
  tokenEndpointAuthMethod: string;
  /**
   * RFC 7591 §2 key set of a `private_key_jwt` client (#384), inline or by
   * reference. Surfaced here so the assertion verifier authenticates against
   * the row this resolver returned rather than a separate, un-resolved read.
   */
  jwks?: { keys: Record<string, unknown>[] } | null;
  jwksUri?: string | null;
  name: string;
  dynamicRegisteredAt: number | null;
  /**
   * When the realm first stored the client. Resolving a CIMD client's document
   * again keeps it, so its "new" mark (`isNewClient`, #1870) ends by it.
   */
  createdAt: number;
  /**
   * ADR-007 §2 first-class agent classification. Surfaced here so the
   * authorize / token / consent handlers that already consume the resolved
   * client can gate agent-native behaviour (delegation, scope modes,
   * step-up). Self-asserted, untrusted (see schema column note) — agent-mode
   * gating uses it via the fail-closed {@link isAgentClient} accessor AND the
   * server-side `maxAgentMode` cap below, never on its own.
   */
  isAgent: boolean;
  /**
   * `oauth_clients.management_api_access` (#656): the operator listed the
   * client for the management API (`assertManagementToken`). Seed-only, NULL
   * for every DCR, developer-API and CIMD row. Read by `canSkipConsent`: such
   * a client sees the consent screen at every authorization.
   */
  managementApiAccess: boolean | null;
  /**
   * ADR-007 §2 (#184) server-side maximum agent scope mode. NULL ⇒ no agent
   * mode permitted (deny-by-default). Operator-set server state, not client
   * input. Consumed by `toAgentScopeContext` / `findExceedingAgentScopes` to
   * bound the reserved `agent:*` scopes the client may request.
   */
  maxAgentMode: AgentMode | null;
  /**
   * ADR-014 §11 (#1687) the agent types this agent type may start, by
   * `client_id`. Operator-set through a realm file only; `[]` for every DCR,
   * developer-API and CIMD row. Read through `spawnAudienceOf`. Optional so a
   * partially shaped object type-checks; absent reads as none.
   */
  spawnAllowlist?: string[];
  /**
   * ADR-014 §5 (#1701) the most an agent of this type may ever hold, by
   * credential adapter. Operator-set through a realm file only; `{}` for every
   * DCR, developer-API and CIMD row. Read through `readAgentTask`. Optional so
   * a partially shaped object type-checks; absent reads as no right at all.
   */
  registeredRights?: AgentRights;
  /**
   * ADR-008 §2 (#196/#197) the client's declared environment / policy profile.
   * Surfaced here so the authorize / token / consent handlers that already
   * consume the resolved client can resolve the effective environment policy
   * via `resolveEnvironmentPolicy(client, realm)` without a second DB read.
   * OPERATOR-SET, never self-asserted; the resolver fails safe to `production`
   * for any absent / unknown value. Persisted rows and CIMD-materialised rows
   * both carry the NOT NULL `production`-default column.
   */
  environment: string;
  /**
   * `oauth_clients.provisioned_by_operator` (ANT-2026-O8U3P920): true only for
   * a client an operator provisioned, the one kind whose redirect URI receives
   * authorization error responses by automatic redirect
   * (`helpers/authorization-error.ts`). Always false for a CIMD row.
   */
  provisionedByOperator: boolean;
  /**
   * `oauth_clients.verified_domain` (#593): the domain an admin set on the
   * client, which the screens show first while `provisionedByOperator` holds
   * (`helpers/client-display.ts`). Optional so a partially shaped object
   * type-checks; absent reads as none.
   */
  verifiedDomain?: string | null;
  /**
   * `oauth_clients.developer_id`: the developer account that owns a client
   * registered through the developer API, else null. Read here only by
   * `resolveFirstPartyProfile`, which refuses a developer-owned row.
   */
  developerId: string | null;
  /**
   * `oauth_clients.first_party_profile` and `first_party_policy` (ADR-017
   * Decision 2, #631): operator-set, never self-asserted. Read only through
   * `resolveFirstPartyProfile` (shared-validation), which fails closed; the
   * consent waiver and the native fresh login of ADR-017 Decision 9 rest on
   * it. A CIMD row always holds null.
   */
  firstPartyProfile: string | null;
  firstPartyPolicy: unknown;
  /**
   * `oauth_clients.hosted_flows` (ADR-017 Decision 8, #640): operator-set,
   * never self-asserted. Read only through `hostedFlowsOf` (shared-validation),
   * which fails closed; the `prompt=create` gate rests on it. Optional so a
   * partially shaped object type-checks; absent reads as none, and a CIMD row
   * always holds null.
   */
  hostedFlows?: unknown;
  /**
   * `oauth_clients.sign_in_policy` (#1511): the client's own sign-in policy,
   * admin-set, never self-asserted; a CIMD row always holds null. Read only
   * through `signInPolicyOfClient`, which refuses a value it cannot read. A
   * session is held to it before a code is minted, so a row read without the
   * column must not type-check.
   */
  signInPolicy: unknown;
  metadata: Record<string, unknown> | null;
  /**
   * `oauth_clients.unused_since`: since when a CIMD client has been stored
   * without obtaining a token. The token endpoint clears it at the first one.
   */
  unusedSince?: number | null;
}

// The two pure client predicates live in a leaf module, so a caller that
// needs only them (the client display rules) does not statically reach the
// CIMD fetch and its egress client, nor the repositories this file reads
// (#495's route manifest follows imports).
export { isAgentClient, isCimdClient } from './client-kind';

/**
 * Build a non-verifiable sentinel for the NOT-NULL `client_secret_hash`
 * column of a CIMD (public) client, WITHOUT running Argon2id.
 *
 * CIMD clients are public (`token_endpoint_auth_method=none`, PKCE-only) and
 * have no shared secret, but the column is NOT NULL. The previous code ran
 * the CPU/memory-intensive Argon2id KDF here — on the *unauthenticated*,
 * on-demand `resolveClient` path — which is a denial-of-service / CPU- and
 * memory-exhaustion amplifier (OWASP API4 Unrestricted Resource Consumption):
 * an attacker drives any number of distinct CIMD `client_id`s through
 * authorize and forces one ~64MB Argon2id computation per resolution.
 *
 * We instead synthesise a well-formed argon2id PHC string from random bytes.
 * It is structurally a hash but corresponds to no known password, so
 * `verifyPassword` returns `false` for every input (it does not throw — see
 * @qauth-labs/server-password), i.e. any `client_secret` attempt fails
 * closed. Cost is a few `randomBytes` calls instead of a full KDF.
 */
export function cimdSentinelSecretHash(): string {
  const salt = randomBytes(16).toString('base64').replace(/=+$/, '');
  const digest = randomBytes(32).toString('base64').replace(/=+$/, '');
  // Mirrors the @node-rs/argon2 default params (m=65536,t=3,p=4) so the value
  // is shaped like a genuine hash; the salt/digest are random and unverifiable.
  return `$argon2id$v=19$m=65536,t=3,p=4$${salt}$${digest}`;
}

/** The document-derived columns `upsertCimdClient` refreshes on conflict. */
const CIMD_REFRESHED_FIELDS = [
  'name',
  'description',
  'redirectUris',
  'postLogoutRedirectUris',
  'backchannelLogoutUri',
  'backchannelLogoutSessionRequired',
  'grantTypes',
  'responseTypes',
  'tokenEndpointAuthMethod',
  'jwks',
  'jwksUri',
  'isAgent',
  'metadata',
  'enabled',
] as const;

/**
 * JSON with object keys sorted at every level, so jsonb key order cannot matter.
 *
 * Keys are compared by UTF-16 code unit, never collated. The order only has to
 * be deterministic, and some keys are a document author's (JWK member names,
 * and whatever a stored row kept from an earlier document): `localeCompare`
 * is quadratic in a run of out-of-order combining marks, once per comparison
 * (ANT-2026-AF8IKIPI), and it calls canonically equivalent names equal, which
 * leaves their order to the input.
 */
function canonicalJson(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    v && typeof v === 'object' && !Array.isArray(v)
      ? Object.fromEntries(
          Object.entries(v as Record<string, unknown>).sort(([a], [b]) =>
            a < b ? -1 : a > b ? 1 : 0
          )
        )
      : v
  );
}

/**
 * True when a materialised CIMD row already holds every document-derived value
 * a fresh resolution would write — so re-resolution costs no write when the
 * document has not changed.
 */
function cimdRowMatchesInsert(row: object, insert: object): boolean {
  const current = row as Record<string, unknown>;
  const next = insert as Record<string, unknown>;
  return CIMD_REFRESHED_FIELDS.every(
    (field) =>
      canonicalJson(current[field] ?? null) ===
      canonicalJson(next[field] ?? null)
  );
}

/**
 * Why {@link resolveClient} resolved no client:
 *
 * - `unknown`: the `client_id` names no client, or is a URL in a realm that
 *   switched CIMD off;
 * - `refused`: a CIMD client whose metadata document was refused, a terminal
 *   failure (CIMD -03 §6.1, #1178): the document could not be used, its host
 *   is not trusted, or its `client_id` is not one QAuth accepts;
 * - `transient`: a CIMD client whose metadata document could not be fetched
 *   now, with no valid copy kept (CIMD -03 §6.1), one whose host has an address
 *   that is not public, answered as a host that does not resolve, or a new one
 *   of a domain that added too many within the hour (`cimd-new-clients.ts`).
 */
export type ClientResolutionFailure = 'unknown' | 'refused' | 'transient';

/** What {@link resolveClient} returns. */
export type ClientResolution =
  | { client: ResolvedClient; reason?: undefined; failure?: undefined }
  | { client: null; reason: string; failure: ClientResolutionFailure };

/** The OAuth `error` of {@link unresolvedClientError} for a failure, for the event. */
export function unresolvedClientErrorCode(
  failure: ClientResolutionFailure | undefined
): string {
  if (failure === 'refused') return 'invalid_client';
  if (failure === 'transient') return 'temporarily_unavailable';
  return 'invalid_request';
}

/**
 * The refusal of a `client_id` {@link resolveClient} resolves to no client, at
 * the authorization and consent endpoints (#513). RFC 6749 §4.1.2.1 forbids
 * redirecting it, and so does CIMD -03 §6.1, so it is answered in place:
 *
 * - `invalid_request` for a `client_id` that names no client this realm can
 *   use;
 * - `invalid_client` ({@link CimdClientRefusedError}) for a CIMD client whose
 *   metadata document was refused (CIMD -03 §5, §6.1, #1178);
 * - `503` `temporarily_unavailable` for one whose document could not be
 *   fetched now (-03 §6.1).
 *
 * Why goes to the event, never to the wire.
 */
export function unresolvedClientError(
  failure?: ClientResolutionFailure
): InvalidRequestError | CimdClientRefusedError | TemporarilyUnavailableError {
  if (failure === 'refused') return new CimdClientRefusedError();
  if (failure === 'transient') return cimdUnavailableError();
  return new InvalidRequestError(
    'client_id does not name a client of this realm'
  );
}

/**
 * The `503` of a request whose CIMD client's metadata document could not be
 * fetched now (CIMD -03 §6.1, #1178), with `Retry-After`. At the token
 * endpoint it is the answer -03 names for a transient failure; at the
 * authorization endpoint it tells the person to try again.
 */
export function cimdUnavailableError(): TemporarilyUnavailableError {
  return new TemporarilyUnavailableError(CIMD_TRANSIENT_RETRY_AFTER_SECONDS, {
    reason: 'cimd_document_unavailable',
  });
}

/** `refresh_tokens.revoked_reason` of the tokens a `client_id` mismatch revokes (CIMD -03 §6.1). */
export const CIMD_CLIENT_ID_MISMATCH_REVOKE_REASON = 'cimd_client_id_mismatch';

/**
 * Redis key namespace, per materialised client row, of a refresh-token
 * revocation a `client_id` mismatch owes (CIMD -03 §6.1, #1178): set before
 * the revocation, deleted once it went through. It lives outside the
 * database the revocation writes to, so a write that failed is still owed
 * when the document is right again, and the client resolves only once it is
 * settled ({@link settleOwedRevocation}).
 */
const CIMD_REVOCATION_OWED_PREFIX = 'cimd:revoke-owed:';

/** The value of an owed-revocation key; anything else under it reads as nothing owed. */
const CIMD_REVOCATION_OWED = 'owed';

/**
 * Resolve a client_id to a client record of `realm`, the realm the request
 * resolved to (ADR-019 Decision 1), honouring the pre-registered → CIMD
 * priority. Returns `{ client: null, reason }` when no client can be
 * resolved so the caller controls the audit-log shape and error mapping.
 * CIMD-specific validation/SSRF/trust failures surface as
 * {@link InvalidClientError} from {@link fetchAndValidateCimdDocument}; they
 * are caught here and converted to a null + reason.
 *
 * The CIMD branch follows the realm's CIMD policy (`cimdPolicyOf`, #534),
 * read off the row the caller holds: a realm that switched CIMD off resolves
 * a URL `client_id` as it does any unknown one.
 *
 * CIMD -03 (#1178): `failure` says why no client resolved. A `client_id`
 * equal to the realm's issuer, to an ID-JAG issuer the deployment trusts, or
 * to a protected resource registered in the realm, is refused before any
 * fetch (-03 §10.1). A document whose own `client_id`
 * is not its URL revokes the outstanding refresh tokens of the client
 * materialised under that `client_id` (-03 §6.1); when that revocation
 * fails, the client resolves again only once a later one went through. A
 * transient failure keeps them, and the row.
 *
 * @throws PolicyValidationError when the CIMD branch runs and the realm's
 *   stored policies are not a valid policy document: a server error, as for
 *   the token lifetimes (#527), not an unknown client
 */
export async function resolveClient(
  fastify: FastifyInstance,
  realm: RealmRow,
  clientId: string
): Promise<ClientResolution> {
  const realmId = realm.id;
  // 1. Pre-registered (DB) — highest priority.
  const persisted = await fastify.repositories.oauthClients.findByClientId(
    realmId,
    clientId
  );
  if (persisted && !isCimdClient(persisted)) {
    return { client: persisted };
  }

  // 2. CIMD — URL-formatted client_id resolved + materialised on demand, and
  //    RE-resolved on every use once materialised (ADR-012 §3: the metadata
  //    document is the management surface). A materialised row is only a
  //    cache of the document. Serving it without re-resolving would freeze the
  //    client at its first authorize: document edits, key rotation, a host
  //    removed from the realm's trust allowlist and CIMD switched off in the
  //    realm would never take effect, because all of those live in
  //    `fetchAndValidateCimdDocument`. That call is cheap within the cache
  //    TTL: the switch and trust policy run first, then a cache read. Before
  //    it, one read of the realm's registered protected resources (CIMD -03
  //    §10.1, #1178).
  if (isCimdClientId(clientId) || persisted) {
    // The realm's switch and trust policy (#534), read outside the `try`: a
    // stored policy document the schema refuses is the server's error, not
    // a reason to call the client unknown.
    const policy = cimdPolicyOf(fastify, realm);
    // A realm that switched CIMD off knows no URL client (#534).
    if (!policy.enabled) {
      return { client: null, reason: 'invalid_client', failure: 'unknown' };
    }
    if (await isReservedCimdClientId(fastify, realm, clientId)) {
      return {
        client: null,
        reason: 'cimd_client_id_confusable',
        failure: 'refused',
      };
    }
    const startTime = Date.now();
    try {
      const doc = await fetchAndValidateCimdDocument(
        fastify,
        clientId,
        policy,
        {
          // A client the realm has no row for yet counts against its domain.
          admit: persisted
            ? undefined
            : () => admitNewCimdClient(fastify, realmId, clientId, policy),
          // Until its first token, its document counts as a new one's.
          mayCache:
            persisted && persisted.unusedSince == null
              ? undefined
              : () => mayCacheUnusedCimdDocument(fastify, realmId, policy),
        }
      );
      // A revocation an earlier mismatch could not complete is completed
      // before the client is served again; a failure refuses it.
      if (persisted) await settleOwedRevocation(fastify, persisted);

      // Public client → no usable secret. Store a non-verifiable sentinel
      // shaped like a real argon2id hash so the NOT-NULL column is satisfied
      // and any client_secret attempt fails closed. Built synchronously
      // (no Argon2id) — see cimdSentinelSecretHash for the DoS rationale.
      // (Ignored on conflict: the upsert never rewrites an existing secret.)
      const sentinelSecretHash = cimdSentinelSecretHash();

      const insert = toCimdClientInsert(
        realmId,
        clientId,
        doc,
        sentinelSecretHash
      );
      // An operator's `enabled = false` survives re-resolution; the document
      // can never re-enable a client the server disabled. This snapshot
      // predates the fetch above, so the upsert ANDs it with the live row
      // rather than writing it back (ANT-2026-SSI34ODQ). `suspended` is not
      // part of the insert at all and the upsert never names it, so a
      // re-resolution can neither set nor clear an operator's suspension
      // (ANT-2026-DR5XI3LV); `.returning()` hands back the live value.
      const data = persisted
        ? { ...insert, enabled: persisted.enabled }
        : insert;
      // Unchanged document (the common, cache-served case) → no write.
      if (persisted && cimdRowMatchesInsert(persisted, data)) {
        // Read again: `persisted` predates the fetch, which waits for as long
        // as the client's host takes, and an operator may have suspended,
        // changed or deleted the client since.
        const live = await fastify.repositories.oauthClients.findByClientId(
          realmId,
          clientId
        );
        if (!live)
          return { client: null, reason: 'invalid_client', failure: 'unknown' };
        return { client: live };
      }
      const row =
        await fastify.repositories.oauthClients.upsertCimdClient(data);
      return { client: row };
    } catch (err) {
      if (err instanceof CimdNewClientLimitError) {
        return {
          client: null,
          reason: 'cimd_new_client_limit',
          failure: 'transient',
        };
      }
      if (err instanceof CimdTransientFailure) {
        // A host that does not resolve and one whose address is not public get
        // one answer, after the same minimum time.
        await ensureMinimumResponseTime(
          startTime,
          MIN_RESPONSE_TIME_MS.CIMD_UNAVAILABLE
        );
        const reason =
          err instanceof CimdAddressFailure
            ? 'cimd_document_blocked'
            : 'cimd_document_unavailable';
        return { client: null, reason, failure: 'transient' };
      }
      if (err instanceof CimdClientIdMismatchError && persisted) {
        await revokeMismatchedClientTokens(fastify, persisted);
      }
      // `errorDescription` before `message` (#365): since `InvalidClientError`
      // carries the registered RFC 6749 §5.2 token as its message, reading
      // `message` here would collapse every distinct CIMD failure into the
      // string `invalid_client`. This `reason` is server-side diagnostic text —
      // it reaches the audit log and the operator's log, never a client — so it
      // wants the detail, and falls back to the token when the throw carried
      // none (which is what `helpers/client-auth.ts` throws deliberately).
      const reason =
        err instanceof InvalidClientError
          ? (err.errorDescription ?? err.message)
          : 'cimd_resolution_failed';
      return { client: null, reason, failure: 'refused' };
    }
  }

  // 3. Unknown.
  return { client: null, reason: 'invalid_client', failure: 'unknown' };
}

/**
 * Whether a CIMD `client_id` names a party the realm trusts or is (CIMD -03
 * §10.1, #1178): the realm's issuer, an ID-JAG issuer the deployment trusts,
 * or a protected resource registered in the realm. Such a `client_id` is
 * refused before any fetch, by authorization and by the CIMD validator
 * (#604) alike.
 */
export async function isReservedCimdClientId(
  fastify: FastifyInstance,
  realm: RealmRow,
  clientId: string
): Promise<boolean> {
  return (
    isConfusableCimdClientId(clientId, realm.issuer) ||
    (await namesRegisteredResource(fastify, realm, clientId))
  );
}

/**
 * Whether a CIMD `client_id` is the identifier of a protected resource
 * registered in the realm (CIMD -03 §10.1, #1178): a resource server the realm
 * trusts. Tokens issued to the client would name it in `aud`, and a resource
 * that took them as its own would be confused. Simple string comparison. Not
 * one a developer registered that no admin has ever approved, in force or not:
 * anyone with an account registers a URL, their own or not (#605). One an admin
 * disabled counts whoever registered it.
 */
async function namesRegisteredResource(
  fastify: FastifyInstance,
  realm: RealmRow,
  clientId: string
): Promise<boolean> {
  const registered =
    await fastify.repositories.protectedResources.findByResource(
      realm.id,
      clientId
    );
  return (
    registered !== undefined &&
    (registered.status === 'disabled' || registered.vouched !== false)
  );
}

/**
 * CIMD -03 §6.1 (#1178): the document at a client's `client_id` URL now names
 * another `client_id`, so the client materialised under it lost the binding
 * its refresh tokens rest on, and they are revoked at once. Its access tokens
 * expire on their own. The row stays, refused until the document is right
 * again. The revocation is marked owed in Redis until it went through, so a
 * failed write is completed before the client is served again.
 */
async function revokeMismatchedClientTokens(
  fastify: FastifyInstance,
  client: { id: string; clientId: string }
): Promise<void> {
  const owed = CIMD_REVOCATION_OWED_PREFIX + client.id;
  try {
    await fastify.redis.set(owed, CIMD_REVOCATION_OWED);
  } catch {
    // Best effort: the revocation still runs, and its failure fails the request.
  }
  const revoked = await fastify.repositories.refreshTokens.revokeAllForClient(
    client.id,
    CIMD_CLIENT_ID_MISMATCH_REVOKE_REASON
  );
  try {
    await fastify.redis.del(owed);
  } catch {
    // Still marked: the next resolution revokes again, which changes nothing.
  }
  if (revoked > 0) {
    fastify.log.warn(
      { clientId: client.clientId, revokedRefreshTokens: revoked },
      'CIMD document names another client_id: the client refresh tokens were revoked'
    );
  }
}

/**
 * Complete a revocation a `client_id` mismatch owes `client` (CIMD -03 §6.1,
 * #1178): one whose database write failed. Throws when it fails again, so the
 * client is refused until it goes through. Redis unreachable reads as nothing
 * owed, as the document cache does: the mark covers a failed database write,
 * not a failure of both stores.
 */
async function settleOwedRevocation(
  fastify: FastifyInstance,
  client: { id: string; clientId: string }
): Promise<void> {
  let owed: string | null;
  try {
    owed = await fastify.redis.get(CIMD_REVOCATION_OWED_PREFIX + client.id);
  } catch {
    return;
  }
  if (owed === CIMD_REVOCATION_OWED)
    await revokeMismatchedClientTokens(fastify, client);
}
