import { Argon2QueueFullError } from '@qauth-labs/fastify-plugin-password';
import {
  InvalidClientError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { isTreeAgentType } from './agent-type';
import { isCimdClientId } from './cimd';
import {
  authenticateClientAssertion,
  type ClientAssertionCredentials,
  type ClientAssertionOptions,
  type ClientAssertionRealm,
  findStoredClient,
  readAssertionSubject,
} from './client-assertion';
import {
  acceptsClientSecret,
  classifyClientAuthentication,
  type ClientAuthenticationParams,
  extractClientCredentials,
  type ExtractedClientCredentials,
  type OAuthClientLike,
  SHED_CLIENT_SECRET_RETRY_AFTER_SECONDS,
} from './client-auth';
import { cimdUnavailableError, resolveClient } from './client-resolution';
import { isClientUsable } from './client-status';

/**
 * CLIENT AUTHENTICATION at the token, revocation and introspection endpoints
 * (#626): a client's secret (one of its two, #606), its assertion
 * (`private_key_jwt`, #384), or, for a public client on a grant that permits
 * one, its `client_id` alone.
 *
 * Apart from `client-auth.ts`, which the authorization and sign-in paths
 * import too, so that only the three endpoints that authenticate a client
 * reach its secrets (`oauth_client_secrets`, route manifest #495).
 */

/**
 * Look up and authenticate a confidential OAuth client by shared secret.
 * Throws `InvalidClientError` (RFC 6749 5.2 `invalid_client`) regardless of
 * which check failed — timing-safe padding handled upstream.
 *
 * A client holds one or two secrets (#606, ADR-020 §3), and either
 * authenticates it: the presented secret is verified against each, newest
 * first, until one matches. The one that matched gets its last use recorded.
 * A retired secret is in no row, so it fails as any wrong secret does.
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
 * An agent type is refused here too while the Authority Tree is on, whatever
 * method its row names (ADR-014 §4(e), #1673): it never authenticates with a
 * secret, and no hash is computed for one.
 *
 * The secret check is shed rather than queued (#751): when
 * `PASSWORD_HASH_QUEUE_LIMIT` such checks already wait for a thread, it throws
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
  options: {
    beforeSecretCheck?: (client: OAuthClientLike) => Promise<void>;
  } = {}
): Promise<OAuthClientLike> {
  const client = await fastify.repositories.oauthClients.findByClientId(
    realmId,
    creds.clientId
  );
  // A disabled or operator-suspended client authenticates nothing.
  if (!client || !isClientUsable(client)) {
    throw new InvalidClientError();
  }
  if (
    !acceptsClientSecret(client.tokenEndpointAuthMethod) ||
    isTreeAgentType(client)
  ) {
    throw new InvalidClientError();
  }
  await options.beforeSecretCheck?.(client);
  // The client's secrets, one or two (#606), newest first: the one a client
  // that rotates moved to is checked first, and the check stops at the
  // first that matches.
  const secrets = await fastify.repositories.oauthClientSecrets.listByClient(
    realmId,
    client.id
  );
  let matched: { readonly id: string } | undefined;
  for (const secret of secrets) {
    if (
      await verifyClientSecret(
        fastify,
        realmId,
        client,
        secret.secretHash,
        creds.clientSecret
      )
    ) {
      matched = secret;
      break;
    }
  }
  if (matched === undefined) {
    throw new InvalidClientError();
  }
  await recordClientSecretUse(fastify, matched.id);
  return client;
}

/**
 * Verify `presented` against one of the client's secret hashes: argon2id's
 * own constant-time comparison. Shed rather than queued (#751).
 *
 * @throws TemporarilyUnavailableError when the Argon2 queue is full
 */
async function verifyClientSecret(
  fastify: FastifyInstance,
  realmId: string,
  client: OAuthClientLike,
  secretHash: string,
  presented: string
): Promise<boolean> {
  try {
    return await fastify.passwordHasher.verifyPassword(secretHash, presented, {
      queue: 'client_secret',
    });
  } catch (error) {
    if (!(error instanceof Argon2QueueFullError)) throw error;
    fastify.metrics.clientSecretChecksShed.inc();
    // The error handler logs `details` on the request's line, with its id.
    throw new TemporarilyUnavailableError(
      SHED_CLIENT_SECRET_RETRY_AFTER_SECONDS,
      {
        reason: 'argon2_queue_full',
        realmId,
        clientId: client.clientId,
        queued: error.queued,
        queueLimit: error.queueLimit,
      }
    );
  }
}

/**
 * Record that a secret authenticated its client, so its owner sees which of
 * two secrets is still in use before retiring one (#606). The repository
 * writes it at most once a minute per secret. Best-effort: a failed write
 * must not refuse an authentication that succeeded.
 */
async function recordClientSecretUse(
  fastify: FastifyInstance,
  secretId: string
): Promise<void> {
  try {
    await fastify.repositories.oauthClientSecrets.touchLastUsed(
      secretId,
      Date.now()
    );
  } catch (err) {
    fastify.log.warn(
      { err, secretId },
      'Failed to touch oauth_client_secrets.last_used_at'
    );
  }
}

/**
 * Whether `client` may authenticate with its `client_id` alone: a public
 * client, and never an agent type of the Authority Tree (#1673).
 */
function authenticatesByClientIdAlone(client: OAuthClientLike): boolean {
  return client.tokenEndpointAuthMethod === 'none' && !isTreeAgentType(client);
}

/**
 * Authenticate a client for grant types that permit public clients:
 * `authorization_code` (PKCE-bound) and `refresh_token` (ownership-bound).
 *
 * OAuth 2.1 §4.1.3 / §4.3.1 / RFC 6749 §6: confidential clients present
 * full credentials (same rules as `authenticateClient`); public clients
 * (`token_endpoint_auth_method: 'none'`) present only `client_id`.
 *
 * An agent type is no public client while the Authority Tree is on, whatever
 * method its row names (ADR-015 Decision 4, #1673).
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
  bodyClientSecret: string | undefined,
  options: Pick<ClientAuthenticationOptions, 'storedClientsOnly'> = {}
): Promise<OAuthClientLike> {
  // Determine whether the request carries any secret material (Basic
  // header or body client_secret). If it does, run the confidential
  // authentication path — mixing auth modes must remain rejected.
  const hasBasic = /^Basic\s/i.test(request.headers.authorization ?? '');
  if (hasBasic || bodyClientSecret) {
    const creds = extractClientCredentials(
      request,
      bodyClientId,
      bodyClientSecret
    );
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
  if (options.storedClientsOnly) {
    // A stored client only: no CIMD document is fetched or materialised.
    const stored = await findStoredClient(fastify, realm, bodyClientId);
    if (!stored || !authenticatesByClientIdAlone(stored))
      throw new InvalidClientError();
    return stored;
  }
  const { client, failure } = await resolveClient(fastify, realm, bodyClientId);
  // CIMD -03 §6.1 (#1178): a metadata document that could not be fetched now,
  // with no valid copy kept, is a 503, not a refused client.
  if (failure === 'transient') throw cimdUnavailableError();
  if (!client || !isClientUsable(client)) {
    throw new InvalidClientError();
  }
  if (!authenticatesByClientIdAlone(client)) {
    // A confidential client missing its credential.
    throw new InvalidClientError();
  }
  // `ResolvedClient` is a structural superset of `OAuthClientLike`, so the
  // resolved row is assignable directly — no cast required.
  return client;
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
   * Runs before the client is looked up, for a request that presents no
   * credential and for an assertion of a CIMD client, whose document the
   * lookup may fetch before anything is proven. A throw refuses the request.
   */
  beforeUnprovenClient?: () => Promise<void>;
  /**
   * Authenticate only a client stored by registration or by the operator,
   * never a CIMD client, whose document is then not fetched: an assertion's
   * client ({@link authenticateClientAssertion}'s `storedClientsOnly`) and a
   * public client's bare `client_id` alike. A secret is always checked
   * against a stored client.
   */
  storedClientsOnly?: boolean;
  /**
   * Stricter rules for an assertion, a shorter lifetime and a required `iat`,
   * and a reader of its verified claims ({@link authenticateClientAssertion}'s
   * options of those names). The authorization challenge endpoint asks for
   * all three (ADR-017 Decisions 2 and 7, #646). A secret, or a public
   * client's bare `client_id`, is not affected.
   */
  assertion?: Pick<
    ClientAssertionOptions,
    'maxLifetimeSeconds' | 'requireIat' | 'onAccepted'
  >;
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
 * A third gate holds an agent type while the Authority Tree is on (ADR-015
 * Decision 4, #1673). It reads the client, so each mechanism applies it once
 * the client is known, and every endpoint that authenticates a client here
 * follows it alike.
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
    if (isCimdClientId(readAssertionSubject(creds.assertion) ?? '')) {
      await options.beforeUnprovenClient?.();
    }
    return authenticateClientAssertion(fastify, realm, creds, {
      beforeSignatureCheck: options.beforeCredentialCheck,
      storedClientsOnly: options.storedClientsOnly,
      ...options.assertion,
    });
  }

  if (method === 'secret') {
    const creds = extractClientCredentials(
      request,
      params.client_id,
      params.client_secret
    );
    return authenticateClient(fastify, realm.id, creds, {
      beforeSecretCheck: options.beforeCredentialCheck,
    });
  }

  // No credential presented.
  if (!options.allowPublic) {
    throw new InvalidClientError();
  }
  await options.beforeUnprovenClient?.();
  return authenticateClientPublicOrConfidential(
    fastify,
    realm,
    request,
    params.client_id,
    params.client_secret,
    { storedClientsOnly: options.storedClientsOnly }
  );
}
