import { isEgressError } from '@qauth-labs/fastify-plugin-egress';
import { InvalidClientError } from '@qauth-labs/shared-errors';
import { clientJwkSetSchema } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import type { JSONWebKeySet } from 'jose';
import { z } from 'zod';

import { REDIS_KEYS } from '../constants/redis-keys';
import type { OAuthClientLike } from './client-auth';
import { egressGet } from './egress-get';

/**
 * Client JWK Set handling — RFC 7591 §2 `jwks` / `jwks_uri` (#384).
 *
 * A client registered for `private_key_jwt` proves possession of a private key
 * whose PUBLIC half the authorization server holds, either inline
 * (`oauth_clients.jwks`) or by reference (`oauth_clients.jwks_uri`). This
 * module owns everything about that key set: what shape is acceptable, how a
 * remote one is fetched, and how the two forms are kept mutually exclusive.
 *
 * It sits below both `cimd.ts` (which accepts a key set from a metadata
 * document) and `client-assertion.ts` (which verifies signatures against one),
 * so the validation bar is defined once and cannot drift between the
 * registration path and the authentication path.
 */

/** Maximum accepted `jwks_uri` length, in characters. */
export { CLIENT_JWKS_URI_MAX_LENGTH } from '@qauth-labs/shared-validation';

/** Per-request timeout for a `jwks_uri` fetch, in milliseconds. */
const CLIENT_JWKS_FETCH_TIMEOUT_MS = 5000;

/** Maximum `jwks_uri` document size, in bytes. */
const CLIENT_JWKS_MAX_DOCUMENT_BYTES = 65536;

/** Bounded cache TTL for a fetched `jwks_uri` document, in seconds. */
const CLIENT_JWKS_CACHE_TTL_SECONDS = 300;

/**
 * RFC 7517 §5 JWK Set as registered on a client, and what each key must be:
 * `clientJwkSetSchema` in `@qauth-labs/shared-validation` (#604), the one bar
 * the CIMD validator applies too.
 */
export {
  type ClientJwkSet,
  clientJwkSetSchema,
} from '@qauth-labs/shared-validation';

/**
 * Validate an untrusted value as a client JWK Set usable for signature
 * verification. The persisted column, a freshly fetched `jwks_uri` document and
 * a registration payload are all the same RFC 7517 structure, and all three
 * must clear the same bar.
 *
 * Throws {@link InvalidClientError} on anything that does not parse; the
 * message is for the caller's audit log, never for the client. It names the
 * key and the reason for each refusal this module states (a private member, a
 * missing public member, a symmetric key, an unbounded member list), so an
 * operator reading the log of a refused `jwks_uri` document knows to have the
 * client rotate an exposed key (#935).
 */
export function parseClientJwkSet(
  value: unknown,
  source: string
): JSONWebKeySet {
  const parsed = clientJwkSetSchema.safeParse(value);
  if (!parsed.success) {
    throw new InvalidClientError(
      `${source} is not a valid public JWK Set${refusalReasons(parsed.error)}`
    );
  }
  // Typed, capped, and holding only the members `jose` reads.
  return { keys: parsed.data.keys };
}

/**
 * The refusals the key rule of `clientJwkSetSchema` states itself, each with the key it is
 * about (`keys[0]: …`), as a suffix for the error description. Its messages
 * are fixed text and member names from a closed list, never a value from the
 * document. Zod's own type and length messages are left out: they add nothing
 * an operator acts on.
 */
function refusalReasons(error: z.ZodError): string {
  const reasons = error.issues
    .filter((issue) => issue.code === 'custom')
    .map((issue) => `${z.core.toDotPath(issue.path)}: ${issue.message}`);
  return reasons.length > 0 ? `: ${reasons.join('; ')}` : '';
}

/**
 * RFC 7591 §2: "The `jwks_uri` and `jwks` parameters MUST NOT both be present
 * in the same request or response." Enforced at the validation layer rather
 * than as a DB CHECK so the offending parameter can be named.
 *
 * Fail-closed: a record carrying both is ambiguous about which key set is
 * authoritative, so it authenticates nothing at all.
 */
export function assertJwksMutuallyExclusive(
  jwks: unknown,
  jwksUri: unknown,
  source: string
): void {
  if (jwks != null && jwksUri != null) {
    throw new InvalidClientError(
      `${source}: jwks and jwks_uri are mutually exclusive (RFC 7591 §2)`
    );
  }
}

/**
 * Fetch a client's `jwks_uri` through the egress client and cache the
 * validated document for a bounded TTL.
 *
 * The URL is registration-supplied and dereferenced by the server, so it gets
 * exactly the treatment a CIMD document gets: https-only, no redirect
 * following, DNS-pinned IP validation, byte cap, timeout, non-200 rejection.
 * The client named it — at registration or in its own metadata document — so
 * the fetch has `source: client` and the deployment allowlist never applies
 * (ADR-019 Decision 8): a private / loopback / link-local target is always
 * refused, the check that stops a `jwks_uri` from being turned into a
 * cloud-metadata read primitive.
 */
export async function fetchClientJwkSet(
  fastify: FastifyInstance,
  jwksUri: string
): Promise<JSONWebKeySet> {
  const cacheKey = REDIS_KEYS.CLIENT_JWKS(jwksUri);

  try {
    const cached = await fastify.redis.get(cacheKey);
    if (cached) {
      const parsed = clientJwkSetSchema.safeParse(JSON.parse(cached));
      if (parsed.success) {
        return { keys: parsed.data.keys };
      }
    }
  } catch {
    // Best-effort cache: a miss or a malformed entry simply re-fetches.
  }

  let result;
  try {
    result = await egressGet(fastify, jwksUri, {
      purpose: 'client-jwks',
      source: 'client',
      timeoutMs: CLIENT_JWKS_FETCH_TIMEOUT_MS,
      maxBytes: CLIENT_JWKS_MAX_DOCUMENT_BYTES,
    });
  } catch (err) {
    if (isEgressError(err) && err.outcome === 'blocked') {
      throw new InvalidClientError(
        `client jwks_uri fetch blocked: ${err.message}`
      );
    }
    throw new InvalidClientError('client jwks_uri fetch failed');
  }

  if (result.status !== 200) {
    throw new InvalidClientError(
      `client jwks_uri fetch returned ${result.status}`
    );
  }

  let json: unknown;
  try {
    json = JSON.parse(result.body);
  } catch {
    throw new InvalidClientError('client jwks_uri document is not valid JSON');
  }

  const keySet = parseClientJwkSet(json, 'client jwks_uri document');

  try {
    await fastify.redis.set(
      cacheKey,
      JSON.stringify(keySet),
      'EX',
      CLIENT_JWKS_CACHE_TTL_SECONDS
    );
  } catch {
    // Best-effort cache; a write failure must not fail the request.
  }

  return keySet;
}

/**
 * Resolve the JWK Set a client's assertions must verify against.
 *
 * Exactly one source may be registered (RFC 7591 §2). A client with neither
 * cannot be authenticated by assertion at all — the fail-closed outcome for a
 * half-provisioned `private_key_jwt` client.
 */
export async function resolveClientKeySet(
  fastify: FastifyInstance,
  client: OAuthClientLike
): Promise<JSONWebKeySet> {
  assertJwksMutuallyExclusive(client.jwks, client.jwksUri, 'registered client');

  if (client.jwks != null) {
    return parseClientJwkSet(client.jwks, 'registered client jwks');
  }
  if (typeof client.jwksUri === 'string' && client.jwksUri.length > 0) {
    return fetchClientJwkSet(fastify, client.jwksUri);
  }
  throw new InvalidClientError('client has no registered jwks or jwks_uri');
}
