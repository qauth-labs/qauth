import type { FastifyInstance } from 'fastify';

import { REDIS_KEYS } from '../constants/redis-keys';

/**
 * Access-token revocation denylist (RFC 7009).
 *
 * Access tokens are stateless EdDSA JWTs, so they cannot be invalidated by
 * deleting a row — they remain cryptographically valid until `exp`. To support
 * RFC 7009 revocation we keep a denylist of revoked `jti` values in Redis,
 * each with a TTL equal to the token's remaining lifetime. Once the token would
 * have expired anyway the key auto-evicts, so the denylist never grows
 * unbounded. The blast radius of an un-revoked token is therefore bounded by
 * the (short) access-token lifespan even before this denylist is consulted.
 *
 * This lives in the auth-server layer (not @qauth-labs/server-jwt) deliberately:
 * the JWT lib stays pure and side-effect free; the store dependency belongs to
 * the application. The helpers fail SAFE — see the per-function notes.
 */

/**
 * Whose revoked access token a denylist entry is: the realm that issued it and
 * the `client_id` it was issued to (#607). Stored as the entry's value, so the
 * search box can find a revoked `jti` for an admin of that realm, and for the
 * developer who owns that client, and for nobody else. The denylist itself
 * reads only whether the key exists.
 */
export interface RevokedTokenOwner {
  readonly realmId: string;
  readonly clientId: string;
}

/** The value an entry without an owner holds: a marker, as before #607. */
const OWNERLESS_MARKER = '1';

/**
 * Add an access token's `jti` to the revocation denylist.
 *
 * @param jti - The `jti` claim of the access token being revoked.
 * @param ttlSeconds - Remaining lifetime of the token (`exp - now`). The key is
 *   stored with this TTL so it self-evicts once the token expires. Values <= 0
 *   are a no-op: a token that has already expired is inert and never needs a
 *   denylist entry.
 * @param owner - The realm and client the token was issued in and to, kept as
 *   the entry's value ({@link RevokedTokenOwner}); without it the entry is a
 *   bare marker that no search finds.
 */
export async function revokeJti(
  fastify: FastifyInstance,
  jti: string,
  ttlSeconds: number,
  owner?: RevokedTokenOwner
): Promise<void> {
  const entry = denylistEntry({ jti, ttlSeconds, owner });
  if (entry !== undefined) await fastify.redis.setex(...entry);
}

/** An access token to put on the denylist, as {@link revokeJti} takes it. */
export interface RevokedToken {
  readonly jti: string;
  readonly ttlSeconds: number;
  readonly owner?: RevokedTokenOwner;
}

/**
 * {@link revokeJti} for many tokens at once, in one pipeline.
 *
 * @throws Error when any of them could not be written. Those that were stay, and
 *   writing an entry again does no harm.
 */
export async function revokeJtis(
  { redis }: Pick<FastifyInstance, 'redis'>,
  tokens: readonly RevokedToken[]
): Promise<void> {
  const entries = tokens
    .map(denylistEntry)
    .filter((entry) => entry !== undefined);
  if (entries.length === 0) return;
  const pipeline = redis.pipeline();
  for (const entry of entries) pipeline.setex(...entry);
  const results = await pipeline.exec();
  const failed = results?.find(([error]) => error !== null)?.[0];
  if (failed) throw failed;
}

/** What `SETEX` writes for a revoked token; `undefined` for one that has expired. */
function denylistEntry({
  jti,
  ttlSeconds,
  owner,
}: RevokedToken): [key: string, seconds: number, value: string] | undefined {
  if (!jti || ttlSeconds <= 0) return undefined;
  // The denylist reads only the key's presence and TTL; the value names the
  // token's owner for the search box (#607). Rounded up so a sub-second
  // remaining lifetime still denylists.
  const value =
    owner === undefined
      ? OWNERLESS_MARKER
      : JSON.stringify({ realmId: owner.realmId, clientId: owner.clientId });
  return [REDIS_KEYS.REVOKED_ACCESS_TOKEN(jti), Math.ceil(ttlSeconds), value];
}

/**
 * The owner of a revoked access token's denylist entry, for the search box
 * (#607): `undefined` when the `jti` is not on the denylist, or its entry
 * names no owner (written before #607, or by a path that knew none). A value
 * that does not parse names no owner either: an entry is found only for the
 * realm and client it names.
 */
export async function revokedTokenOwner(
  fastify: FastifyInstance,
  jti: string
): Promise<RevokedTokenOwner | undefined> {
  if (!jti) return undefined;
  const value = await fastify.redis.get(REDIS_KEYS.REVOKED_ACCESS_TOKEN(jti));
  if (value === null || value === OWNERLESS_MARKER) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    return undefined;
  }
  if (typeof parsed !== 'object' || parsed === null) return undefined;
  const { realmId, clientId } = parsed as Record<string, unknown>;
  if (typeof realmId !== 'string' || typeof clientId !== 'string')
    return undefined;
  return { realmId, clientId };
}

/**
 * Whether an access token's `jti` is on the revocation denylist.
 *
 * FAIL-SAFE: a token with no `jti` (legacy, minted before the claim existed)
 * cannot be individually revoked, so it is treated as NOT revoked — its bounded
 * lifespan is the compensating control. A Redis failure is propagated to the
 * caller rather than silently treated as "not revoked"; callers on security-
 * sensitive paths decide how to fail.
 */
export async function isJtiRevoked(
  fastify: FastifyInstance,
  jti: string | undefined
): Promise<boolean> {
  if (!jti) return false;
  const hit = await fastify.redis.exists(REDIS_KEYS.REVOKED_ACCESS_TOKEN(jti));
  return hit === 1;
}
