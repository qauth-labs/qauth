import type { FastifyInstance } from 'fastify';

import { REDIS_KEYS } from '../constants/redis-keys';
import { type RevokedTokenOwner, revokeJti } from './token-revocation';

/**
 * THE ACCESS TOKENS A GRANT ISSUED (#627, ADR-017 Decision 10).
 *
 * A replayed authorization code, device code or refresh token revokes the refresh family in
 * Postgres, but access tokens are self-contained JWTs: they are revoked only by
 * putting their `jti` on the denylist (`token-revocation.ts`), which userinfo,
 * introspection, token exchange and every `requireJwt` route consult. So each
 * access token is recorded, at issuance, against the grant it came from: the
 * authorization code that was redeemed, and the refresh family it belongs to.
 * A replay reads those records and denylists every token in them that has not
 * expired (OAuth 2.1 §4.1.3, RFC 6749 §4.1.2: "revoke (when possible) all
 * access tokens").
 *
 * A record is a Redis hash of `jti` to `exp`, so each token is denylisted for
 * exactly its remaining lifetime. The hash expires with the last token in it.
 * Recording a token removes the entries of the ones that have expired (#1869),
 * so the record of a refresh family used for months stays as small as its live
 * tokens. An expired token needs no revocation; its entry stays a little longer
 * than the token, for a node whose clock is behind
 * ({@link EXPIRED_ENTRY_GRACE_SECONDS}).
 *
 * A token an agent exchanged for one of them (RFC 8693) is the same grant's: each
 * token also keeps its grant under its own `jti`, and the exchange records the
 * delegated token there ({@link recordDelegatedAccessToken}), however long the
 * chain.
 *
 * Recording is best-effort: Redis being unavailable must not stop issuance, so
 * a failure is logged and the token is issued unrecorded (a replay cannot
 * revoke it; it expires on its own). Revocation reports what it did, and
 * `undefined` when it could not read or write the records, so a caller never
 * claims a revocation that did not happen.
 */

/** The grant an access token was issued from. */
export interface AccessTokenGrant {
  /** The authorization code whose redemption issued the token. */
  readonly authorizationCodeId?: string;
  /** The device authorization whose device code's redemption issued the token (#659). */
  readonly deviceAuthorizationId?: string;
  /** The refresh family the token was issued in, at its start or a rotation. */
  readonly refreshFamilyId?: string | null;
}

/** The Redis hashes that hold the access tokens of `grant`. */
function recordKeys(grant: AccessTokenGrant): string[] {
  return [
    ...(grant.authorizationCodeId
      ? [REDIS_KEYS.CODE_ACCESS_TOKENS(grant.authorizationCodeId)]
      : []),
    ...(grant.deviceAuthorizationId
      ? [REDIS_KEYS.DEVICE_ACCESS_TOKENS(grant.deviceAuthorizationId)]
      : []),
    ...(grant.refreshFamilyId
      ? [REDIS_KEYS.REFRESH_FAMILY_ACCESS_TOKENS(grant.refreshFamilyId)]
      : []),
  ];
}

/**
 * How long after its token's `exp` an entry stays in a record. The node that
 * removes it may have a clock ahead of the node that serves the replay, which
 * still accepts the token and so must find it here.
 */
const EXPIRED_ENTRY_GRACE_SECONDS = 60;

/**
 * How many entries one `HDEL` removes. A record of a release that removed none
 * may hold more than one call can carry as its arguments.
 */
const REMOVAL_BATCH_SIZE = 1_000;

/** The `[error, result]` pairs a Redis transaction answers; `null` when it was aborted. */
type ExecResult = [Error | null, unknown][] | null;

/**
 * Remove the expired tokens of the record at `key`, of which `recorded` is
 * what it held. Never throws: the token at hand is recorded by now, and what
 * stays is removed when the next one is.
 */
async function removeExpiredTokens(
  fastify: FastifyInstance,
  key: string,
  recorded: Record<string, string>
): Promise<void> {
  const expiredBy = Date.now() / 1000 - EXPIRED_ENTRY_GRACE_SECONDS;
  const expired = Object.entries(recorded)
    .filter(([, exp]) => Number(exp) <= expiredBy)
    .map(([jti]) => jti);
  try {
    for (let from = 0; from < expired.length; from += REMOVAL_BATCH_SIZE) {
      await fastify.redis.hdel(
        key,
        ...expired.slice(from, from + REMOVAL_BATCH_SIZE)
      );
    }
  } catch (err) {
    fastify.log.warn(
      { err, key },
      'Could not remove the expired access tokens of a grant; the next access token issued from it removes them.'
    );
  }
}

/**
 * Record a freshly signed access token against the grant it was issued from.
 *
 * Called inside the transaction that issues the token, before it commits: a
 * replay reads the record only after that transaction is over (a concurrent
 * redemption loses its compare-and-set only once the winner has committed; a
 * family revocation takes the user's lock only once every rotation in flight
 * has committed), so it always finds the token. A token whose transaction then
 * rolls back was never handed out, and its record is harmless.
 *
 * `jti` and `exp` are read with an unverified decode, safe here and only here:
 * this process signed the token a moment ago.
 *
 * The records' expired tokens are removed once this one is in them
 * ({@link removeExpiredTokens}).
 *
 * Never throws: a failure is logged at `warn` and issuance goes on.
 */
export async function recordGrantAccessToken(
  fastify: FastifyInstance,
  accessToken: string,
  grant: AccessTokenGrant
): Promise<void> {
  const keys = recordKeys(grant);
  if (keys.length === 0) return;
  try {
    const { jti, exp } = fastify.jwtUtils.decodeTokenUnsafe(accessToken);
    if (
      typeof jti !== 'string' ||
      jti.length === 0 ||
      typeof exp !== 'number'
    ) {
      throw new Error('the access token has no jti or exp');
    }
    const ttlSeconds = Math.ceil(exp - Date.now() / 1000);
    if (ttlSeconds <= 0) return;
    const recording = fastify.redis.multi();
    // First, so that each key's answer stands at the key's own place.
    for (const key of keys) recording.hgetall(key);
    for (const key of keys) {
      // NX gives a new hash its expiry; GT lengthens it for a later token and
      // never shortens it below an earlier one's.
      recording
        .hset(key, jti, String(exp))
        .expire(key, ttlSeconds, 'NX')
        .expire(key, ttlSeconds, 'GT');
    }
    recording.set(
      REDIS_KEYS.ACCESS_TOKEN_GRANT(jti),
      JSON.stringify({
        authorizationCodeId: grant.authorizationCodeId,
        deviceAuthorizationId: grant.deviceAuthorizationId,
        refreshFamilyId: grant.refreshFamilyId ?? undefined,
      } satisfies AccessTokenGrant),
      'EX',
      ttlSeconds
    );
    const results = (await recording.exec()) as ExecResult;
    if (results === null) throw new Error('aborted');
    const failed = results.find(([error]) => error)?.[0];
    if (failed) throw failed;
    await Promise.all(
      keys.map((key, index) =>
        removeExpiredTokens(
          fastify,
          key,
          results[index]?.[1] as Record<string, string>
        )
      )
    );
  } catch (err) {
    fastify.log.warn(
      { err, ...grant },
      'Could not record an issued access token against its grant; a replay of the grant will not revoke it before it expires.'
    );
  }
}

/**
 * Record a token an agent got by exchanging the access token `subjectJti` (RFC
 * 8693) against the grant that one was issued from, so that a replay of the
 * grant revokes both. A subject token of no recorded grant, such as a machine
 * client's, records nothing.
 *
 * The caller then checks once more that the subject token is not revoked, and
 * hands the new one out only then: {@link revokeGrantAccessTokens} reads the
 * records again after it denylisted what it found, so either it finds this
 * token, or the caller finds the subject revoked.
 *
 * Never throws: a failure is logged at `warn` and issuance goes on.
 */
export async function recordDelegatedAccessToken(
  fastify: FastifyInstance,
  accessToken: string,
  subjectJti: string | undefined
): Promise<void> {
  if (!subjectJti) return;
  let grant: AccessTokenGrant;
  try {
    const stored = await fastify.redis.get(
      REDIS_KEYS.ACCESS_TOKEN_GRANT(subjectJti)
    );
    if (stored === null) return;
    grant = JSON.parse(stored) as AccessTokenGrant;
  } catch (err) {
    fastify.log.warn(
      { err },
      'Could not read the grant of an exchanged access token; a replay of the grant will not revoke the delegated token before it expires.'
    );
    return;
  }
  await recordGrantAccessToken(fastify, accessToken, grant);
}

/**
 * Put every unexpired access token recorded against `grant` on the
 * revocation denylist, each for its remaining lifetime. The records are read
 * again until they hold nothing new: an exchange of one of the tokens may be
 * under way ({@link recordDelegatedAccessToken}), and none starts from a token
 * that is on the denylist.
 *
 * Called after the transaction that revoked the grant's refresh tokens has
 * committed: the denylist is in Redis, outside that transaction.
 *
 * @returns how many access tokens were denylisted; `undefined` when the
 *   records could not be read or the denylist written (logged at `error`): the
 *   caller must not report those tokens revoked.
 */
export async function revokeGrantAccessTokens(
  fastify: FastifyInstance,
  grant: AccessTokenGrant,
  owner?: RevokedTokenOwner
): Promise<number | undefined> {
  const keys = recordKeys(grant);
  try {
    const revoked = new Set<string>();
    for (;;) {
      const found = new Map<string, number>();
      const nowSeconds = Date.now() / 1000;
      for (const key of keys) {
        const recorded = await fastify.redis.hgetall(key);
        for (const [jti, exp] of Object.entries(recorded)) {
          const remaining = Number(exp) - nowSeconds;
          if (
            !revoked.has(jti) &&
            Number.isFinite(remaining) &&
            remaining > 0
          ) {
            found.set(jti, remaining);
          }
        }
      }
      if (found.size === 0) return revoked.size;
      for (const [jti, remaining] of found) {
        await revokeJti(fastify, jti, remaining, owner);
        revoked.add(jti);
      }
    }
  } catch (err) {
    fastify.log.error(
      { err, ...grant },
      'Could not revoke the access tokens of a replayed grant; they stay valid until they expire.'
    );
    return undefined;
  }
}
