import { jwsSigningInputDigest } from '@qauth-labs/core-crypto';
import type { FastifyInstance } from 'fastify';

import { REDIS_KEYS } from '../constants/redis-keys';

/**
 * THE STORE OF DETACHED ML-DSA SIGNATURES (ADR-022 §2 and §5, #1232), of
 * either parameter set (ML-DSA-65 or ML-DSA-87, #1198): an entry names its own.
 * A token whose key set has an SLH-DSA key (#1248) keeps its hash-based
 * signature in the same entry, beside the ML-DSA one.
 *
 * ## The entry's format
 *
 * A JSON object whose signatures are base64url strings, as the reference
 * endpoint and introspection hand them out: `pqcSignature` and `pqcAlg`,
 * `pqcHbsSignature` and `pqcHbsAlg` when the token has a hash-based
 * signature, the realm and the token's `exp`. Raw bytes would make the
 * hash-based signature a quarter smaller and an entry with both signatures
 * about a fifth smaller (about 23 KB rather than 29 KB with an ML-DSA-87
 * partner), but every read would then encode the 17088 bytes again for its answer,
 * and an entry written before #1248 would need a second reader. Decided on
 * 2026-12-07 (#1248); ADR-022's sizes table and the bench
 * (`token-size.bench.test.ts`) give the entry's size.
 *
 * A hybrid token's ML-DSA signature travels apart from the token, so the
 * server keeps it from signing until the token's `exp`, under the digest of
 * the token's JWS Signing Input (`pqc-signature:<digest>`). Three readers find
 * it there: the reference endpoint `GET /pqc/signature`, which has the digest
 * alone; introspection, which hands it to a resource server; and the server's
 * own check of its tokens (#1187).
 *
 * Before #1232 the signature was kept under the token's `jti`. Introspection
 * and the own check, which hold the token, still read such an entry when none
 * is kept under the digest, until it expires: one access-token lifetime after
 * the upgrade, none is left. The reference endpoint has no `jti`, so it
 * serves only what is kept under a digest.
 *
 * This module reads and writes the store and nothing else: no event, no
 * repository, so the reference endpoint reaches only Redis.
 */

/**
 * The event name of the log line a signature store outage writes (#1187).
 * Operators alert on it: while it lasts, hybrid mode refuses every token of
 * the server's own, and the reference endpoint answers `503`.
 */
export const PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT =
  'pqc_signature_store_unavailable';

/** The path of the reference endpoint on a realm's issuer (ADR-022 §2). */
export const PQC_SIGNATURE_ENDPOINT_PATH = '/pqc/signature';

/** The detached post-quantum signatures of a hybrid token, as introspection hands them out. */
export interface StoredPqcSignature {
  /** base64url detached ML-DSA signature over the token's JWS Signing Input. */
  pqcSignature: string;
  /** The parallel PQC algorithm. Authoritative copy is the signed `pqc_alg` header. */
  pqcAlg: string;
  /**
   * base64url hash-based (SLH-DSA) signature over the same input (#1248):
   * present, with {@link pqcHbsAlg}, for a token whose set has an SLH-DSA key.
   */
  pqcHbsSignature?: string;
  /** Its algorithm. Authoritative copy is the signed `pqc_hbs_alg` header. */
  pqcHbsAlg?: string;
}

/**
 * A signature kept under a digest, with what the reference endpoint needs to
 * serve it: the realm whose issuer serves it and when it stops being served.
 */
export interface PublishedPqcSignature extends StoredPqcSignature {
  /** The realm that signed the token. */
  readonly realmId: string;
  /** The token's `exp`, in seconds since the epoch: the signature is served until then. */
  readonly exp: number;
}

/**
 * Where a token's signature may be kept: under its digest, or, for a token
 * issued before #1232, under its `jti` until that entry expires.
 */
export interface PqcSignatureKeys {
  /** The base64url SHA-256 of the token's JWS Signing Input (ADR-022 §2). */
  readonly digest: string;
  /** The token's `jti`, when it has one. */
  readonly jti?: string | undefined;
}

/** The keys of a token the caller holds: its digest, and its `jti` when given. */
export function pqcSignatureKeysOf(
  token: string,
  jti: string | undefined
): PqcSignatureKeys {
  return { digest: jwsSigningInputDigest(token), jti };
}

/**
 * Keep the detached signatures of a hybrid token under its digest, for
 * `ttlSeconds`, with the realm and the `exp` the reference endpoint serves
 * them under: when the token was just signed, or when one that waited, such as
 * a poll stream's SET (#1659), is handed out.
 */
export async function keepPqcSignature(
  fastify: FastifyInstance,
  realm: { readonly id: string },
  hybrid: StoredPqcSignature & { readonly token: string },
  exp: number,
  ttlSeconds: number
): Promise<void> {
  const entry: PublishedPqcSignature = {
    pqcSignature: hybrid.pqcSignature,
    pqcAlg: hybrid.pqcAlg,
    ...(hybrid.pqcHbsSignature === undefined || hybrid.pqcHbsAlg === undefined
      ? {}
      : {
          pqcHbsSignature: hybrid.pqcHbsSignature,
          pqcHbsAlg: hybrid.pqcHbsAlg,
        }),
    realmId: realm.id,
    exp,
  };
  await fastify.redis.setex(
    REDIS_KEYS.PQC_SIGNATURE(jwsSigningInputDigest(hybrid.token)),
    ttlSeconds,
    JSON.stringify(entry)
  );
}

/** The seconds the store still keeps the signatures of `token`; below 0 when it holds none. */
export function pqcSignatureTtl(
  fastify: FastifyInstance,
  token: string
): Promise<number> {
  return fastify.redis.ttl(
    REDIS_KEYS.PQC_SIGNATURE(jwsSigningInputDigest(token))
  );
}

/**
 * The signature kept for a token the caller holds: under its digest, else,
 * for a token issued before #1232, under its `jti`. `undefined` when neither
 * holds a usable entry.
 *
 * A store that cannot be read rejects: the caller decides whether that is a
 * miss (introspection hands nothing out) or a refusal (the own check).
 */
export async function readPqcSignature(
  fastify: FastifyInstance,
  keys: PqcSignatureKeys
): Promise<StoredPqcSignature | undefined> {
  const kept = parseEntry(
    await fastify.redis.get(REDIS_KEYS.PQC_SIGNATURE(keys.digest))
  );
  if (kept !== undefined) return signatureOf(kept);
  // The upgrade window: an entry written under the `jti` before #1232. Its
  // value is the signature alone. Whatever it holds, the caller verifies it
  // over this token's signing input, so an entry kept for another token
  // under the same `jti` does not verify.
  if (keys.jti === undefined || keys.jti.length === 0) return undefined;
  const legacy = parseEntry(
    await fastify.redis.get(REDIS_KEYS.PQC_SIGNATURE(keys.jti))
  );
  return legacy === undefined ? undefined : signatureOf(legacy);
}

/**
 * The signature the reference endpoint serves for `digest` on `realmId`'s
 * issuer: one kept under the digest by that realm, whose token has not
 * expired at `nowSeconds`. `undefined` otherwise, so another realm's token,
 * an expired one and an unknown digest answer alike.
 *
 * A store that cannot be read rejects.
 */
export async function readPublishedPqcSignature(
  fastify: FastifyInstance,
  realmId: string,
  digest: string,
  nowSeconds: number
): Promise<PublishedPqcSignature | undefined> {
  const entry = parseEntry(
    await fastify.redis.get(REDIS_KEYS.PQC_SIGNATURE(digest))
  );
  if (entry === undefined) return undefined;
  if (entry.realmId !== realmId) return undefined;
  if (
    typeof entry.exp !== 'number' ||
    !Number.isFinite(entry.exp) ||
    entry.exp <= nowSeconds
  ) {
    return undefined;
  }
  return { ...signatureOf(entry), realmId, exp: entry.exp };
}

/** An entry as the store holds it: the signature, and since #1232 its realm and `exp`. */
interface StoreEntry extends StoredPqcSignature {
  readonly realmId?: unknown;
  readonly exp?: unknown;
}

/** The signature of an entry, without the members only the reference endpoint reads. */
function signatureOf(entry: StoreEntry): StoredPqcSignature {
  return {
    pqcSignature: entry.pqcSignature,
    pqcAlg: entry.pqcAlg,
    ...(entry.pqcHbsSignature === undefined || entry.pqcHbsAlg === undefined
      ? {}
      : { pqcHbsSignature: entry.pqcHbsSignature, pqcHbsAlg: entry.pqcHbsAlg }),
  };
}

/** A stored entry, or `undefined` for none or one that does not parse. */
function parseEntry(raw: string | null): StoreEntry | undefined {
  if (!raw) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return undefined;
  }
  if (
    typeof parsed === 'object' &&
    parsed !== null &&
    'pqcSignature' in parsed &&
    typeof (parsed as StoredPqcSignature).pqcSignature === 'string' &&
    'pqcAlg' in parsed &&
    typeof (parsed as StoredPqcSignature).pqcAlg === 'string'
  ) {
    // The hash-based signature (#1248): both members or neither. An entry
    // with one of them, or one that is not a string, is none: the own check
    // then refuses the token, and the other readers serve nothing.
    const { pqcHbsSignature, pqcHbsAlg } = parsed as StoredPqcSignature;
    const neither = pqcHbsSignature === undefined && pqcHbsAlg === undefined;
    const both =
      typeof pqcHbsSignature === 'string' && typeof pqcHbsAlg === 'string';
    return neither || both ? (parsed as StoreEntry) : undefined;
  }
  return undefined;
}
