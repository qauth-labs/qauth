import {
  importPublicMlDsaJwk,
  importPublicSigningJwk,
  isMlDsaAlgorithm,
  type JwsAlgorithm,
  verifyMlDsaJwsWithHeader,
  verifyWithHeader,
} from '@qauth-labs/core-crypto';
import type { FastifyInstance } from 'fastify';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import { z } from 'zod';

import { env } from '../../config/env';
import { isLapsedSessionEnd } from './search';
import { isJtiRevoked } from './token-revocation';

/**
 * THE TOKEN INSPECTOR (#607, ADR-020 §5 criterion 3).
 *
 * A pasted JWT is read for an admin, or for the developer whose client it was
 * issued to: which realm key signed it and that key's state, its expiry, its
 * `jti`, `sid`, scopes and audience, and whether it, its session or its key
 * has been revoked. The admin API's `tokens.inspect` and the developer API's
 * `developer.tokens.inspect` answer it; the token inspector of the admin
 * console and of the developer portal show it.
 *
 * An inspector that answers carelessly is a decoding oracle: a way to learn
 * whether a token someone found is real, and what it holds. So:
 *
 * - **Only this realm's tokens are read.** The signature must verify with one
 *   of the realm's own public keys, and the `iss` must be the realm's issuer.
 *   Anything else, a token of another realm or issuer, a forgery or a string
 *   that is no JWT at all, is one answer, `null` here: "not issued by this
 *   realm", and nothing of what it claims.
 * - **Every key the realm holds is tried, whatever its state** (`next`,
 *   `active`, `retired` past its window, `compromised`): a token whose key was
 *   retired, in a rotation or in an emergency, is still the realm's, and the
 *   inspector says the key is retired, and whether the realm still verifies
 *   tokens with it. That is a report, never an acceptance: no route takes a
 *   token because the inspector read it.
 * - **An expired token is read too**, after its signature verified: it is
 *   checked at an instant inside its own validity, and its expiry is reported.
 * - **A hybrid token is read by its classical signature**, which no one but
 *   the realm makes; its post-quantum half, stored apart, is the token
 *   endpoints' and resource servers' to check, not a report's.
 * - **The token is never logged, stored or echoed.** It is read here and
 *   dropped; the answer holds its claims, never the token or its signature.
 *   Nothing here logs: a failure to verify is an answer, not an error.
 *
 * Who may read which token is the caller's concern (the routes): an admin any
 * token of the realm, a developer only one their own client was issued.
 */

/** The longest token the inspector reads, in characters. */
export const MAX_INSPECTED_TOKEN_LENGTH = 16_384;

/**
 * The purpose whose keys sign a token of `alg`, as the JWT plugin verifies it:
 * `token_signing`, or for a plain ML-DSA token (#1241) `ml_dsa_token_signing`,
 * never the ML-DSA key of a hybrid pair.
 */
function purposeOfAlgorithm(
  alg: string
): 'token_signing' | 'ml_dsa_token_signing' {
  return isMlDsaAlgorithm(alg) ? 'ml_dsa_token_signing' : 'token_signing';
}

/** The classical algorithms a realm's token keys sign with. */
const CLASSICAL_ALGORITHMS: ReadonlySet<string> = new Set([
  'EdDSA',
  'ES384',
  'ES256',
  'RS256',
]);

/**
 * How many keys a token that names no `kid` is tried against: the realm's
 * keys of its algorithm, a handful at most. A bound, so a crafted token cannot
 * make one call verify against every key a long-lived realm ever held.
 */
const MAX_KIDLESS_CANDIDATES = 8;

/** A compact JWS: three base64url parts, the signature not empty. */
const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+$/;

/** The kinds of token the realm signs, as the inspector tells them apart. */
export const INSPECTED_TOKEN_TYPES = [
  'access_token',
  'id_token',
  'logout_token',
  'id_jag',
  'unknown',
] as const;
export type InspectedTokenType = (typeof INSPECTED_TOKEN_TYPES)[number];

/** The states of a realm key (`realm_public_keys.status`). */
export const INSPECTED_KEY_STATES = [
  'next',
  'active',
  'retired',
  'compromised',
] as const;
export type InspectedKeyState = (typeof INSPECTED_KEY_STATES)[number];

/** What the inspector reads of a token of the realm. */
export interface TokenInspection {
  readonly tokenType: InspectedTokenType;
  /** The realm key whose signature verified. */
  readonly key: {
    readonly kid: string;
    readonly algorithm: string;
    readonly purpose: string;
    readonly state: InspectedKeyState;
  };
  readonly subject: string | null;
  /** The client it was issued to: `client_id`, else an ID or logout token's `azp` or only audience. */
  readonly clientId: string | null;
  readonly audience: readonly string[];
  readonly scopes: readonly string[];
  readonly jti: string | null;
  readonly sid: string | null;
  /** An Authority Tree token's `tree_id` (ADR-014); the tree's beta (#723) shows its position. */
  readonly treeId: string | null;
  /** Epoch seconds, as the token carries them. */
  readonly issuedAt: number | null;
  readonly expiresAt: number | null;
  readonly expired: boolean;
  readonly revocation: {
    /**
     * Whether the token's `jti` is on the revocation denylist; `null` for a
     * token nothing revokes by itself: one that is not an access token, or
     * carries no `jti`.
     */
    readonly token: boolean | null;
    /**
     * Whether the session its `sid` names was revoked: someone ended it (a
     * sign-out, an admin, a reset). A session that ran out is not revoked.
     * `null` when it names none, or the realm holds no session by that id.
     */
    readonly session: boolean | null;
    /**
     * Whether the key that signed it is out of the realm's verification set
     * (`verificationKeysOf`): compromised, retired past its window, or a
     * `next` key that verifies nothing yet. A key retired in a routine
     * rotation still verifies until its window ends.
     */
    readonly key: boolean;
  };
}

/** A UUID: the form of a session id (`sessions.id`). */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Repositories = FastifyInstance['repositories'];

/** The repositories' transaction parameter: the admin API passes its own. */
type Tx = Parameters<Repositories['sessions']['findById']>[2];
type RealmPublicKey = Awaited<
  ReturnType<Repositories['realmPublicKeys']['listByRealm']>
>[number];

/** `value` when it is a non-empty string, else `null`. */
function stringClaim(value: unknown): string | null {
  return typeof value === 'string' && value.length > 0 ? value : null;
}

/** `value` when it is a finite number, else `null`. */
function numericClaim(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

/** The token's `aud`, as a list. */
function audienceOf(claims: Record<string, unknown>): string[] {
  const aud = claims['aud'];
  if (typeof aud === 'string') return aud.length > 0 ? [aud] : [];
  if (Array.isArray(aud))
    return aud.filter((value): value is string => typeof value === 'string');
  return [];
}

/** The token's `scope`, split on spaces (RFC 9068 §2.2.3), or its `scp` list. */
function scopesOf(claims: Record<string, unknown>): string[] {
  const scope = claims['scope'];
  if (typeof scope === 'string')
    return scope.split(' ').filter((value) => value.length > 0);
  const scp = claims['scp'];
  if (Array.isArray(scp))
    return scp.filter((value): value is string => typeof value === 'string');
  return [];
}

/** Which kind of the realm's tokens this is, by its signed `typ` and its claims. */
function tokenTypeOf(
  header: Record<string, unknown>,
  claims: Record<string, unknown>
): InspectedTokenType {
  const typ =
    typeof header['typ'] === 'string' ? header['typ'].toLowerCase() : undefined;
  if (typ === 'at+jwt' || typ === 'application/at+jwt') return 'access_token';
  if (typ === 'logout+jwt' || typ === 'application/logout+jwt')
    return 'logout_token';
  if (typ === 'oauth-id-jag+jwt') return 'id_jag';
  // An ID token is a `JWT` (OpenID Connect Core 1.0 §2) issued to a client as
  // its audience, with no scope of an access token.
  if ((typ === undefined || typ === 'jwt') && claims['scope'] === undefined) {
    if (claims['client_id'] === undefined && audienceOf(claims).length > 0)
      return 'id_token';
  }
  return 'unknown';
}

/** The client the token was issued to. */
function clientIdOf(
  type: InspectedTokenType,
  claims: Record<string, unknown>
): string | null {
  const clientId = stringClaim(claims['client_id']);
  if (clientId !== null) return clientId;
  if (type === 'id_token' || type === 'logout_token') {
    const azp = stringClaim(claims['azp']);
    if (azp !== null) return azp;
    const audience = audienceOf(claims);
    const [only] = audience;
    return only !== undefined && audience.length === 1 ? only : null;
  }
  return null;
}

/**
 * An instant inside the token's own validity, as its unverified claims state
 * it: now, moved back before `exp` or on to `nbf`. Verifying at it checks the
 * signature of an expired token without refusing it as expired; the claims it
 * is read from are only trusted once that signature verified.
 */
function instantInside(claims: Record<string, unknown>, nowMs: number): Date {
  let at = nowMs;
  const exp = numericClaim(claims['exp']);
  const nbf = numericClaim(claims['nbf']);
  if (exp !== null && at >= exp * 1000) at = exp * 1000 - 1000;
  if (nbf !== null && at < nbf * 1000) at = nbf * 1000;
  return new Date(at);
}

/** Whether `key`'s signature over `token` verifies, at `at`. */
async function signatureVerifies(
  token: string,
  key: RealmPublicKey,
  alg: string,
  at: Date
): Promise<boolean> {
  try {
    if (isMlDsaAlgorithm(alg)) {
      const enabled = env.enabledSignatureAlgorithms;
      if (!enabled.includes(alg)) return false;
      const publicKey = importPublicMlDsaJwk(key.publicJwk, alg, {
        enabledSignatureAlgorithms: enabled,
      });
      await verifyMlDsaJwsWithHeader(token, publicKey, {
        enabledSignatureAlgorithms: enabled,
        currentDate: at,
      });
      return true;
    }
    const publicKey = await importPublicSigningJwk(
      key.publicJwk,
      alg as JwsAlgorithm
    );
    await verifyWithHeader(token, publicKey, {
      algorithms: [alg as JwsAlgorithm],
      currentDate: at,
    });
    return true;
  } catch {
    // A signature that does not verify (CryptoVerificationError), a key that
    // does not import: either way this key did not sign the token.
    return false;
  }
}

/**
 * Whether the realm verifies tokens with `key` at `at`: the rule of the
 * signer's verification set (`verificationKeysOf`, #492), an `active` key, or
 * a `retired` one until its set `unpublishAt`, each once published.
 */
function verifiesAt(key: RealmPublicKey, at: number): boolean {
  if (key.status !== 'active' && key.status !== 'retired') return false;
  if (key.publishAt > at) return false;
  if (key.unpublishAt === null) return key.status === 'active';
  return at < key.unpublishAt;
}

/** A UUID claim, or `null` for an absent one or one of another shape. */
function uuidClaim(value: unknown): string | null {
  return typeof value === 'string' && UUID.test(value) ? value : null;
}

/**
 * Read `token` for the realm `realm`, or `null` when the realm did not issue
 * it: a string that is no compact JWS, a signature none of the realm's keys
 * makes, or an `iss` other than the realm's.
 *
 * `admit`, when given, is asked about the token's client once the signature
 * and the issuer passed: `false` answers `null` too, before the denylist or
 * the session is read, so a token the caller may not see costs no more and
 * fails no differently than a forgery (the developer API's ownership check).
 *
 * Reads the realm's public keys, the denylist and, for a token with a `sid`,
 * the session's row (`tx` for the admin API's transaction).
 */
export async function inspectRealmToken(
  fastify: FastifyInstance,
  realm: { readonly id: string; readonly issuer: string | null },
  token: string,
  options: {
    readonly tx?: Tx;
    readonly admit?: (clientId: string | null) => Promise<boolean>;
  } = {}
): Promise<TokenInspection | null> {
  const { tx, admit } = options;
  if (token.length > MAX_INSPECTED_TOKEN_LENGTH || !COMPACT_JWS.test(token))
    return null;

  let header: Record<string, unknown>;
  let unverified: Record<string, unknown>;
  try {
    header = decodeProtectedHeader(token) as Record<string, unknown>;
    unverified = decodeJwt(token) as Record<string, unknown>;
  } catch {
    return null;
  }
  const alg = header['alg'];
  if (
    typeof alg !== 'string' ||
    !(CLASSICAL_ALGORITHMS.has(alg) || isMlDsaAlgorithm(alg))
  ) {
    return null;
  }
  const kid = header['kid'];
  if (kid !== undefined && typeof kid !== 'string') return null;

  const purpose = purposeOfAlgorithm(alg);
  const keys = (
    await fastify.repositories.realmPublicKeys.listByRealm(realm.id, tx)
  ).filter((key) => key.purpose === purpose && key.algorithm === alg);
  const candidates =
    kid !== undefined
      ? keys.filter((key) => key.kid === kid)
      : keys.slice(0, MAX_KIDLESS_CANDIDATES);

  const at = instantInside(unverified, Date.now());
  let signingKey: RealmPublicKey | undefined;
  for (const key of candidates) {
    if (await signatureVerifies(token, key, alg, at)) {
      signingKey = key;
      break;
    }
  }
  if (signingKey === undefined) return null;

  // The signature verified: the claims are the realm's. Its issuer must be the
  // realm's too (RFC 9700 §4.4 mix-up defence): a key shared with another
  // issuer would not make another issuer's token this realm's.
  // A realm with no issuer issues nothing (`realmIssuer`).
  const claims = unverified;
  if (realm.issuer === null || claims['iss'] !== realm.issuer) return null;

  const tokenType = tokenTypeOf(header, claims);
  const clientId = clientIdOf(tokenType, claims);
  if (admit !== undefined && !(await admit(clientId))) return null;
  const jti = stringClaim(claims['jti']);
  const sid = stringClaim(claims['sid']);
  const expiresAt = numericClaim(claims['exp']);
  const state = signingKey.status as InspectedKeyState;

  const tokenRevoked =
    tokenType === 'access_token' && jti !== null
      ? await isJtiRevoked(fastify, jti)
      : null;
  let sessionRevoked: boolean | null = null;
  if (sid !== null && UUID.test(sid)) {
    const session = await fastify.repositories.sessions.findById(
      realm.id,
      sid,
      tx
    );
    if (session !== undefined) {
      sessionRevoked =
        session.revokedAt !== null &&
        !isLapsedSessionEnd(session.revokedReason);
    }
  }

  return {
    tokenType,
    key: {
      kid: signingKey.kid,
      algorithm: signingKey.algorithm,
      purpose: signingKey.purpose,
      state,
    },
    subject: stringClaim(claims['sub']),
    clientId,
    audience: audienceOf(claims),
    scopes: scopesOf(claims),
    jti,
    sid,
    treeId: uuidClaim(claims['tree_id']),
    issuedAt: numericClaim(claims['iat']),
    expiresAt,
    expired: expiresAt !== null && expiresAt * 1000 <= Date.now(),
    revocation: {
      token: tokenRevoked,
      session: sessionRevoked,
      key: !verifiesAt(signingKey, Date.now()),
    },
  };
}

/** The request body of both inspection operations. */
export const inspectTokenRequestSchema = z
  .strictObject({
    token: z.string().min(1).max(MAX_INSPECTED_TOKEN_LENGTH).meta({
      description:
        'The JWT to inspect, as it was issued. It is read and dropped: never logged, stored or answered.',
    }),
  })
  .meta({ id: 'InspectTokenRequest' });

const epochSeconds = (description: string) =>
  z.iso.datetime().nullable().meta({ description });

/** A token of the realm, as both inspection operations answer it. */
export const tokenInspectionSchema = z
  .object({
    issuedByRealm: z.literal(true),
    tokenType: z.string().meta({
      description:
        'access_token, id_token or logout_token, from the token’s signed `typ` and claims; unknown for any other token the realm’s keys signed. The set may grow.',
      'x-extensible-enum': [...INSPECTED_TOKEN_TYPES],
    }),
    key: z
      .object({
        kid: z.string(),
        algorithm: z.string(),
        purpose: z.string().meta({
          description:
            'token_signing, or ml_dsa_token_signing for a plain ML-DSA token.',
        }),
        state: z.string().meta({
          description:
            'The key’s state: active, retired (rotated out: it verifies until its window ends), compromised (retired in an emergency: it verifies nothing any more) or next (published ahead: it verifies nothing yet).',
          'x-extensible-enum': [...INSPECTED_KEY_STATES],
        }),
      })
      .meta({ description: 'The realm key whose signature verified.' }),
    subject: z.string().nullable(),
    client_id: z.string().nullable().meta({
      description:
        'The client it was issued to: its client_id claim, or an ID or logout token’s azp or only audience.',
    }),
    audience: z.array(z.string()),
    scopes: z.array(z.string()),
    jti: z.string().nullable(),
    sid: z.string().nullable(),
    treeId: z.uuid().nullable().meta({
      description:
        'The Authority Tree id (`tree_id`) of an agent’s token; null for any other token.',
    }),
    issuedAt: epochSeconds('When it was issued (`iat`).'),
    expiresAt: epochSeconds('When it expires (`exp`).'),
    expired: z.boolean(),
    revocation: z.object({
      token: z.boolean().nullable().meta({
        description:
          'Whether the token was revoked (its jti is on the denylist); null for a token nothing revokes by itself: not an access token, or no jti.',
      }),
      session: z.boolean().nullable().meta({
        description:
          'Whether the session its sid names was revoked: someone ended it (a sign-out, an admin, a reset). A session that ran out is not revoked. Null when it names none, or the realm holds no session by that id.',
      }),
      key: z.boolean().meta({
        description:
          'Whether the realm no longer verifies tokens with the key that signed it: compromised, retired past its window, or next. A key retired in a routine rotation still verifies until its window ends.',
      }),
    }),
  })
  .meta({ id: 'TokenInspection' });

/** What both inspection operations answer for a token of the realm. */
export type TokenInspectionBody = z.infer<typeof tokenInspectionSchema>;

/** `seconds` since the epoch, as an RFC 3339 instant; `null` for none. */
function instant(seconds: number | null): string | null {
  if (seconds === null) return null;
  const at = new Date(seconds * 1000);
  return Number.isNaN(at.getTime()) ? null : at.toISOString();
}

/** The answer's body for an inspection. */
export function tokenInspectionBody(
  inspection: TokenInspection
): TokenInspectionBody {
  return {
    issuedByRealm: true,
    tokenType: inspection.tokenType,
    key: { ...inspection.key },
    subject: inspection.subject,
    client_id: inspection.clientId,
    audience: [...inspection.audience],
    scopes: [...inspection.scopes],
    jti: inspection.jti,
    sid: inspection.sid,
    treeId: inspection.treeId,
    issuedAt: instant(inspection.issuedAt),
    expiresAt: instant(inspection.expiresAt),
    expired: inspection.expired,
    revocation: { ...inspection.revocation },
  };
}
