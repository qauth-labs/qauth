import {
  calculateJwkThumbprint,
  compactVerify,
  errors as joseErrors,
  importJWK,
  type JWK,
} from 'jose';

import {
  DEFAULT_DPOP_ALGORITHMS,
  type DpopAlgorithm,
  isDpopAlgorithm,
  keyFitsAlgorithm,
} from './algorithms';
import {
  COMPACT_JWS,
  hasPrivateMember,
  isObject,
  publicKeyMembers,
  sameText,
} from './jws-key';
import {
  DEFAULT_DPOP_IAT_WINDOW_SECONDS,
  dpopAccessTokenHash,
  MAX_DPOP_JTI_LENGTH,
} from './verifier';

/**
 * THE SPAWN ASSERTION (ADR-014 §4(b), #1694): what an agent signs, with the key
 * its own token is bound to, to start another agent under a key of that one's
 * own. Without it a token bound to one key is never exchanged to another key, so
 * a copy of it starts nothing.
 *
 * A format of QAuth's own. It is no RFC 7523 assertion, and no presenter rebind
 * of an actor draft.
 */

/** The `typ` of a spawn assertion, compared exactly (rfc8725@rfc8725 §3.11). */
export const SPAWN_ASSERTION_TYP = 'spawn-assertion+jwt';

/** What names a spawn assertion where a token type is asked for. Nothing sends it yet. */
export const TOKEN_TYPE_SPAWN_ASSERTION =
  'https://schemas.qauth.dev/token-type/spawn-assertion/v1-rc.0';

/** The longest spawn assertion the verifier reads, in characters. */
export const MAX_SPAWN_ASSERTION_LENGTH = 8192;

/** The longest a spawn assertion may live, `exp - iat`, in seconds. */
export const MAX_SPAWN_ASSERTION_LIFETIME_SECONDS = 60;

/**
 * How far the signer's clock may be from the server's, in seconds, in either
 * direction: as far as that of a DPoP proof, which the same program signs for the
 * same request.
 */
const CLOCK_TOLERANCE_SECONDS = DEFAULT_DPOP_IAT_WINDOW_SECONDS;

/**
 * How long the `jti` of a used assertion is remembered, in seconds. An assertion
 * is taken until its `exp` and the tolerance are over, and its `iat` may be one
 * tolerance ahead of the clock that took it. One tolerance more is for what lies
 * between the check and the `jti`, and for a node whose clock runs behind.
 */
export const SPAWN_ASSERTION_REPLAY_SECONDS =
  MAX_SPAWN_ASSERTION_LIFETIME_SECONDS + 3 * CLOCK_TOLERANCE_SECONDS;

/**
 * Why a spawn assertion was refused, for the server's log and events alone:
 * an answer that told the caller would help tune a forged one.
 *
 * - `malformed`: not one compact JWS, too long, a header or payload that is no
 *   JSON object, or a `crit` or `b64` header.
 * - `typ`, `alg`: the header names another type, or an algorithm that a DPoP
 *   proof may not use here.
 * - `private-key`: the `jwk` header has private members, or is symmetric.
 * - `jwk`: it is no public key that `alg` verifies with.
 * - `key-mismatch`: it is not the key the subject token is bound to.
 * - `claims-not-allowed`: a claim that is none of a spawn assertion's.
 * - `iss`, `sub`, `aud`: not the client of the subject token, not the client that
 *   authenticated, and not the realm's issuer alone.
 * - `lifetime`: `iat` or `exp` is missing, over, or further apart than a minute.
 * - `jti`: missing, or not 1 to 256 printable ASCII characters.
 * - `ath`: not the hash of the subject token.
 * - `cnf`: not the key of the request's DPoP proof.
 * - `scope`, `target`: `scope` is missing, or it, `resource` or `audience` is
 *   malformed.
 * - `signature`: it does not verify under the `jwk`.
 */
export type SpawnAssertionRejectionReason =
  | 'malformed'
  | 'typ'
  | 'alg'
  | 'private-key'
  | 'jwk'
  | 'key-mismatch'
  | 'claims-not-allowed'
  | 'iss'
  | 'sub'
  | 'aud'
  | 'lifetime'
  | 'jti'
  | 'ath'
  | 'cnf'
  | 'scope'
  | 'target'
  | 'signature';

/** A refused spawn assertion. The message names no value of the request. */
export class SpawnAssertionError extends Error {
  readonly reason: SpawnAssertionRejectionReason;

  constructor(
    reason: SpawnAssertionRejectionReason,
    options?: { cause?: unknown }
  ) {
    super('The spawn assertion was refused', options);
    this.name = 'SpawnAssertionError';
    this.reason = reason;
  }
}

/** The claims of a spawn assertion, all it may have. */
export interface SpawnAssertionClaims {
  /** The `client_id` of the parent: the client of the subject token. */
  readonly iss: string;
  /** The `client_id` of the child. */
  readonly sub: string;
  readonly aud: string | readonly string[];
  readonly iat: number;
  readonly exp: number;
  readonly jti: string;
  /** The hash of the subject token, as a DPoP proof's `ath`. */
  readonly ath: string;
  /** The thumbprint of the child's key. */
  readonly cnf: { readonly jkt: string };
  /** The most the child may have of the parent's scopes. Empty is none. */
  readonly scope: string;
  /** The most the child's token may be for; the subject token's `aud` when neither is there. */
  readonly resource?: string | readonly string[];
  readonly audience?: string | readonly string[];
  /**
   * What the child is to do, and where (rfc9396@rfc9396 §2), as the parent wrote it.
   * Nothing here has read it: the caller knows the types it takes.
   */
  readonly authorization_details?: unknown;
}

/** What a spawn assertion must match: the exchange it came with. */
export interface SpawnAssertionCheck {
  readonly assertion: string;
  /** The issuer identifier of the realm: the sole audience. */
  readonly issuer: string;
  /** The subject token: its client, the key it is bound to, and the token itself. */
  readonly parent: {
    readonly clientId: string | undefined;
    readonly thumbprint: string;
    readonly accessToken: string;
  };
  /** The client that authenticated, and the key its DPoP proof is under. */
  readonly child: {
    readonly clientId: string;
    readonly thumbprint: string;
  };
}

/** Options of {@link verifySpawnAssertion}. */
export interface SpawnAssertionOptions {
  /** The algorithms a DPoP proof may use here. Default {@link DEFAULT_DPOP_ALGORITHMS}. */
  readonly algorithms?: readonly DpopAlgorithm[];
  /** The clock, in epoch milliseconds. Default `Date.now`. */
  readonly now?: () => number;
}

/** A spawn assertion that passed every check but its first use, which the caller holds it to. */
export interface VerifiedSpawnAssertion {
  /** The thumbprint of the parent's key, which signed it. With the `jti` it names the assertion. */
  readonly thumbprint: string;
  readonly claims: SpawnAssertionClaims;
  /** `claims.scope`, each scope once. */
  readonly scopes: readonly string[];
  /** `claims.resource` and `claims.audience`, each value once; empty when it names neither. */
  readonly targets: readonly string[];
}

/**
 * The claims an assertion may have. Any other is refused rather than ignored: a
 * parent that bounds its child by a claim this server does not read would take the
 * child for narrower than it is.
 */
const CLAIMS: ReadonlySet<string> = new Set([
  'iss',
  'sub',
  'aud',
  'iat',
  'exp',
  'jti',
  'ath',
  'cnf',
  'scope',
  'resource',
  'audience',
  'authorization_details',
] satisfies (keyof SpawnAssertionClaims)[]);

/** Printable ASCII: what a `jti`, a resource and a `client_id` are written in. */
const PRINTABLE = /^[\x20-\x7e]+$/;

/** A `scope` (rfc6749@rfc6749 §3.3): scopes with one space between them. Empty is no scope. */
const SCOPE = /^(?:[\x21\x23-\x5b\x5d-\x7e]+(?: [\x21\x23-\x5b\x5d-\x7e]+)*)?$/;

/** The longest `resource` or `audience` of a token request. */
const MAX_TARGET_LENGTH = 2048;

function refuse(reason: SpawnAssertionRejectionReason, cause?: unknown): never {
  throw new SpawnAssertionError(
    reason,
    cause === undefined ? undefined : { cause }
  );
}

/** One part of a compact JWS as the JSON object it holds. */
function jsonObject(part: string | undefined): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(
        Buffer.from(part ?? '', 'base64url')
      )
    );
  } catch {
    // No cause: a JSON.parse message quotes the text.
    refuse('malformed');
  }
  return isObject(value) ? value : refuse('malformed');
}

/** The key of the header and the algorithm it signs with, once both are ones a proof may use. */
function headerKey(
  header: Record<string, unknown>,
  algorithms: readonly DpopAlgorithm[]
): { alg: DpopAlgorithm; jwk: JWK } {
  // No extension is understood here, and no unencoded payload (RFC 7797).
  if ('crit' in header || 'b64' in header) refuse('malformed');
  if (header['typ'] !== SPAWN_ASSERTION_TYP) refuse('typ');
  const { alg, jwk } = header;
  if (!isDpopAlgorithm(alg) || !algorithms.includes(alg)) refuse('alg');
  if (!isObject(jwk)) refuse('jwk');
  if (hasPrivateMember(jwk)) refuse('private-key');
  const members = keyFitsAlgorithm(alg, jwk)
    ? publicKeyMembers(jwk)
    : undefined;
  return { alg, jwk: members ?? refuse('jwk') };
}

/** `iat` and `exp`, when the assertion is live now and lives no longer than a minute. */
function lifetime(
  { iat, exp }: Record<string, unknown>,
  now: number
): { iat: number; exp: number } {
  if (
    typeof iat !== 'number' ||
    typeof exp !== 'number' ||
    !(exp > iat) ||
    !(exp - iat <= MAX_SPAWN_ASSERTION_LIFETIME_SECONDS) ||
    !(iat <= now + CLOCK_TOLERANCE_SECONDS) ||
    !(exp > now - CLOCK_TOLERANCE_SECONDS)
  )
    refuse('lifetime');
  return { iat, exp };
}

/** A `resource` or an `audience`: one value, or a list with at least one. */
function targetsOf(value: unknown): readonly string[] {
  if (value === undefined) return [];
  const values: unknown[] = Array.isArray(value) ? value : [value];
  const valid = values.every(
    (target): target is string =>
      typeof target === 'string' &&
      target.length <= MAX_TARGET_LENGTH &&
      PRINTABLE.test(target)
  );
  return valid && values.length > 0 ? values : refuse('target');
}

/** The claims, held to the exchange. Nothing here says who wrote them: the signature does. */
function claimsOf(
  payload: Record<string, unknown>,
  { issuer, parent, child }: SpawnAssertionCheck,
  now: number
): Omit<VerifiedSpawnAssertion, 'thumbprint'> {
  if (Object.keys(payload).some((name) => !CLAIMS.has(name)))
    refuse('claims-not-allowed');
  const { iss, sub, aud, jti, ath, cnf, scope, resource, audience } = payload;
  const { authorization_details } = payload;
  if (typeof iss !== 'string' || iss !== parent.clientId) refuse('iss');
  if (sub !== child.clientId) refuse('sub');
  const audiences = [aud].flat();
  if (audiences.length !== 1 || audiences[0] !== issuer) refuse('aud');
  const { iat, exp } = lifetime(payload, now);
  if (
    typeof jti !== 'string' ||
    jti.length > MAX_DPOP_JTI_LENGTH ||
    !PRINTABLE.test(jti)
  )
    refuse('jti');
  if (
    typeof ath !== 'string' ||
    !sameText(ath, dpopAccessTokenHash(parent.accessToken))
  )
    refuse('ath');
  if (
    !isObject(cnf) ||
    Object.keys(cnf).length !== 1 ||
    cnf['jkt'] !== child.thumbprint
  )
    refuse('cnf');
  if (typeof scope !== 'string' || !SCOPE.test(scope)) refuse('scope');
  const targets = [...targetsOf(resource), ...targetsOf(audience)];
  return {
    claims: {
      iss,
      sub: child.clientId,
      aud: aud as string | string[],
      iat,
      exp,
      jti,
      ath,
      cnf: { jkt: child.thumbprint },
      scope,
      ...(resource === undefined
        ? {}
        : { resource: resource as string | string[] }),
      ...(audience === undefined
        ? {}
        : { audience: audience as string | string[] }),
      ...(authorization_details === undefined ? {} : { authorization_details }),
    },
    scopes: [...new Set(scope.split(' ').filter((one) => one !== ''))],
    targets: [...new Set(targets)],
  };
}

/**
 * Check a spawn assertion against the exchange it came with. The cheap checks come
 * first and the signature last, so a forged one costs no more than a hash.
 *
 * It does not say whether the assertion was used before. The caller spends its
 * `jti`, under the returned thumbprint and for {@link SPAWN_ASSERTION_REPLAY_SECONDS},
 * once nothing else refuses the request. Nor does it say whether the parent may
 * start such a child, whether the scopes and targets are the parent's own, or
 * whether the `authorization_details` are any the server takes.
 *
 * @throws {SpawnAssertionError} for the first check that fails
 */
export async function verifySpawnAssertion(
  check: SpawnAssertionCheck,
  {
    algorithms = DEFAULT_DPOP_ALGORITHMS,
    now = Date.now,
  }: SpawnAssertionOptions = {}
): Promise<VerifiedSpawnAssertion> {
  const { assertion, parent } = check;
  if (
    assertion.length > MAX_SPAWN_ASSERTION_LENGTH ||
    !COMPACT_JWS.test(assertion)
  )
    refuse('malformed');
  const [header, payload] = assertion.split('.');
  const { alg, jwk } = headerKey(jsonObject(header), algorithms);
  const thumbprint = await calculateJwkThumbprint(jwk, 'sha256');
  if (!sameText(thumbprint, parent.thumbprint)) refuse('key-mismatch');
  const verified = claimsOf(jsonObject(payload), check, now() / 1000);

  try {
    await compactVerify(assertion, await importJWK(jwk, alg), {
      algorithms: [alg],
    });
  } catch (error) {
    if (error instanceof joseErrors.JWSSignatureVerificationFailed)
      refuse('signature', error);
    if (error instanceof joseErrors.JWSInvalid) refuse('malformed', error);
    // The key itself: a point off the curve, or an RSA key under 2048 bits.
    refuse('jwk', error);
  }
  return { thumbprint, ...verified };
}
