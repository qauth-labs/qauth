/**
 * The guard's DPoP proof verifier (RFC 9449 §4.3, #667).
 *
 * QAuth's server checks proofs with its own verifier (`libs/server/dpop`,
 * #479), which uses Node's crypto. This SDK depends on `jose` alone and runs
 * wherever Web Crypto does, so it has a verifier of its own, with the same
 * checks in the same order, and both pass the shared `dpop/proof` vectors.
 *
 * The guard calls it for every request that presents a token under the
 * `DPoP` scheme, after the token itself verified, with the token's `cnf.jkt`
 * as the key the proof must be signed with. It never logs, and never puts the
 * proof or the token in an error.
 */

import {
  base64url,
  calculateJwkThumbprint,
  compactVerify,
  decodeProtectedHeader,
  errors as joseErrors,
  importJWK,
  type JWK,
} from 'jose';

import type { DpopNonceSource } from './dpop-nonce.js';
import {
  type DpopReplayStore,
  MemoryDpopReplayStore,
} from './dpop-replay-store.js';
import {
  DpopProofError,
  type DpopRejectionReason,
  ResourceGuardConfigError,
} from './errors.js';

/** The `typ` of a DPoP proof (RFC 9449 §4.2). */
const DPOP_PROOF_TYP = 'dpop+jwt';

/**
 * The JWS algorithms a proof may be signed with: asymmetric signature
 * algorithms only (RFC 9449 §4.2, §4.3 step 5). `none` and the MAC algorithms
 * are not among them, and an allowlist must be a subset, so no configuration
 * accepts them.
 */
const DPOP_SIGNATURE_ALGORITHMS = [
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
  'Ed25519',
  'PS256',
  'PS384',
  'PS512',
  'RS256',
  'RS384',
  'RS512',
] as const;

type DpopAlgorithm = (typeof DPOP_SIGNATURE_ALGORITHMS)[number];

/**
 * The allowlist unless one is given, QAuth's server's default: every
 * algorithm above except RSASSA-PKCS1-v1_5 (`RS256`, `RS384`, `RS512`), which
 * a resource may still allow by naming it.
 */
export const DEFAULT_DPOP_ALGORITHMS: readonly string[] = Object.freeze([
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
  'Ed25519',
  'PS256',
  'PS384',
  'PS512',
]);

/** The key an algorithm verifies with: its JWK `kty` and, for EC and OKP, its `crv`. */
const KEY_TYPES: Readonly<
  Record<DpopAlgorithm, { kty: string; crv?: string }>
> = {
  ES256: { kty: 'EC', crv: 'P-256' },
  ES384: { kty: 'EC', crv: 'P-384' },
  ES512: { kty: 'EC', crv: 'P-521' },
  EdDSA: { kty: 'OKP', crv: 'Ed25519' },
  Ed25519: { kty: 'OKP', crv: 'Ed25519' },
  PS256: { kty: 'RSA' },
  PS384: { kty: 'RSA' },
  PS512: { kty: 'RSA' },
  RS256: { kty: 'RSA' },
  RS384: { kty: 'RSA' },
  RS512: { kty: 'RSA' },
};

/**
 * How far a proof's `iat` may be from the guard's clock, in seconds, either
 * way (RFC 9449 §11.1): QAuth's server's window.
 */
export const DPOP_IAT_WINDOW_SECONDS = 60;

/**
 * How long the replay store, or the nonce source, may take before the proof
 * is refused, in milliseconds.
 */
const STORE_TIMEOUT_MS = 250;

/** A nonce's syntax: `1*NQCHAR` (RFC 6749 Appendix A). */
const NONCE_SYNTAX = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

/**
 * What `call` answers, given up after {@link STORE_TIMEOUT_MS}. The call
 * itself is left to finish or fail on its own; a late failure is ignored.
 */
async function answerInTime<T>(call: () => T | Promise<T>): Promise<T> {
  const answer = Promise.resolve().then(call);
  answer.catch(() => undefined);
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new Error(
            'the DPoP replay store or nonce source did not answer in time'
          )
        ),
      STORE_TIMEOUT_MS
    );
  });
  try {
    return await Promise.race([answer, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * How long a proof is remembered. It passes while a clock is within the
 * window of its `iat`, edges included, and its `iat` is at most one window
 * ahead of this clock: here at most two windows from now, and on an instance
 * whose clock is up to one window behind, three. One second more keeps the
 * record past the last moment any of them accepts it.
 */
const REPLAY_TTL_MS = (3 * DPOP_IAT_WINDOW_SECONDS + 1) * 1000;

/** The longest `DPoP` header value read. A proof with a 4096-bit RSA key is under 3 KiB. */
const MAX_DPOP_PROOF_LENGTH = 8192;

/** The longest `jti` accepted (RFC 9449 §11.1: refuse large ones). */
const MAX_DPOP_JTI_LENGTH = 256;

/** The largest RSA modulus a proof key may have, in bits: anyone may send a proof. */
const MAX_RSA_MODULUS_BITS = 4096;

/** The longest RSA public exponent a proof key may have, in bytes. */
const MAX_RSA_EXPONENT_BYTES = 4;

/** Base64url with no padding (RFC 7515 §2). */
const BASE64URL = /^[A-Za-z0-9_-]+$/;

/** A compact JWS: three base64url parts, none empty. */
const COMPACT_JWS = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

/** JWK members only a private or a symmetric key has (RFC 7518 §6, RFC 8037 §2). */
const PRIVATE_KEY_MEMBERS = [
  'd',
  'p',
  'q',
  'dp',
  'dq',
  'qi',
  'oth',
  'k',
  'priv',
] as const;

/**
 * Claims of the other JWTs a DPoP key signs, which a proof never carries, so
 * the JWT types of the key family stay apart by claim set (ADR-014 §4).
 */
const CLAIMS_NOT_ALLOWED = ['sub', 'cnf', 'events'] as const;

/** A percent-encoded octet. */
const PERCENT_ENCODED = /%([0-9A-Fa-f]{2})/g;

/** RFC 3986 §2.3 unreserved characters, which never need percent-encoding. */
const UNRESERVED = /^[A-Za-z0-9\-._~]$/;

/** Options for {@link DpopProofVerifier}. */
export interface DpopProofVerifierOptions {
  /**
   * The algorithms a proof may be signed with: a non-empty subset of ES256,
   * ES384, ES512, EdDSA, Ed25519, PS256, PS384, PS512, RS256, RS384 and RS512.
   * Default: all of them but the three `RS` ones.
   */
  readonly algorithms?: readonly string[];
  /**
   * Where accepted proofs are recorded. Default: a
   * {@link MemoryDpopReplayStore} of this verifier's own, which covers one
   * process.
   */
  readonly replayStore?: DpopReplayStore;
  /**
   * Server-provided nonces (RFC 9449 §9). When set, every proof must carry a
   * nonce this source accepts, or it is refused with `use_dpop_nonce` and a
   * fresh nonce.
   */
  readonly nonces?: DpopNonceSource;
}

/** One request's proof and what it must match. */
export interface DpopProofCheck {
  /**
   * The request's `DPoP` header: a string, or the list of its values when the
   * HTTP library gives one per header line. Absent or empty means none.
   */
  readonly proof: string | readonly string[] | null | undefined;
  /** The request's method as received, such as `GET`. Compared with `htm` exactly. */
  readonly method: string;
  /**
   * The absolute URL the request was sent to: the resource server's own
   * origin, from its configuration, and the request's path. Never the
   * request's `Host` header. Query and fragment are ignored. A path with a dot
   * segment or a backslash is refused (`htu`): a router does not serve it at
   * the path it normalizes to.
   */
  readonly url: string;
  /** The access token presented with the proof: `ath` must be its hash (§4.3 step 12). */
  readonly accessToken?: string;
  /**
   * The thumbprint the access token is bound to (`cnf.jkt`): the proof's key
   * must have it. Required with `accessToken`: anyone who holds the token can
   * compute `ath`, so the key is what binds the proof to the token.
   */
  readonly expectedThumbprint?: string;
}

/** A proof that passed every check. */
export interface VerifiedDpopProof {
  /** The RFC 7638 SHA-256 thumbprint of the proof's key, base64url. */
  readonly thumbprint: string;
  /** The proof's `alg`. */
  readonly algorithm: string;
  readonly jti: string;
  /** The proof's `iat`, in seconds. */
  readonly issuedAt: number;
}

function isDpopAlgorithm(value: unknown): value is DpopAlgorithm {
  return (
    typeof value === 'string' &&
    (DPOP_SIGNATURE_ALGORITHMS as readonly string[]).includes(value)
  );
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function refuse(reason: DpopRejectionReason): never {
  throw new DpopProofError(reason);
}

/** Whether two strings are equal, in time that depends on their length alone. */
function sameText(a: string, b: string): boolean {
  const left = new TextEncoder().encode(a);
  const right = new TextEncoder().encode(b);
  if (left.length !== right.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= (left[index] as number) ^ (right[index] as number);
  }
  return difference === 0;
}

/** The base64url SHA-256 of `text`'s UTF-8 bytes. */
async function sha256(text: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(text)
  );
  return base64url.encode(new Uint8Array(digest));
}

/** A base64url value in its one canonical form, decoded: no padding, no stray bits. */
function canonicalBytes(value: unknown): Uint8Array | undefined {
  if (typeof value !== 'string' || !BASE64URL.test(value)) {
    return undefined;
  }
  try {
    const bytes = base64url.decode(value);
    return base64url.encode(bytes) === value ? bytes : undefined;
  } catch {
    return undefined;
  }
}

/** Whether a JWK's `kty` and `crv` are the ones `alg` verifies with. */
function keyFitsAlgorithm(
  alg: DpopAlgorithm,
  jwk: Record<string, unknown>
): boolean {
  const expected = KEY_TYPES[alg];
  return (
    jwk['kty'] === expected.kty &&
    (expected.crv === undefined || jwk['crv'] === expected.crv)
  );
}

/**
 * The members RFC 7638 §3.2 hashes for the key's type, or `undefined` when one
 * is missing or not in canonical base64url, or an RSA key's modulus is over
 * 4096 bits or its exponent over four bytes. Only the canonical spelling is
 * accepted, so one key has one thumbprint, and nothing else the client put in
 * the `jwk` reaches the import.
 */
function publicKeyMembers(jwk: Record<string, unknown>): JWK | undefined {
  const { kty, crv, x, y, n, e } = jwk;
  switch (kty) {
    case 'EC':
      return typeof crv === 'string' && canonicalBytes(x) && canonicalBytes(y)
        ? { crv, kty, x: x as string, y: y as string }
        : undefined;
    case 'OKP':
      return typeof crv === 'string' && canonicalBytes(x)
        ? { crv, kty, x: x as string }
        : undefined;
    case 'RSA': {
      const modulus = canonicalBytes(n);
      const exponent = canonicalBytes(e);
      if (modulus === undefined || exponent === undefined) {
        return undefined;
      }
      const first = modulus.findIndex((byte) => byte !== 0);
      if (first === -1 || modulus.length - first > MAX_RSA_MODULUS_BITS / 8) {
        return undefined;
      }
      if (exponent.length > MAX_RSA_EXPONENT_BYTES) {
        return undefined;
      }
      return { e: e as string, kty, n: n as string };
    }
    default:
      return undefined;
  }
}

/** The one proof of a request, or a refusal when there is none or more than one. */
function singleProof(proof: DpopProofCheck['proof']): string {
  const values = typeof proof === 'string' ? [proof] : (proof ?? []);
  const present = values.filter(
    (value) => typeof value === 'string' && value.trim() !== ''
  );
  if (present.length === 0) refuse('missing-proof');
  if (present.length > 1) refuse('multiple-proofs');
  const value = (present[0] as string).trim();
  // Node joins repeated unknown headers with ", "; a compact JWS has no comma.
  if (value.includes(',')) refuse('multiple-proofs');
  if (value.length > MAX_DPOP_PROOF_LENGTH || !COMPACT_JWS.test(value))
    refuse('malformed');
  return value;
}

/**
 * The comparable form of an HTTP URI for the `htu` check (RFC 9449 §4.3
 * step 9), or `undefined` when it is not an absolute `http` or `https` URI.
 * Query and fragment are dropped. The WHATWG URL parser lower-cases scheme
 * and host, drops a default port and resolves dot segments (RFC 3986
 * §6.2.2, §6.2.3); a percent-encoded unreserved character is then decoded and
 * every other percent-encoding upper-cased. A URI with user information is
 * refused (RFC 9110 §4.2.4).
 */
export function normalizeHtu(value: string): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return undefined;
  if (url.username !== '' || url.password !== '') return undefined;
  const path = url.pathname.replace(PERCENT_ENCODED, (_match, hex: string) => {
    const character = String.fromCharCode(Number.parseInt(hex, 16));
    return UNRESERVED.test(character) ? character : `%${hex.toUpperCase()}`;
  });
  return `${url.protocol}//${url.host}${path}`;
}

/** A `.` or `..` path segment, written plainly or percent-encoded. */
function isDotSegment(segment: string): boolean {
  const decoded = segment.replace(/%2e/gi, '.');
  return decoded === '.' || decoded === '..';
}

/**
 * Whether the path of an absolute URL is one a server routes as written: no
 * `.` or `..` segment, plain or percent-encoded, and no backslash. The URL
 * parser resolves them, so `/a/../admin` would compare as `/admin` while a
 * router may serve it as written; such a request URL is refused, not
 * normalized. Only the proof's `htu` is normalized.
 */
function hasPlainPath(url: string): boolean {
  const schemeEnd = url.indexOf('://');
  if (schemeEnd === -1) return false;
  const rest = url.slice(schemeEnd + 3);
  if (rest.includes('\\')) return false;
  const pathStart = rest.indexOf('/');
  if (pathStart === -1) return true;
  const path = rest.slice(pathStart).split(/[?#]/, 1)[0] as string;
  return !path.split('/').some(isDotSegment);
}

/**
 * The URL to check a proof against: the resource server's own origin, from
 * its configuration, and the request target as the request line gave it
 * (Node's and Fastify's `request.url`). The target must be in origin form
 * (RFC 9112 §3.2.1), a path that starts with one `/`: an absolute-form target
 * would let the client choose the origin `htu` is compared with, so any other
 * target is refused with `htu`. The query and fragment are dropped.
 *
 * @throws {DpopProofError} (`htu`) for a target not in origin form.
 */
export function dpopRequestUrl(origin: string, target: string): string {
  if (!target.startsWith('/') || target.startsWith('//')) refuse('htu');
  return `${origin}${target.split(/[?#]/, 1)[0] as string}`;
}

/**
 * The DPoP proof verifier: checks one request's `DPoP` header against its
 * method, its URL and, at a protected resource, the access token and the key
 * it is bound to, and returns the key's thumbprint. A host that wires the
 * guard's validators itself uses it directly; {@link ResourceGuard} with
 * `dpop: 'accept'` or `'required'` makes one of its own.
 *
 * Checks, in this order (RFC 9449 §4.3): exactly one header holding one
 * compact JWS; `typ` exactly `dpop+jwt`; `alg` on the allowlist; a public
 * `jwk` header of the type `alg` needs, with no private members, canonical
 * base64url members and an RSA modulus of at most 4096 bits; the signature
 * under that key; no `sub`, `cnf` or `events` claim; `jti`; `htm` and `htu`
 * against the method and URL given; `iat` within 60 seconds either way;
 * `ath` when an access token is given; the thumbprint when one is expected;
 * the nonce when the verifier has a nonce source; and last, the replay store,
 * so a proof that fails an earlier check is never recorded.
 */
export class DpopProofVerifier {
  /** The algorithms it accepts: the `algs` of its challenge. */
  readonly algorithms: readonly string[];
  private readonly replayStore: DpopReplayStore;
  private readonly nonces: DpopNonceSource | undefined;

  /**
   * @throws {ResourceGuardConfigError} for an allowlist that is empty or names
   *   an algorithm a proof may not use, or a replay store or nonce source
   *   without the methods they need.
   */
  constructor(options: DpopProofVerifierOptions = {}) {
    const algorithms = options.algorithms ?? DEFAULT_DPOP_ALGORITHMS;
    if (!Array.isArray(algorithms) || algorithms.length === 0) {
      throw new ResourceGuardConfigError(
        'the DPoP algorithm allowlist must not be empty'
      );
    }
    for (const alg of algorithms) {
      if (!isDpopAlgorithm(alg)) {
        throw new ResourceGuardConfigError(
          `${String(alg)} is not an asymmetric signature algorithm a DPoP proof may use`
        );
      }
    }
    this.algorithms = Object.freeze([...new Set<string>(algorithms)]);
    const replayStore = options.replayStore ?? new MemoryDpopReplayStore();
    if (typeof replayStore.record !== 'function') {
      throw new ResourceGuardConfigError(
        'a DPoP replay store needs a `record` method'
      );
    }
    this.replayStore = replayStore;
    const nonces = options.nonces;
    if (
      nonces !== undefined &&
      (typeof nonces.current !== 'function' ||
        typeof nonces.accepts !== 'function')
    ) {
      throw new ResourceGuardConfigError(
        'a DPoP nonce source needs `current` and `accepts` methods'
      );
    }
    this.nonces = nonces;
  }

  /**
   * Check one request's proof. Resolves with the key's thumbprint when every
   * check passes, and records the proof so it cannot be used again.
   *
   * @throws {DpopProofError} when a check fails: `invalid_dpop_proof`, or
   *   `use_dpop_nonce` with a fresh nonce.
   * @throws {TypeError} when `url` is not an absolute http(s) URL, or
   *   `accessToken` comes without `expectedThumbprint`: the caller's error,
   *   not the proof's.
   */
  async verify(check: DpopProofCheck): Promise<VerifiedDpopProof> {
    const expectedUrl = normalizeHtu(check.url);
    if (expectedUrl === undefined) {
      throw new TypeError(
        'the URL to check a DPoP proof against must be an absolute http(s) URL'
      );
    }
    if (
      check.accessToken !== undefined &&
      check.expectedThumbprint === undefined
    ) {
      throw new TypeError(
        'a DPoP proof presented with an access token needs the thumbprint the token is bound to'
      );
    }
    const plainPath = hasPlainPath(check.url);
    const proof = singleProof(check.proof);

    let header: Record<string, unknown>;
    try {
      header = decodeProtectedHeader(proof) as Record<string, unknown>;
    } catch {
      refuse('malformed');
    }
    // No extension is understood, so any `crit` is refused (RFC 7515
    // §4.1.11), and no unencoded payload (RFC 7797).
    if (!isJsonObject(header) || 'crit' in header || 'b64' in header)
      refuse('malformed');
    if (header['typ'] !== DPOP_PROOF_TYP) refuse('typ');

    const alg = header['alg'];
    if (!isDpopAlgorithm(alg) || !this.algorithms.includes(alg)) refuse('alg');

    const jwk = header['jwk'];
    if (!isJsonObject(jwk)) refuse('jwk');
    if (
      jwk['kty'] === 'oct' ||
      PRIVATE_KEY_MEMBERS.some((member) => member in jwk)
    ) {
      refuse('private-key');
    }
    if (!keyFitsAlgorithm(alg, jwk)) refuse('jwk');
    const publicJwk = publicKeyMembers(jwk);
    if (publicJwk === undefined) refuse('jwk');

    let key: Awaited<ReturnType<typeof importJWK>>;
    try {
      key = await importJWK(publicJwk, alg);
    } catch {
      refuse('jwk');
    }
    if (key instanceof Uint8Array || key.type !== 'public')
      refuse('private-key');

    let payloadBytes: Uint8Array;
    try {
      ({ payload: payloadBytes } = await compactVerify(proof, key, {
        algorithms: [alg],
      }));
    } catch (error) {
      if (error instanceof joseErrors.JWSSignatureVerificationFailed)
        refuse('signature');
      // jose refuses an RSA key under 2048 bits with a TypeError.
      if (error instanceof TypeError) refuse('jwk');
      refuse('malformed');
    }

    let claims: unknown;
    try {
      claims = JSON.parse(
        new TextDecoder('utf-8', { fatal: true }).decode(payloadBytes)
      );
    } catch {
      refuse('malformed');
    }
    if (!isJsonObject(claims)) refuse('malformed');
    if (CLAIMS_NOT_ALLOWED.some((claim) => claim in claims))
      refuse('claims-not-allowed');

    const jti = claims['jti'];
    if (
      typeof jti !== 'string' ||
      jti.length === 0 ||
      jti.length > MAX_DPOP_JTI_LENGTH
    ) {
      refuse('jti');
    }

    if (typeof claims['htm'] !== 'string' || claims['htm'] !== check.method)
      refuse('htm');

    const htu = claims['htu'];
    if (
      !plainPath ||
      typeof htu !== 'string' ||
      normalizeHtu(htu) !== expectedUrl
    )
      refuse('htu');

    const iat = claims['iat'];
    if (
      typeof iat !== 'number' ||
      !Number.isFinite(iat) ||
      !(Math.abs(Date.now() / 1000 - iat) <= DPOP_IAT_WINDOW_SECONDS)
    ) {
      refuse('iat');
    }

    if (check.accessToken !== undefined) {
      const ath = claims['ath'];
      if (
        typeof ath !== 'string' ||
        !sameText(ath, await sha256(check.accessToken))
      ) {
        refuse('ath');
      }
    }

    const thumbprint = await calculateJwkThumbprint(publicJwk, 'sha256');
    if (
      check.expectedThumbprint !== undefined &&
      !sameText(thumbprint, check.expectedThumbprint)
    ) {
      refuse('key-mismatch');
    }

    const nonces = this.nonces;
    if (nonces !== undefined) {
      const nonce = claims['nonce'];
      let accepted = false;
      if (typeof nonce === 'string') {
        try {
          accepted = (await answerInTime(() => nonces.accepts(nonce))) === true;
        } catch {
          refuse('nonce-source-unavailable');
        }
      }
      if (!accepted) {
        let fresh: unknown;
        try {
          fresh = await answerInTime(() => nonces.current());
        } catch {
          refuse('nonce-source-unavailable');
        }
        // It goes into a response header: only the nonce syntax (RFC 6749
        // NQCHAR, as RFC 9449 §8.1 has it) is handed out.
        if (typeof fresh !== 'string' || !NONCE_SYNTAX.test(fresh)) {
          refuse('nonce-source-unavailable');
        }
        throw new DpopProofError(
          nonce === undefined ? 'nonce-required' : 'nonce-invalid',
          fresh
        );
      }
    }

    // The key and the jti, hashed: a proof is replayed only by its own key,
    // so one client's jti values cannot block another's, and the client
    // chooses neither the stored key nor its length.
    let firstUse: boolean;
    try {
      const key = await sha256(`${thumbprint}.${jti}`);
      firstUse = await answerInTime(() =>
        this.replayStore.record(key, REPLAY_TTL_MS)
      );
    } catch {
      refuse('replay-store-unavailable');
    }
    // Only an explicit first use passes; any other answer is a replay.
    if (firstUse !== true) refuse('replayed');

    return { thumbprint, algorithm: alg, jti, issuedAt: iat };
  }
}
