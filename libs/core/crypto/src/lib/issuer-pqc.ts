import { getSignatureBackend } from './backend-registry';
import { CryptoVerificationError } from './errors';
import {
  isPqcAlgorithm,
  isPqcHbsAlgorithm,
  PQC_ALGORITHMS,
  PQC_HBS_ALGORITHMS,
  type PqcAlgorithm,
  type PqcHbsAlgorithm,
} from './hybrid-constants';
import {
  type HybridVerifyClassicalAlgorithm,
  verifyHybrid,
} from './hybrid-signing';
import type { MlDsaKey, SigningKey, SlhDsaKey } from './keys';

/**
 * A VERIFIER OF ANOTHER ISSUER'S HYBRID TOKEN (ADR-022 §4 and its #1195
 * amendment, #1235): what the issuer's JWKS requires of a token one of its
 * classical keys verified, and the check of the token's detached
 * post-quantum signatures against the issuer's `AKP` keys. QAuth verifies a
 * consumed ID-JAG (ADR-011) and an upstream provider's ID token (#601) this
 * way, as `@qauth-labs/resource-guard` verifies QAuth's own tokens.
 *
 * Where the signatures come from (a body member of the token response, or
 * the issuer's reference endpoint) is the caller's: this module fetches
 * nothing.
 */

/**
 * The JWK member a QAuth JWKS names a classical key's post-quantum partners
 * in (ADR-022, the #1195 amendment): the algorithms of its set, `[]` for a
 * key outside one.
 */
export const PQC_ALGS_JWK_MEMBER = 'pqc_algs' as const;

/** Bound on the algorithms one {@link PQC_ALGS_JWK_MEMBER} member may name. */
export const MAX_PQC_ALGS = 8;

/**
 * The parameter sets another issuer's token may be verified with: every one
 * ADR-022 names, ML-DSA-65 and ML-DSA-87 for `pqc_alg` and SLH-DSA-SHA2-128f
 * for `pqc_hbs_alg`. The issuer chose its own; the operator's signing mode
 * says what this server signs with, never what another issuer may.
 */
export const ISSUER_PQC_ALGORITHMS = Object.freeze([
  ...PQC_ALGORITHMS,
  ...PQC_HBS_ALGORITHMS,
]);

/** A post-quantum public key an issuer publishes (`kty: AKP`). */
export interface PublishedPqcKey {
  readonly kid?: string;
  /** As published: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` or `SLH-DSA-SHA2-128f`. */
  readonly alg: string;
  /** The raw public key, base64url. */
  readonly pub: string;
}

/** What an issuer's JWKS requires of a token one of its classical keys verified. */
export interface IssuerPqcRequirement {
  /** A valid ML-DSA signature is required. */
  readonly requiresMlDsa: boolean;
  /** A valid SLH-DSA signature is required too (ADR-022, the 2026-12-05 amendment). */
  readonly requiresHashBased: boolean;
  /**
   * The issuer names an algorithm this version cannot check, and for a
   * signature it requires, no other. A token that carries what the issuer
   * names is refused, and {@link issuerPqcRefusalMessage} says why.
   */
  readonly namesUncheckableAlgorithm: boolean;
  /** The issuer's post-quantum keys: the ones the signatures verify with. */
  readonly keys: readonly PublishedPqcKey[];
}

/**
 * The `pqc_algs` of a published key, or `undefined` when it has none a
 * verifier can read: an array of at most {@link MAX_PQC_ALGS} strings. A
 * string of any length is a name, known or not: a list dropped for a name it
 * holds would require nothing of an issuer that publishes no post-quantum key.
 */
export function pqcAlgsOf(value: unknown): readonly string[] | undefined {
  if (
    !Array.isArray(value) ||
    value.length > MAX_PQC_ALGS ||
    !value.every((entry) => typeof entry === 'string')
  ) {
    return undefined;
  }
  return Object.freeze([...(value as string[])]);
}

/** Whether `alg` names an ML-DSA parameter set. */
function isMlDsaName(alg: string): boolean {
  return alg === 'ML-DSA-44' || alg === 'ML-DSA-65' || alg === 'ML-DSA-87';
}

/** Whether `alg` names an SLH-DSA parameter set, one this version knows or not. */
function isSlhDsaName(alg: string): boolean {
  return alg.startsWith('SLH-DSA-');
}

/**
 * Whether one of `algorithms` is unknown to this version, and a signature
 * they require has no name it can check.
 */
function namesUncheckable(algorithms: readonly string[]): boolean {
  const unknown = algorithms.some(
    (alg) => !isPqcAlgorithm(alg) && !isPqcHbsAlgorithm(alg)
  );
  return (
    unknown &&
    (!algorithms.some(isPqcAlgorithm) ||
      (algorithms.some(isSlhDsaName) && !algorithms.some(isPqcHbsAlgorithm)))
  );
}

/**
 * What the issuer's JWK Set `keys` requires of a token that its classical
 * key `jwk` verified (ADR-022 §4 and its #1195 amendment). When the key
 * carries `pqc_algs`, the list decides, as it does for
 * `@qauth-labs/resource-guard`: one that names any algorithm requires the
 * ML-DSA signature, and the hash-based one too when a name is an SLH-DSA
 * name, whether or not this version knows the names (#1852); `[]` requires
 * none. A member a verifier cannot read counts as absent.
 *
 * Without the member, the algorithms the set publishes a key of decide, and
 * only those this version knows count. An ML-DSA or SLH-DSA key whose `pub`
 * cannot be read still counts as published, so the token needs its signature
 * and, with no key to verify it, is refused rather than accepted on its
 * classical one.
 */
export function issuerPqcRequirementOf(
  keys: readonly Readonly<Record<string, unknown>>[],
  jwk: Readonly<Record<string, unknown>>
): IssuerPqcRequirement {
  const publishedAlgorithms = keys.flatMap(({ kty, alg }): string[] =>
    kty === 'AKP' &&
    typeof alg === 'string' &&
    (isMlDsaName(alg) || isPqcHbsAlgorithm(alg))
      ? [alg]
      : []
  );
  const published = keys.flatMap((candidate): PublishedPqcKey[] => {
    const { kty, kid, alg, pub } = candidate;
    if (kty !== 'AKP' || typeof alg !== 'string' || typeof pub !== 'string')
      return [];
    if (!isMlDsaName(alg) && !isPqcHbsAlgorithm(alg)) return [];
    return [{ ...(typeof kid === 'string' ? { kid } : {}), alg, pub }];
  });
  const algorithms = pqcAlgsOf(jwk[PQC_ALGS_JWK_MEMBER]) ?? publishedAlgorithms;
  return Object.freeze({
    // Every list a carrier defines has an ML-DSA signature: the hash-based
    // one is added to it, never in its place.
    requiresMlDsa: algorithms.length > 0,
    requiresHashBased: algorithms.some(isSlhDsaName),
    namesUncheckableAlgorithm: namesUncheckable(algorithms),
    keys: Object.freeze(published),
  });
}

/**
 * `message`, why a token of an issuer with this `requirement` was refused for
 * its post-quantum half, and the reason under it when there is one: the
 * issuer names an algorithm QAuth cannot check. The name itself stays out: it
 * is another party's text of any length.
 */
export function issuerPqcRefusalMessage(
  requirement: IssuerPqcRequirement,
  message: string
): string {
  return requirement.namesUncheckableAlgorithm
    ? `${message} (the issuer names a post-quantum algorithm that QAuth cannot check)`
    : message;
}

/** The detached signatures of another issuer's token, as a transport carried them. */
export interface IssuerPqcSignatures {
  readonly pqcSignature: string;
  /** The transport's `pqc_alg`: a hint the signed header must agree with. */
  readonly pqcAlg?: string;
  readonly pqcHbsSignature?: string;
  /** The transport's `pqc_hbs_alg`: a hint the signed header must agree with. */
  readonly pqcHbsAlg?: string;
}

/** What {@link verifyIssuerPqcSignatures} checks the signatures with. */
export interface IssuerPqcVerifyOptions {
  /** The classical key that verified the token. */
  readonly key: SigningKey;
  /** The token's classical `alg`, the one {@link key} verified it under. */
  readonly alg: HybridVerifyClassicalAlgorithm;
  /** What the issuer's JWKS requires ({@link issuerPqcRequirementOf}). */
  readonly requirement: IssuerPqcRequirement;
  /** The leeway of the token's `exp` and `nbf`, in seconds, as its classical check had it. */
  readonly clockTolerance?: number;
  /** "Now" for the classical claims, as its classical check had it. */
  readonly currentDate?: Date;
}

/**
 * The one key of `alg` with `kid` among the issuer's keys; without a `kid`,
 * the issuer's only key of `alg`. Anything else is no key, and verification
 * fails closed.
 */
function publishedKeyOf(
  keys: readonly PublishedPqcKey[],
  kid: string | undefined,
  alg: string
): PublishedPqcKey | undefined {
  const ofAlg = keys.filter((key) => key.alg === alg);
  const matches =
    kid === undefined ? ofAlg : ofAlg.filter((key) => key.kid === kid);
  return matches.length === 1 ? matches[0] : undefined;
}

/** The `pqc_alg` a compact JWS's header names, unverified: {@link verifyHybrid} reads the signed one. */
function headerPqcAlgOf(token: string): unknown {
  try {
    const header: unknown = JSON.parse(
      new TextDecoder().decode(
        Buffer.from(token.slice(0, token.indexOf('.')), 'base64url')
      )
    );
    return typeof header === 'object' && header !== null
      ? (header as Record<string, unknown>)['pqc_alg']
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Verify the detached post-quantum signatures of another issuer's `token`,
 * whose classical signature verified with `options.key`: with
 * {@link verifyHybrid} and `requirePqc`, the ML-DSA key the token's
 * classically signed `pqc_kid` and `pqc_alg` name, and the SLH-DSA key of
 * its `pqc_hbs_kid` and `pqc_hbs_alg` when the issuer requires the
 * hash-based signature, both among the issuer's published keys. Returns at
 * once when the issuer requires no post-quantum signature.
 *
 * @throws CryptoVerificationError when a signature, or the token's signed
 *   header, does not verify
 */
export async function verifyIssuerPqcSignatures(
  token: string,
  signatures: IssuerPqcSignatures,
  options: IssuerPqcVerifyOptions
): Promise<void> {
  const { requirement } = options;
  if (!requirement.requiresMlDsa && !requirement.requiresHashBased) return;
  const pqcAlg = signatures.pqcAlg ?? headerPqcAlgOf(token);
  const pqcHbsAlg = signatures.pqcHbsAlg;
  if (
    !isPqcAlgorithm(pqcAlg) ||
    (pqcHbsAlg !== undefined && !isPqcHbsAlgorithm(pqcHbsAlg))
  ) {
    throw new CryptoVerificationError('invalid', {
      detail:
        'the post-quantum signature is of no parameter set this verifier knows',
    });
  }
  const enabled = ISSUER_PQC_ALGORITHMS;
  const mlDsa = (
    kid: string | undefined,
    alg: PqcAlgorithm
  ): MlDsaKey | undefined => {
    const key = publishedKeyOf(requirement.keys, kid, alg);
    if (key === undefined) return undefined;
    try {
      return getSignatureBackend(alg, enabled).importKey(key.pub, 'public');
    } catch {
      return undefined;
    }
  };
  const slhDsa = (kid: string, alg: PqcHbsAlgorithm): SlhDsaKey | undefined => {
    const key = publishedKeyOf(requirement.keys, kid, alg);
    if (key === undefined) return undefined;
    try {
      return getSignatureBackend(alg, enabled).importKey(key.pub, 'public');
    } catch {
      return undefined;
    }
  };
  await verifyHybrid(
    {
      token,
      pqcSignature: signatures.pqcSignature,
      pqcAlg,
      ...(signatures.pqcHbsSignature === undefined
        ? {}
        : {
            pqcHbsSignature: signatures.pqcHbsSignature,
            ...(pqcHbsAlg === undefined ? {} : { pqcHbsAlg }),
          }),
    },
    { ed: options.key, mlDsa, slhDsa },
    {
      // Overridden by `classicalAlgorithms`: the token's own alg only.
      algorithms: [],
      classicalAlgorithms: [options.alg],
      requirePqc: true,
      requirePqcHbs: requirement.requiresHashBased,
      ...(options.clockTolerance === undefined
        ? {}
        : { clockTolerance: options.clockTolerance }),
      ...(options.currentDate === undefined
        ? {}
        : { currentDate: options.currentDate }),
      enabledSignatureAlgorithms: enabled,
    }
  );
}
