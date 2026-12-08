import {
  getSignatureBackend,
  type HybridVerifyClassicalAlgorithm,
  isPqcAlgorithm,
  isPqcHbsAlgorithm,
  jwsSigningInputDigest,
  type MlDsaKey,
  type PqcAlgorithm,
  type PqcHbsAlgorithm,
  type SignatureAlgorithm,
  type SigningKey,
  type SlhDsaKey,
  verifyHybrid,
} from '@qauth-labs/core-crypto';
import { type EgressSource, hostForLog } from '@qauth-labs/fastify-plugin-egress';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import type { IssuerPostQuantum, IssuerPostQuantumJwk } from './allowlisted-issuer-keys';
import { egressGet } from './egress-get';

/**
 * QAUTH VERIFYING ANOTHER ISSUER'S TOKEN (ADR-022 §4, #1235): once the
 * issuer's JWKS publishes a post-quantum key, the classical signature alone
 * is not enough. The token's detached signatures come from the transport
 * when it carries them (an upstream token response's
 * `id_token_pqc_signature`), else from the issuer's reference endpoint
 * (§2), and both verify over the token's JWS Signing Input with the keys its
 * classically signed header names, among the issuer's `AKP` keys.
 *
 * The endpoint is no trust anchor: a signature it hands out counts only once
 * it verified with the issuer's own key. A wrong endpoint can only refuse.
 */

/** Why another issuer's token was refused for its post-quantum half. */
export type IssuerPqcRefusal =
  /** The issuer keeps no signature for the token: its reference endpoint answered `404`. */
  | 'pqc_signature_missing'
  /** A signature, or the token's signed header, does not verify. */
  | 'pqc_signature_invalid'
  /** The reference endpoint could not be reached, or answered neither `200` nor `404`. */
  | 'pqc_signature_unavailable';

/** A token of another issuer was refused for its post-quantum half. */
export class IssuerPqcSignatureError extends Error {
  readonly reason: IssuerPqcRefusal;

  constructor(reason: IssuerPqcRefusal, message: string) {
    super(message);
    this.name = 'IssuerPqcSignatureError';
    this.reason = reason;
    Object.setPrototypeOf(this, IssuerPqcSignatureError.prototype);
  }
}

/** The detached signatures of a token, as a transport or the reference endpoint carries them. */
export interface IssuerPqcSignatures {
  readonly pqcSignature: string;
  /** The transport's `pqc_alg`, unchecked: the signed header decides. */
  readonly pqcAlg?: string;
  readonly pqcHbsSignature?: string;
  /** The transport's `pqc_hbs_alg`, unchecked. */
  readonly pqcHbsAlg?: string;
}

/** What {@link checkIssuerPqcSignature} needs beside the token. */
export interface IssuerPqcCheck {
  /** The issuer's compact JWS, whose classical signature verified with {@link key}. */
  readonly token: string;
  /** Its classical `alg`, the one its key verified it under. */
  readonly alg: HybridVerifyClassicalAlgorithm;
  /** The classical key that verified it. */
  readonly key: SigningKey;
  /** What the issuer's JWKS requires of it. */
  readonly postQuantum: IssuerPostQuantum;
  /** The signatures the transport carried with the token, when it carried them. */
  readonly signatures?: IssuerPqcSignatures;
  /** The realm the token is presented to: the egress allowlist entries that name it apply. */
  readonly realm: string;
  /** A fixed label for the reference fetch's counts and logs, such as `id-jag-pqc-signature`. */
  readonly purpose: string;
  /** Who named the endpoint: the issuer's own document, a `remote_document`. */
  readonly source: EgressSource;
  /** Deadline of the reference fetch, in milliseconds. */
  readonly timeoutMs: number;
  /** Largest reference answer, in bytes: about 29 KB with a hash-based signature. */
  readonly maxBytes: number;
  /** The leeway of the token's `exp` and `nbf`, in seconds, as its classical check had it. */
  readonly clockTolerance?: number;
  /** The algorithms the operator enabled: a parameter set outside them verifies nothing. */
  readonly enabledSignatureAlgorithms: readonly SignatureAlgorithm[];
}

/** The reference endpoint's answer (ADR-022 §2): extra members are ignored. */
const referenceAnswerSchema = z.object({
  pqc_signature: z.string().min(1).max(65_536),
  pqc_alg: z.string().min(1).max(32).optional(),
  pqc_hbs_signature: z.string().min(1).max(65_536).optional(),
  pqc_hbs_alg: z.string().min(1).max(32).optional(),
});

/**
 * Require the post-quantum half of another issuer's token, when its JWKS
 * asks for one (ADR-022 §4, #1235). Returns once every signature the issuer
 * requires verified, or at once when it requires none.
 *
 * @throws IssuerPqcSignatureError for each refusal
 */
export async function checkIssuerPqcSignature(
  fastify: FastifyInstance,
  check: IssuerPqcCheck
): Promise<void> {
  const { postQuantum } = check;
  if (!postQuantum.requiresMlDsa && !postQuantum.requiresHashBased) return;

  // The transport's signatures first; the reference endpoint for what it
  // left out. A hash-based signature never rides in a request header, so a
  // transport with only the ML-DSA one sends the verifier to the endpoint.
  const carried = check.signatures;
  const needsReference =
    carried === undefined ||
    (postQuantum.requiresHashBased && carried.pqcHbsSignature === undefined);
  const fetched = needsReference ? await fetchReference(fastify, check) : undefined;
  const signatures: IssuerPqcSignatures = {
    ...fetched,
    ...(carried === undefined
      ? {}
      : {
          pqcSignature: carried.pqcSignature,
          ...(carried.pqcAlg === undefined ? {} : { pqcAlg: carried.pqcAlg }),
          ...(carried.pqcHbsSignature === undefined
            ? {}
            : {
                pqcHbsSignature: carried.pqcHbsSignature,
                ...(carried.pqcHbsAlg === undefined ? {} : { pqcHbsAlg: carried.pqcHbsAlg }),
              }),
        }),
  } as IssuerPqcSignatures;

  // The transport's algorithms are hints verifyHybrid holds against the
  // signed header; one this server does not know refuses the token.
  const pqcAlg = signatures.pqcAlg;
  const pqcHbsAlg = signatures.pqcHbsAlg;
  if (
    (pqcAlg !== undefined && !isPqcAlgorithm(pqcAlg)) ||
    (pqcHbsAlg !== undefined && !isPqcHbsAlgorithm(pqcHbsAlg))
  ) {
    throw new IssuerPqcSignatureError(
      'pqc_signature_invalid',
      'the token’s post-quantum signature is of an algorithm this server does not verify'
    );
  }

  const enabled = check.enabledSignatureAlgorithms;
  const mlDsa = (signedKid: string | undefined, signedAlg: PqcAlgorithm): MlDsaKey | undefined => {
    const jwk = keyOf(postQuantum.keys, signedKid, signedAlg);
    if (jwk === undefined || !enabled.includes(signedAlg)) return undefined;
    try {
      return getSignatureBackend(signedAlg, enabled).importKey(jwk.pub, 'public');
    } catch {
      return undefined;
    }
  };
  const slhDsa = (signedKid: string, signedAlg: PqcHbsAlgorithm): SlhDsaKey | undefined => {
    const jwk = keyOf(postQuantum.keys, signedKid, signedAlg);
    if (jwk === undefined || !enabled.includes(signedAlg)) return undefined;
    try {
      return getSignatureBackend(signedAlg, enabled).importKey(jwk.pub, 'public');
    } catch {
      return undefined;
    }
  };

  try {
    await verifyHybrid(
      {
        token: check.token,
        pqcSignature: signatures.pqcSignature,
        // The signed `pqc_alg` decides; without a transport hint the
        // verifier reads it from the header.
        pqcAlg: (pqcAlg ?? signedPqcAlgOf(check.token)) as PqcAlgorithm,
        ...(signatures.pqcHbsSignature === undefined
          ? {}
          : {
              pqcHbsSignature: signatures.pqcHbsSignature,
              ...(pqcHbsAlg === undefined ? {} : { pqcHbsAlg: pqcHbsAlg as PqcHbsAlgorithm }),
            }),
      },
      { ed: check.key, mlDsa, slhDsa },
      {
        // Overridden by `classicalAlgorithms`: the token's own alg only.
        algorithms: [],
        classicalAlgorithms: [check.alg],
        requirePqc: true,
        requirePqcHbs: postQuantum.requiresHashBased,
        ...(check.clockTolerance === undefined ? {} : { clockTolerance: check.clockTolerance }),
        enabledSignatureAlgorithms: enabled,
      }
    );
  } catch (error) {
    throw new IssuerPqcSignatureError(
      'pqc_signature_invalid',
      `the token’s post-quantum signature does not verify: ${error instanceof Error ? error.message : 'unknown error'}`
    );
  }
}

/**
 * The one key of `alg` with `kid` among the issuer's `AKP` keys; without a
 * `kid`, the issuer's only key of `alg`. Anything else resolves to nothing,
 * and verification fails closed.
 */
function keyOf(
  keys: readonly IssuerPostQuantumJwk[],
  kid: string | undefined,
  alg: string
): IssuerPostQuantumJwk | undefined {
  const ofAlg = keys.filter((key) => key.alg === alg);
  const matches = kid === undefined ? ofAlg : ofAlg.filter((key) => key.kid === kid);
  return matches.length === 1 ? matches[0] : undefined;
}

/** The `pqc_alg` the token's header names, unverified: verifyHybrid reads the signed one again. */
function signedPqcAlgOf(token: string): string | undefined {
  try {
    const header = JSON.parse(
      Buffer.from(token.slice(0, token.indexOf('.')), 'base64url').toString('utf8')
    ) as Record<string, unknown>;
    return typeof header['pqc_alg'] === 'string' ? header['pqc_alg'] : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The token's signatures from the issuer's reference endpoint (ADR-022 §2),
 * through the egress client: https only, no redirect, a size bound and a
 * deadline.
 *
 * @throws IssuerPqcSignatureError `pqc_signature_missing` on a `404`,
 *   `pqc_signature_unavailable` on any other failure
 */
async function fetchReference(
  fastify: FastifyInstance,
  check: IssuerPqcCheck
): Promise<IssuerPqcSignatures> {
  let url: URL;
  try {
    url = new URL(check.postQuantum.signatureEndpoint);
  } catch {
    throw new IssuerPqcSignatureError(
      'pqc_signature_unavailable',
      'the issuer’s post-quantum signature endpoint is not a URL'
    );
  }
  if (url.protocol !== 'https:') {
    throw new IssuerPqcSignatureError(
      'pqc_signature_unavailable',
      'the issuer’s post-quantum signature endpoint is not https'
    );
  }
  url.searchParams.set('digest', jwsSigningInputDigest(check.token));
  const host = hostForLog(url.href);

  let result;
  try {
    result = await egressGet(fastify, url.href, {
      purpose: check.purpose,
      source: check.source,
      realm: check.realm,
      timeoutMs: check.timeoutMs,
      maxBytes: check.maxBytes,
    });
  } catch {
    fastify.log.debug({ host }, 'issuer post-quantum signature fetch failed');
    throw new IssuerPqcSignatureError(
      'pqc_signature_unavailable',
      'the issuer’s post-quantum signature endpoint could not be reached'
    );
  }
  if (result.status === 404) {
    throw new IssuerPqcSignatureError(
      'pqc_signature_missing',
      'the issuer keeps no post-quantum signature for the token'
    );
  }
  if (result.status !== 200) {
    fastify.log.debug(
      { host, status: result.status },
      'issuer post-quantum signature answer not 200'
    );
    throw new IssuerPqcSignatureError(
      'pqc_signature_unavailable',
      'the issuer’s post-quantum signature endpoint did not answer'
    );
  }
  let parsed;
  try {
    parsed = referenceAnswerSchema.safeParse(JSON.parse(result.body));
  } catch {
    parsed = undefined;
  }
  if (parsed === undefined || !parsed.success) {
    throw new IssuerPqcSignatureError(
      'pqc_signature_unavailable',
      'the issuer’s post-quantum signature answer is malformed'
    );
  }
  const answer = parsed.data;
  return {
    pqcSignature: answer.pqc_signature,
    ...(answer.pqc_alg === undefined ? {} : { pqcAlg: answer.pqc_alg }),
    ...(answer.pqc_hbs_signature === undefined
      ? {}
      : {
          pqcHbsSignature: answer.pqc_hbs_signature,
          ...(answer.pqc_hbs_alg === undefined ? {} : { pqcHbsAlg: answer.pqc_hbs_alg }),
        }),
  };
}
