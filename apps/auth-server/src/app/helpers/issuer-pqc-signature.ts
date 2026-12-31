import {
  type HybridVerifyClassicalAlgorithm,
  issuerPqcRefusalMessage,
  type IssuerPqcSignatures,
  jwsSigningInputDigest,
  type SigningKey,
  verifyIssuerPqcSignatures,
} from '@qauth-labs/core-crypto';
import {
  type EgressSource,
  hostForLog,
} from '@qauth-labs/fastify-plugin-egress';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import type { IssuerPostQuantum } from './allowlisted-issuer-keys';
import { egressGet } from './egress-get';

/**
 * QAUTH VERIFYING ANOTHER ISSUER'S TOKEN (ADR-022 §4, #1235): once the
 * issuer's JWKS publishes a post-quantum key, the classical signature alone
 * is not enough. The token's detached signatures come from the issuer's
 * reference endpoint (§2), and verify over the token's JWS Signing Input
 * with the keys its classically signed header names, among the issuer's
 * `AKP` keys (`verifyIssuerPqcSignatures`).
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
 * @throws IssuerPqcSignatureError for each refusal; for a signature that is
 *   missing or does not verify, its message says so when the issuer names an
 *   algorithm QAuth cannot check
 */
export async function checkIssuerPqcSignature(
  fastify: FastifyInstance,
  check: IssuerPqcCheck
): Promise<void> {
  const { postQuantum } = check;
  if (!postQuantum.requiresMlDsa && !postQuantum.requiresHashBased) return;
  try {
    await requireSignatures(fastify, check);
  } catch (error) {
    // An endpoint that does not answer is a reason of its own.
    if (
      !(error instanceof IssuerPqcSignatureError) ||
      error.reason === 'pqc_signature_unavailable'
    ) {
      throw error;
    }
    throw new IssuerPqcSignatureError(
      error.reason,
      issuerPqcRefusalMessage(postQuantum, error.message)
    );
  }
}

/** Fetch the token's signatures and verify them. @throws IssuerPqcSignatureError */
async function requireSignatures(
  fastify: FastifyInstance,
  check: IssuerPqcCheck
): Promise<void> {
  // By reference (ADR-022 §4): an ID-JAG's own transport, the jwt-bearer
  // grant, carries no signature member.
  const signatures = await fetchReference(fastify, check);

  try {
    await verifyIssuerPqcSignatures(check.token, signatures, {
      key: check.key,
      alg: check.alg,
      requirement: check.postQuantum,
      ...(check.clockTolerance === undefined
        ? {}
        : { clockTolerance: check.clockTolerance }),
    });
  } catch (error) {
    throw new IssuerPqcSignatureError(
      'pqc_signature_invalid',
      `the token’s post-quantum signature does not verify: ${error instanceof Error ? error.message : 'unknown error'}`
    );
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
          ...(answer.pqc_hbs_alg === undefined
            ? {}
            : { pqcHbsAlg: answer.pqc_hbs_alg }),
        }),
  };
}
