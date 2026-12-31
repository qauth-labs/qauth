import {
  type HybridVerifyClassicalAlgorithm,
  issuerPqcRefusalMessage,
  type IssuerPqcRequirement,
  issuerPqcRequirementOf,
  type IssuerPqcSignatures,
  jwsSigningInputDigest,
  verifyIssuerPqcSignatures,
} from '@qauth-labs/core-crypto';
import type { AuthMethodEgress } from '@qauth-labs/server-federation';
import type { JWK } from 'jose';

import { upstreamUrlProblem } from './config';
import { invalidResponse, UpstreamOidcError } from './errors';
import {
  ID_TOKEN_CLOCK_TOLERANCE_SECONDS,
  type IdTokenVerifiedKey,
} from './id-token';
import type { UpstreamProviderMetadata } from './metadata';
import type { UpstreamTokens } from './token-request';
import {
  jsonObjectBody,
  UPSTREAM_OIDC_CALL_CAPS,
  UPSTREAM_OIDC_PURPOSES,
  upstreamCall,
} from './upstream-call';

/**
 * THE POST-QUANTUM HALF OF AN UPSTREAM ID TOKEN (ADR-022 §4, #1235, #601).
 * When the provider's key set requires one (the `pqc_algs` of the key that
 * verified the token, or, without that member, any post-quantum key the set
 * publishes), the ID token is accepted only with valid detached signatures:
 * taken from the token response's `id_token_pqc_signature` and
 * `id_token_pqc_hbs_signature` when the provider sent them, from its
 * reference endpoint otherwise (§2). A provider whose key set publishes no
 * post-quantum key is checked as before.
 */

/** The classical algorithms a hybrid ID token is signed with (ADR-022 §5). */
const HYBRID_CLASSICAL: readonly string[] = [
  'EdDSA',
  'ES256',
  'ES384',
  'RS256',
];

/** What {@link requireIdTokenPqcSignature} checks. */
export interface IdTokenPqcInput {
  /** The ID token, whose every other check passed. */
  readonly token: string;
  /** The key that verified its classical signature. */
  readonly verified: IdTokenVerifiedKey;
  /** The provider's whole key set. */
  readonly keySet: readonly JWK[];
  /** The token response, with the signatures the provider sent beside the ID token. */
  readonly tokens: UpstreamTokens;
  readonly metadata: UpstreamProviderMetadata;
  /** A preset's origins (#951): the reference endpoint must be on one of them too. */
  readonly endpointOrigins?: ReadonlySet<string>;
}

/**
 * Require the ID token's post-quantum half, when the provider's key set asks
 * for one.
 *
 * @throws UpstreamOidcError `invalid_response` when a signature is missing
 *   or does not verify, whose message says so when the provider names an
 *   algorithm QAuth cannot check; `upstream_unavailable` when the reference
 *   endpoint cannot be reached or answers neither `200` nor `404`
 */
export async function requireIdTokenPqcSignature(
  egress: AuthMethodEgress,
  input: IdTokenPqcInput
): Promise<void> {
  const requirement = issuerPqcRequirementOf(
    input.keySet as readonly Readonly<Record<string, unknown>>[],
    input.verified.jwk as Readonly<Record<string, unknown>>
  );
  if (!requirement.requiresMlDsa && !requirement.requiresHashBased) return;
  try {
    await requireSignatures(egress, input, requirement);
  } catch (error) {
    // An endpoint that does not answer is a reason of its own.
    if (
      !(error instanceof UpstreamOidcError) ||
      error.reason === 'upstream_unavailable'
    ) {
      throw error;
    }
    throw new UpstreamOidcError(
      error.reason,
      issuerPqcRefusalMessage(requirement, error.message),
      { cause: error.cause }
    );
  }
}

/** Take the ID token's signatures from the provider and verify them. @throws UpstreamOidcError */
async function requireSignatures(
  egress: AuthMethodEgress,
  input: IdTokenPqcInput,
  requirement: IssuerPqcRequirement
): Promise<void> {
  const { verified } = input;
  if (!HYBRID_CLASSICAL.includes(verified.algorithm)) {
    throw invalidResponse(
      'id_token: the provider requires a post-quantum signature, and the token is signed with an algorithm no hybrid token is'
    );
  }

  const carried = input.tokens.idTokenPqcSignature;
  const carriedHbs = input.tokens.idTokenPqcHbsSignature;
  let signatures: IssuerPqcSignatures | undefined =
    carried === undefined
      ? undefined
      : {
          pqcSignature: carried,
          ...(carriedHbs === undefined ? {} : { pqcHbsSignature: carriedHbs }),
        };
  if (
    signatures === undefined ||
    (requirement.requiresHashBased && signatures.pqcHbsSignature === undefined)
  ) {
    const fetched = await fetchReference(egress, input);
    signatures =
      signatures === undefined
        ? fetched
        : {
            ...signatures,
            ...(fetched.pqcHbsSignature === undefined
              ? {}
              : { pqcHbsSignature: fetched.pqcHbsSignature }),
            ...(fetched.pqcHbsAlg === undefined
              ? {}
              : { pqcHbsAlg: fetched.pqcHbsAlg }),
          };
  }

  try {
    await verifyIssuerPqcSignatures(input.token, signatures, {
      key: verified.key,
      alg: verified.algorithm as HybridVerifyClassicalAlgorithm,
      requirement,
      clockTolerance: ID_TOKEN_CLOCK_TOLERANCE_SECONDS,
    });
  } catch (cause) {
    throw invalidResponse(
      'id_token: its post-quantum signature does not verify',
      { cause }
    );
  }
}

/**
 * The ID token's signatures from the provider's reference endpoint: the one
 * its discovery document names, else `<issuer>/pqc/signature` under the
 * token's checked `iss`.
 */
async function fetchReference(
  egress: AuthMethodEgress,
  input: IdTokenPqcInput
): Promise<IssuerPqcSignatures> {
  const purpose = UPSTREAM_OIDC_PURPOSES.pqcSignature;
  const endpoint =
    input.metadata.pqcSignatureEndpoint ??
    `${input.verified.issuer.replace(/\/$/, '')}/pqc/signature`;
  const problem = upstreamUrlProblem(endpoint);
  if (problem !== undefined) {
    throw invalidResponse(`${purpose}: the endpoint ${problem}`);
  }
  const url = new URL(endpoint);
  if (
    input.endpointOrigins !== undefined &&
    !input.endpointOrigins.has(url.origin)
  ) {
    throw invalidResponse(
      `${purpose}: the endpoint is off the preset's origins`
    );
  }
  url.searchParams.set('digest', jwsSigningInputDigest(input.token));
  const response = await upstreamCall(egress, {
    method: 'GET',
    url: url.href,
    headers: { accept: 'application/json' },
    purpose,
    source: input.metadata.endpointSource,
    caps: UPSTREAM_OIDC_CALL_CAPS.pqcSignature,
  });
  if (response.status === 404) {
    throw invalidResponse(
      'id_token: the provider keeps no post-quantum signature for it'
    );
  }
  if (response.status !== 200) {
    throw new UpstreamOidcError(
      'upstream_unavailable',
      `${purpose}: the provider answered ${response.status}`
    );
  }
  const document = jsonObjectBody(response, purpose);
  const member = (name: string): string | undefined => {
    const value = Object.hasOwn(document, name) ? document[name] : undefined;
    return typeof value === 'string' && value.length > 0 ? value : undefined;
  };
  const pqcSignature = member('pqc_signature');
  if (pqcSignature === undefined) {
    throw invalidResponse(`${purpose}: the answer carries no pqc_signature`);
  }
  const pqcAlg = member('pqc_alg');
  const pqcHbsSignature = member('pqc_hbs_signature');
  const pqcHbsAlg = member('pqc_hbs_alg');
  return {
    pqcSignature,
    ...(pqcAlg === undefined ? {} : { pqcAlg }),
    ...(pqcHbsSignature === undefined ? {} : { pqcHbsSignature }),
    ...(pqcHbsAlg === undefined ? {} : { pqcHbsAlg }),
  };
}
