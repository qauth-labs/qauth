import {
  JWS_SIGNING_INPUT_DIGEST_PATTERN,
  PQC_HBS_HEADER_ALG_MEMBER,
  PQC_HBS_SIGNATURE_MEMBER,
  PQC_HEADER_ALG_MEMBER,
  PQC_SIGNATURE_MEMBER,
} from '@qauth-labs/core-crypto';
import {
  NotFoundError,
  PqcSignatureUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT,
  readPublishedPqcSignature,
} from '../../helpers/pqc-signature-store';
import { PQC_SIGNATURE_RATE_LIMIT } from '../../helpers/realm-rate-limit';
import { requestRealm } from '../../helpers/request-realm';

/** The query of the reference endpoint: the digest of a token's JWS Signing Input. */
const querySchema = z.object({
  digest: z
    .string()
    .regex(JWS_SIGNING_INPUT_DIGEST_PATTERN)
    .describe(
      "The SHA-256 digest of the token's JWS Signing Input (the ASCII bytes `BASE64URL(header).BASE64URL(payload)`), base64url without padding: 43 characters."
    ),
});

/**
 * The answer: the members introspection hands out for a hybrid token, under
 * the carrier's names (`hybrid-constants.ts`, #1199): the ML-DSA signature,
 * and the hash-based one for a token whose set has an SLH-DSA key (#1248).
 */
const signatureSchema = z.object({
  [PQC_SIGNATURE_MEMBER]: z
    .string()
    .describe(
      "The token's detached post-quantum signature over its JWS Signing Input, base64url without padding."
    ),
  [PQC_HEADER_ALG_MEMBER]: z
    .string()
    .describe(
      "The signature's algorithm, the token's signed `pqc_alg`: `ML-DSA-65` or `ML-DSA-87`."
    ),
  [PQC_HBS_SIGNATURE_MEMBER]: z
    .string()
    .optional()
    .describe(
      "The token's hash-based (SLH-DSA) signature over the same JWS Signing Input, base64url without padding: present when the token's signed header names one."
    ),
  [PQC_HBS_HEADER_ALG_MEMBER]: z
    .string()
    .optional()
    .describe(
      "The hash-based signature's algorithm, the token's signed `pqc_hbs_alg`: `SLH-DSA-SHA2-128f`."
    ),
});

/**
 * THE REFERENCE ENDPOINT (ADR-022 §2, #1232): `GET /pqc/signature?digest=<d>`.
 *
 * A hybrid token's ML-DSA signature (ML-DSA-65, or ML-DSA-87 for a realm
 * whose pair has that partner, #1198) travels apart from the token. A
 * verifier that holds the token computes the digest of its JWS Signing Input
 * and fetches the signature here, with no credentials: the signature is not
 * secret, anyone holding the token may verify it, and a party without the
 * token cannot compute its digest. So a resource server behind an MCP client,
 * which receives the bearer token and nothing else, checks the post-quantum
 * half without introspection credentials.
 *
 * - `200` with `pqc_signature` and `pqc_alg` while the realm keeps a
 *   signature for the digest: from signing until the token's `exp`; with
 *   `pqc_hbs_signature` and `pqc_hbs_alg` too for a token whose set has an
 *   SLH-DSA key (#1248), about 29 KB in all.
 *   `Cache-Control: public, max-age=<seconds until then>, immutable`: a
 *   signature never changes for its token.
 * - `404` when it keeps none: the token was not signed hybrid in this realm,
 *   it was signed before the store moved to the digest (#1232), or it has
 *   expired. `400` for a missing or malformed `digest`. Both are problem
 *   documents (RFC 9457). No answer but a `200` may be kept by a cache: the
 *   route's `onSend` hook marks every other one `no-store`, those that the
 *   query validation and the rate limiter give before the handler runs
 *   included.
 * - `503` when the store cannot be read: an outage, never a missing
 *   signature, so a verifier does not refuse the token for it.
 *
 * It says nothing about whether the token is active: a revoked token's
 * signature stays available until it expires, and revocation is what
 * introspection reports. A miss and a hit cost one store read each, under a limit
 * of the endpoint's own per realm and client address (`PQC_SIGNATURE_RATE_LIMIT`).
 *
 * Served by the `api` role on every realm's issuer and endpoint hosts, like
 * the JWKS that holds the key the signature verifies under (`meta`). Not
 * gated on `HYBRID_SIGNING_ENABLED`, as introspection's read is not: a token
 * signed while the switch was on keeps its signature until it expires.
 */
export default async function (fastify: FastifyInstance) {
  fastify.withTypeProvider<ZodTypeProvider>().get(
    '/signature',
    {
      schema: {
        description:
          "The detached post-quantum signature of a hybrid token, by the SHA-256 digest of the token's JWS Signing Input (ADR-022). Unauthenticated. `404` when the realm keeps no signature for the digest: the token was not signed hybrid here, or it has expired. It says nothing about whether the token is active. Cacheable until the token expires.",
        tags: ['Discovery'],
        'x-qauth-stability': 'stable',
        'x-qauth-errors': [400, 404, 503],
        querystring: querySchema,
        response: { 200: signatureSchema },
      },
      config: { surface: 'meta', rateLimit: PQC_SIGNATURE_RATE_LIMIT },
      // No cache keeps an answer that is not the signature: a 503 is an
      // outage, a 404 is cheap to ask again, a 429 ends with its window. A
      // route `onSend` hook runs for every answer of the route, the 400 of
      // the query validation and the 429 of the rate limiter's `onRequest`
      // included, which the handler never sees.
      onSend: async (_request, reply, payload) => {
        if (reply.statusCode !== 200) reply.header('Cache-Control', 'no-store');
        return payload;
      },
    },
    async (request, reply) => {
      const realm = requestRealm(request);
      const nowSeconds = Date.now() / 1000;

      let published: Awaited<ReturnType<typeof readPublishedPqcSignature>>;
      try {
        published = await readPublishedPqcSignature(
          fastify,
          realm.id,
          request.query.digest,
          nowSeconds
        );
      } catch (error) {
        request.log.error(
          { event: PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT, err: error },
          'the ML-DSA-65 signature store cannot be read: the reference endpoint answers 503 until it answers'
        );
        throw new PqcSignatureUnavailableError({ cause: error });
      }
      if (published === undefined) {
        throw new NotFoundError('PQC signature', request.query.digest);
      }

      // Whole seconds, rounded down: a cache never keeps the signature past
      // the token's `exp` (RFC 9111 §5.2.2.1).
      const maxAge = Math.max(0, Math.floor(published.exp - nowSeconds));
      reply
        .header('Cache-Control', `public, max-age=${maxAge}, immutable`)
        .header('Content-Type', 'application/json; charset=utf-8');
      return {
        [PQC_SIGNATURE_MEMBER]: published.pqcSignature,
        [PQC_HEADER_ALG_MEMBER]: published.pqcAlg,
        ...(published.pqcHbsSignature === undefined ||
        published.pqcHbsAlg === undefined
          ? {}
          : {
              [PQC_HBS_SIGNATURE_MEMBER]: published.pqcHbsSignature,
              [PQC_HBS_HEADER_ALG_MEMBER]: published.pqcHbsAlg,
            }),
      };
    }
  );
}
