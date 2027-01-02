import {
  DpopProofError,
  type DpopRejectionReason,
} from '@qauth-labs/fastify-plugin-dpop';
import type { JWTPayload } from '@qauth-labs/fastify-plugin-jwt';
import {
  InvalidDpopProofError,
  JWTInvalidError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { withEventReason } from './user-events';

/**
 * The DPoP proof of a request to one of this server's own protected resources
 * (RFC 9449 §7.1, #480), and the event reason of any refused proof. Kept apart
 * from `dpop.ts`, which reads the configuration: the admin pipeline imports this.
 */

/**
 * The `reason` of a failure event for a refused proof: `dpop_` and the
 * verifier's reason in `snake_case`, such as `dpop_replayed`. The wire answer
 * names no reason.
 */
export function dpopEventReason(reason: DpopRejectionReason): string {
  return `dpop_${reason.replaceAll('-', '_')}`;
}

/**
 * Check the `DPoP` proof of a request to one of this server's protected
 * resources that came with `Authorization: DPoP <token>` (RFC 9449 §7.1): the
 * JWT plugin's `verifyDpopProof`, called by `requireJwt` after the token
 * verified.
 *
 * The proof must be for this request's method and URL, carry the token's hash
 * as `ath`, and be signed by the key the token's `cnf.jkt` names. A proof
 * under another key is `invalid_token` (the token is not bound to it, RFC 9449
 * Figure 16); any other refusal is `invalid_dpop_proof`. Both are 401 with a
 * `DPoP` challenge, and the reason goes only to the log and the event.
 *
 * While the store of used proofs does not answer, every proof is refused so. With
 * `outageRetryAfterSeconds` it is a 503 that names them instead: for a caller that
 * runs unattended and reads `invalid_dpop_proof` as final (#1691).
 */
export async function verifyResourceRequestProof(
  fastify: FastifyInstance,
  request: FastifyRequest,
  token: string,
  claims: JWTPayload,
  {
    outageRetryAfterSeconds,
  }: { readonly outageRetryAfterSeconds?: number } = {}
): Promise<void> {
  if (!fastify.dpop || claims.cnf === undefined) {
    throw new JWTInvalidError('The access token is not bound to a DPoP key');
  }
  try {
    await fastify.dpop.verifyRequest(request, {
      accessToken: token,
      expectedThumbprint: claims.cnf.jkt,
    });
  } catch (error) {
    if (!(error instanceof DpopProofError)) throw error;
    if (
      error.reason === 'replay-store-unavailable' &&
      outageRetryAfterSeconds !== undefined
    )
      throw new TemporarilyUnavailableError(outageRetryAfterSeconds, {
        reason: dpopEventReason(error.reason),
      });
    // A replay store outage refuses every proof: the server's error, not the
    // caller's.
    request.log[error.reason === 'replay-store-unavailable' ? 'error' : 'warn'](
      { reason: error.reason },
      'DPoP proof refused at a protected resource'
    );
    const refusal =
      error.reason === 'key-mismatch'
        ? new JWTInvalidError('Invalid DPoP key binding')
        : new InvalidDpopProofError(undefined, { atResource: true });
    throw withEventReason(refusal, dpopEventReason(error.reason));
  }
}
