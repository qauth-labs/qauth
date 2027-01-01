import { DpopProofError } from '@qauth-labs/fastify-plugin-dpop';
import {
  InvalidDpopProofError,
  JWTInvalidError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { dpopEventReason, verifyResourceRequestProof } from './dpop-resource';
import { failureData } from './user-events';

/** The proof of a request to a protected resource of this server (RFC 9449 §7.1, #480). */

const JKT = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';

function fastifyWith(
  verifyRequest?: (...args: unknown[]) => Promise<unknown>
): FastifyInstance {
  return {
    dpop:
      verifyRequest === undefined
        ? null
        : { algorithms: ['ES256'], verifyRequest },
  } as unknown as FastifyInstance;
}

function requestWith(): FastifyRequest {
  return { headers: {}, log: { warn: vi.fn() } } as unknown as FastifyRequest;
}

describe('dpopEventReason', () => {
  it('prefixes the verifier reason and turns it into snake_case', () => {
    expect(dpopEventReason('missing-proof')).toBe('dpop_missing_proof');
    expect(dpopEventReason('replay-store-unavailable')).toBe(
      'dpop_replay_store_unavailable'
    );
    expect(dpopEventReason('htu')).toBe('dpop_htu');
  });
});

describe('verifyResourceRequestProof (RFC 9449 §7.1)', () => {
  const claims = { sub: 'user-1', clientId: 'client-1', cnf: { jkt: JKT } };

  it('checks the proof against the token hash and the bound key', async () => {
    const verifyRequest = vi.fn(async () => ({ thumbprint: JKT }));
    const request = requestWith();
    await verifyResourceRequestProof(
      fastifyWith(verifyRequest),
      request,
      'the.token',
      claims
    );
    expect(verifyRequest).toHaveBeenCalledWith(request, {
      accessToken: 'the.token',
      expectedThumbprint: JKT,
    });
  });

  it('answers a refused proof with a 401 invalid_dpop_proof, its reason kept for the event', async () => {
    const fastify = fastifyWith(async () => {
      throw new DpopProofError('ath');
    });
    const error = await verifyResourceRequestProof(
      fastify,
      requestWith(),
      't',
      claims
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(InvalidDpopProofError);
    expect((error as InvalidDpopProofError).statusCode).toBe(401);
    expect(failureData(error)).toEqual({
      error: 'invalid_dpop_proof',
      reason: 'dpop_ath',
    });
  });

  it('answers a proof under another key with invalid_token (RFC 9449 Figure 16)', async () => {
    const fastify = fastifyWith(async () => {
      throw new DpopProofError('key-mismatch');
    });
    const error = await verifyResourceRequestProof(
      fastify,
      requestWith(),
      't',
      claims
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(JWTInvalidError);
    expect(failureData(error)).toEqual({
      error: 'invalid_token',
      reason: 'dpop_key_mismatch',
    });
  });

  it('refuses every proof while the store of used ones is down, or asks the caller that wants it to try again (#1712)', async () => {
    const fastify = fastifyWith(async () => {
      throw new DpopProofError('replay-store-unavailable');
    });
    const request = requestWith();
    Object.assign(request.log, { error: vi.fn() });

    await expect(
      verifyResourceRequestProof(fastify, request, 't', claims)
    ).rejects.toMatchObject({
      name: 'InvalidDpopProofError',
      statusCode: 401,
    });
    const error = await verifyResourceRequestProof(
      fastify,
      request,
      't',
      claims,
      { outageRetryAfterSeconds: 5 }
    ).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(TemporarilyUnavailableError);
    expect(error).toMatchObject({ statusCode: 503, retryAfterSeconds: 5 });
  });

  it('lets an unexpected failure through untouched', async () => {
    const boom = new Error('boom');
    const fastify = fastifyWith(async () => {
      throw boom;
    });
    await expect(
      verifyResourceRequestProof(fastify, requestWith(), 't', claims)
    ).rejects.toBe(boom);
  });

  it('refuses a token bound to no key, or a server with DPoP off', async () => {
    const verifyRequest = vi.fn();
    await expect(
      verifyResourceRequestProof(
        fastifyWith(verifyRequest),
        requestWith(),
        't',
        {
          sub: 'u',
          clientId: 'c',
        }
      )
    ).rejects.toBeInstanceOf(JWTInvalidError);
    await expect(
      verifyResourceRequestProof(fastifyWith(), requestWith(), 't', claims)
    ).rejects.toBeInstanceOf(JWTInvalidError);
    expect(verifyRequest).not.toHaveBeenCalled();
  });
});
