import { DpopProofError } from '@qauth-labs/fastify-plugin-dpop';
import {
  InvalidDpopProofError,
  TemporarilyUnavailableError,
  UseDpopNonceError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// Only the Authority Tree's switch is read here.
const { ENV } = vi.hoisted(() => ({ ENV: { AUTHORITY_TREE_ENABLED: false } }));
vi.mock('../../config/env', () => ({ env: ENV }));

import {
  dpopRefusalError,
  readAuthorizationDpopJkt,
  verifyTokenRequestProof,
} from './dpop';

/** DPoP-bound tokens (RFC 9449, #480): the app's side of the shared verifier. */

const JKT = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';

/** An agent type whose row does not say that it sends proofs (ADR-014 §3, #1691). */
const AGENT_TYPE = {
  isAgent: true,
  maxAgentMode: 'readonly',
  dpopBoundAccessTokens: false,
};

beforeEach(() => {
  ENV.AUTHORITY_TREE_ENABLED = false;
});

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

function requestWith(headers: Record<string, string> = {}): FastifyRequest {
  return { headers, log: { warn: vi.fn() } } as unknown as FastifyRequest;
}

describe('dpopRefusalError', () => {
  it('answers a nonce refusal with use_dpop_nonce and the nonce, any other with invalid_dpop_proof', () => {
    for (const reason of ['nonce-required', 'nonce-invalid'] as const) {
      const refused = dpopRefusalError(new DpopProofError(reason, 'fresh'));
      expect(refused).toBeInstanceOf(UseDpopNonceError);
      expect(refused).toMatchObject({
        message: 'use_dpop_nonce',
        statusCode: 400,
        nonce: 'fresh',
      });
    }
    const refused = dpopRefusalError(new DpopProofError('replayed'));
    expect(refused).toBeInstanceOf(InvalidDpopProofError);
    expect(refused).toMatchObject({
      message: 'invalid_dpop_proof',
      statusCode: 400,
    });
  });
});

describe('dpopRefusalError, while the store of used proofs does not answer', () => {
  const refusal = new DpopProofError('replay-store-unavailable');

  it('tells an agent type of the Authority Tree to try again (#1691)', () => {
    ENV.AUTHORITY_TREE_ENABLED = true;
    const refused = dpopRefusalError(refusal, AGENT_TYPE);
    expect(refused).toBeInstanceOf(TemporarilyUnavailableError);
    expect(refused).toMatchObject({ statusCode: 503, retryAfterSeconds: 5 });
    // Any other refusal of its proof is what every client is told.
    expect(
      dpopRefusalError(new DpopProofError('replayed'), AGENT_TYPE)
    ).toBeInstanceOf(InvalidDpopProofError);
  });

  it('tells every other client invalid_dpop_proof', () => {
    expect(dpopRefusalError(refusal, AGENT_TYPE)).toBeInstanceOf(
      InvalidDpopProofError
    );
    ENV.AUTHORITY_TREE_ENABLED = true;
    for (const client of [undefined, { ...AGENT_TYPE, maxAgentMode: null }])
      expect(dpopRefusalError(refusal, client)).toBeInstanceOf(
        InvalidDpopProofError
      );
  });
});

describe('verifyTokenRequestProof (RFC 9449 §5)', () => {
  /** A reply that records the headers set on it. */
  function replyWith() {
    const headers: Record<string, unknown> = {};
    const header = vi.fn((name: string, value: unknown) => {
      headers[name] = value;
    });
    return { headers, header } as unknown as {
      headers: typeof headers;
      header: never;
    };
  }

  it('reads no header while DPoP is off, even for a DPoP-bound client', async () => {
    await expect(
      verifyTokenRequestProof(
        fastifyWith(),
        requestWith({ dpop: 'x' }),
        replyWith(),
        {
          dpopBoundAccessTokens: true,
        }
      )
    ).resolves.toBeUndefined();
  });

  it('checks nothing when the request has no proof and the client is not DPoP-bound', async () => {
    const verifyRequest = vi.fn();
    await expect(
      verifyTokenRequestProof(
        fastifyWith(verifyRequest),
        requestWith(),
        replyWith(),
        {}
      )
    ).resolves.toBeUndefined();
    expect(verifyRequest).not.toHaveBeenCalled();
  });

  it('checks a proof the request carries and returns its key thumbprint', async () => {
    const verifyRequest = vi.fn(async () => ({ thumbprint: JKT }));
    const request = requestWith({ dpop: 'proof' });
    const reply = replyWith();
    await expect(
      verifyTokenRequestProof(fastifyWith(verifyRequest), request, reply, {
        firstPartyProfile: null,
      })
    ).resolves.toBe(JKT);
    // No access token and no expected key at the token endpoint; no nonce for
    // a client that is not native_backend, and none handed out (RFC 9449 §11.3).
    expect(verifyRequest).toHaveBeenCalledWith(request, {
      requireNonce: false,
    });
    expect(reply.headers).toEqual({});
  });

  it('requires a proof from a DPoP-bound client: the verifier refuses the missing one', async () => {
    const verifyRequest = vi.fn(async () => {
      throw new DpopProofError('missing-proof');
    });
    await expect(
      verifyTokenRequestProof(
        fastifyWith(verifyRequest),
        requestWith(),
        replyWith(),
        {
          dpopBoundAccessTokens: true,
        }
      )
    ).rejects.toMatchObject({ reason: 'missing-proof' });
    expect(verifyRequest).toHaveBeenCalledTimes(1);
  });

  it('requires a nonce of a native_backend client, switched off or not, and answers the next one', async () => {
    const verifyRequest = vi.fn(async () => ({
      thumbprint: JKT,
      nextNonce: 'next',
    }));
    for (const dpopBoundAccessTokens of [true, false]) {
      const request = requestWith({ dpop: 'proof' });
      const reply = replyWith();
      await expect(
        verifyTokenRequestProof(fastifyWith(verifyRequest), request, reply, {
          dpopBoundAccessTokens,
          firstPartyProfile: 'native_backend',
        })
      ).resolves.toBe(JKT);
      expect(verifyRequest).toHaveBeenLastCalledWith(request, {
        requireNonce: true,
      });
      expect(reply.headers).toEqual({ 'DPoP-Nonce': 'next' });
    }
  });

  it('requires a proof with a nonce of an agent type while the Authority Tree is on, whatever its row says (RFC 9449 §11.3, #1691)', async () => {
    const verifyRequest = vi.fn(async () => ({
      thumbprint: JKT,
      nextNonce: 'next',
    }));
    const check = (client: object) =>
      verifyTokenRequestProof(
        fastifyWith(verifyRequest),
        requestWith(),
        replyWith(),
        client
      );

    await expect(check(AGENT_TYPE)).resolves.toBeUndefined();
    ENV.AUTHORITY_TREE_ENABLED = true;
    for (const maxAgentMode of [null, 'a-mode-of-a-later-release'])
      await expect(
        check({ ...AGENT_TYPE, maxAgentMode })
      ).resolves.toBeUndefined();
    expect(verifyRequest).not.toHaveBeenCalled();

    await expect(check(AGENT_TYPE)).resolves.toBe(JKT);
    expect(verifyRequest).toHaveBeenCalledExactlyOnceWith(expect.anything(), {
      requireNonce: true,
    });
  });
});

describe('readAuthorizationDpopJkt (RFC 9449 §10)', () => {
  const on = fastifyWith(async () => ({ thumbprint: JKT }));

  it('binds a SHA-256 thumbprint while DPoP is on', () => {
    expect(readAuthorizationDpopJkt(on, JKT)).toEqual({
      kind: 'bound',
      jkt: JKT,
    });
  });

  it('is unbound without the parameter, or with DPoP off whatever its value', () => {
    expect(readAuthorizationDpopJkt(on, undefined)).toEqual({
      kind: 'unbound',
    });
    for (const value of [
      JKT,
      'not a thumbprint',
      [JKT, JKT],
      'x'.repeat(5000),
      42,
    ]) {
      expect(readAuthorizationDpopJkt(fastifyWith(), value)).toEqual({
        kind: 'unbound',
      });
    }
  });

  it('refuses a repeated or non-string value while DPoP is on', () => {
    expect(readAuthorizationDpopJkt(on, [JKT, JKT])).toEqual({
      kind: 'malformed',
    });
    expect(readAuthorizationDpopJkt(on, [JKT])).toEqual({ kind: 'malformed' });
    expect(readAuthorizationDpopJkt(on, 42)).toEqual({ kind: 'malformed' });
  });

  it.each([
    ['empty', ''],
    ['padded', `${JKT.slice(0, 42)}=`],
    ['standard base64', `${JKT.slice(0, 42)}+`],
    ['too short', JKT.slice(0, 42)],
    ['too long', `${JKT}A`],
  ])('refuses a %s value while DPoP is on', (_name, value) => {
    expect(readAuthorizationDpopJkt(on, value)).toEqual({ kind: 'malformed' });
  });
});
