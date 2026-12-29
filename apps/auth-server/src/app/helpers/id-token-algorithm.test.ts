import { createTestSigner } from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import {
  ID_TOKEN_KEY_MISSING_REASON,
  idTokenAlgorithmProblem,
  idTokenSigningOf,
} from './id-token-algorithm';
import { failureData } from './user-events';

/**
 * The algorithm of a client's ID tokens (#1241): the one it registered, with
 * no fallback when the realm lost its key, or the realm's rule when it
 * registered none.
 */

/**
 * A realm of the memory signer, and a server whose jwt plugin signs plain
 * tokens of the `enabled` sets it holds an active key of, as the plugin does.
 */
async function realmWith(
  options: Parameters<ReturnType<typeof createTestSigner>['addRealm']>[0],
  enabled: readonly string[] = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']
) {
  const signer = createTestSigner({ refreshIntervalMs: 0, mlDsa: true });
  const realmId = await signer.addRealm(options);
  const getIdTokenSigningAlgorithms = async ({ id }: { id: string }) => {
    const keys = await signer.signer.getVerificationKeys(
      'local',
      id,
      'ml_dsa_token_signing'
    );
    return keys
      .filter(
        (key) => key.status === 'active' && enabled.includes(key.algorithm)
      )
      .map((key) => key.algorithm);
  };
  const server = {
    signer: signer.signer,
    jwtUtils: { getIdTokenSigningAlgorithms },
  } as unknown as Pick<FastifyInstance, 'signer' | 'jwtUtils'>;
  return { signer, realmId, server };
}

describe('idTokenSigningOf', () => {
  it("names no algorithm for a client that registered none: the realm's rule", async () => {
    const { server, realmId } = await realmWith({
      issuer: 'https://a.example',
    });
    expect(
      await idTokenSigningOf(server, realmId, {
        idTokenSignedResponseAlg: null,
      })
    ).toEqual({});
    expect(await idTokenSigningOf(server, realmId, {})).toEqual({});
  });

  it('names the algorithm the client registered while the realm holds its key', async () => {
    const { server, realmId } = await realmWith({
      issuer: 'https://a.example',
      es384: true,
      mlDsaTokenKeys: ['ML-DSA-65'],
    });
    expect(
      await idTokenSigningOf(server, realmId, {
        idTokenSignedResponseAlg: 'ML-DSA-65',
      })
    ).toEqual({ algorithm: 'ML-DSA-65' });
    expect(
      await idTokenSigningOf(server, realmId, {
        idTokenSignedResponseAlg: 'ES384',
      })
    ).toEqual({
      algorithm: 'ES384',
    });
  });

  it('refuses, with the reason the failure event records, once the key is gone: no fallback', async () => {
    const { server, realmId, signer } = await realmWith({
      issuer: 'https://a.example',
      mlDsaTokenKeys: ['ML-DSA-87'],
    });
    const keys = await signer.signer.getVerificationKeys(
      'local',
      realmId,
      'ml_dsa_token_signing'
    );
    const kid = keys.find((key) => key.algorithm === 'ML-DSA-87')?.kid;
    if (kid === undefined) throw new Error('no ML-DSA-87 key');
    signer.setKeyStatus(realmId, kid, 'retired');

    const error = await idTokenSigningOf(server, realmId, {
      idTokenSignedResponseAlg: 'ML-DSA-87',
    }).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(Error);
    expect(failureData(error)).toEqual({
      error: 'server_error',
      reason: ID_TOKEN_KEY_MISSING_REASON,
    });
  });

  it('refuses, before the code is spent, a set the operator mode no longer enables', async () => {
    // The realm kept its ML-DSA-65 key; SIGNING_ALGORITHM_MODE names no
    // ML-DSA set any more, so the signer would refuse the token.
    const { server, realmId } = await realmWith(
      { issuer: 'https://a.example', mlDsaTokenKeys: ['ML-DSA-65'] },
      []
    );
    const error = await idTokenSigningOf(server, realmId, {
      idTokenSignedResponseAlg: 'ML-DSA-65',
    }).catch((caught: unknown) => caught);
    expect(failureData(error)).toEqual({
      error: 'server_error',
      reason: ID_TOKEN_KEY_MISSING_REASON,
    });
  });

  it('refuses a stored value that is no ID-token algorithm, whatever keys the realm holds', async () => {
    const { server, realmId } = await realmWith({
      issuer: 'https://a.example',
    });
    for (const value of ['none', 'HS256', 'ml-dsa-65']) {
      const error = await idTokenSigningOf(server, realmId, {
        idTokenSignedResponseAlg: value,
      }).catch((caught: unknown) => caught);
      expect(failureData(error)).toEqual({
        error: 'server_error',
        reason: ID_TOKEN_KEY_MISSING_REASON,
      });
    }
  });
});

describe('idTokenAlgorithmProblem', () => {
  const fastify = {
    jwtUtils: {
      getIdTokenSigningAlgorithms: vi.fn(
        async () => ['EdDSA', 'ML-DSA-44'] as const
      ),
    },
  } as unknown as Pick<FastifyInstance, 'jwtUtils'>;

  it('passes an unset value and one the realm signs ID tokens with', async () => {
    expect(
      await idTokenAlgorithmProblem(fastify, { id: 'r' }, null)
    ).toBeUndefined();
    expect(
      await idTokenAlgorithmProblem(fastify, { id: 'r' }, undefined)
    ).toBeUndefined();
    expect(
      await idTokenAlgorithmProblem(fastify, { id: 'r' }, 'ML-DSA-44')
    ).toBeUndefined();
  });

  it('names what the realm signs with for any other value', async () => {
    expect(await idTokenAlgorithmProblem(fastify, { id: 'r' }, 'RS256')).toBe(
      'id_token_signed_response_alg must be one of the algorithms this realm signs ID tokens with: EdDSA, ML-DSA-44'
    );
  });
});
