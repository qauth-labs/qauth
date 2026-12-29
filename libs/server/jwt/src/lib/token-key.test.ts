import {
  getSignatureBackend,
  type SignatureAlgorithm,
  signMlDsaJws,
} from '@qauth-labs/core-crypto';
import { JWTExpiredError, JWTInvalidError } from '@qauth-labs/shared-errors';
import { describe, expect, it } from 'vitest';

import { verifyIdTokenHint } from './id-token-hint';
import { verifyAccessToken } from './jwt-service';

/**
 * A plain ML-DSA token (#1241, RFC 9964) under the server's own checks: an
 * access token for a resource that asked for one, and an ID token for a
 * client that registered one, each verified with the realm's ML-DSA key of
 * its parameter set.
 */
const ENABLED: readonly SignatureAlgorithm[] = [
  'EdDSA',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
];
const ISSUER = 'https://issuer.example';

function keys(alg: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87') {
  return getSignatureBackend(alg, ENABLED).generateKeyPair();
}

function sign(
  privateKey: ReturnType<typeof keys>['privateKey'],
  typ: string,
  overrides: Record<string, unknown> = {}
): string {
  const now = Math.floor(Date.now() / 1000);
  return signMlDsaJws(
    {
      iss: ISSUER,
      sub: 'user-1',
      aud: 'https://rs.example',
      client_id: 'client-1',
      jti: 'jti-1',
      token_use: typ === 'at+jwt' ? 'access' : 'id',
      iat: now,
      exp: now + 300,
      ...overrides,
    },
    privateKey,
    { kid: 'kid-1', typ },
    { enabledSignatureAlgorithms: ENABLED }
  );
}

describe('verifyAccessToken with an ML-DSA key (#1241)', () => {
  it('verifies a plain ML-DSA-87 access token and returns its claims', async () => {
    const { privateKey, publicKey } = keys('ML-DSA-87');
    const claims = await verifyAccessToken(
      sign(privateKey, 'at+jwt'),
      publicKey,
      {
        issuer: ISSUER,
        audience: 'https://rs.example',
        requireTyp: true,
        enabledSignatureAlgorithms: ENABLED,
      }
    );
    expect(claims).toMatchObject({
      sub: 'user-1',
      clientId: 'client-1',
      iss: ISSUER,
    });
  });

  it('refuses it where the operator enabled no ML-DSA, and as an ID token', async () => {
    const { privateKey, publicKey } = keys('ML-DSA-65');
    await expect(
      verifyAccessToken(sign(privateKey, 'at+jwt'), publicKey)
    ).rejects.toThrow(JWTInvalidError);
    await expect(
      verifyAccessToken(sign(privateKey, 'at+jwt'), publicKey, {
        enabledSignatureAlgorithms: ['EdDSA', 'ML-DSA-87'],
      })
    ).rejects.toThrow(JWTInvalidError);
    await expect(
      verifyAccessToken(sign(privateKey, 'JWT'), publicKey, {
        enabledSignatureAlgorithms: ENABLED,
      })
    ).rejects.toThrow(/not an access token/);
  });

  it('reports an expired token as expired, and one of another issuer as invalid', async () => {
    const { privateKey, publicKey } = keys('ML-DSA-44');
    const past = Math.floor(Date.now() / 1000) - 600;
    await expect(
      verifyAccessToken(
        sign(privateKey, 'at+jwt', { iat: past, exp: past + 60 }),
        publicKey,
        {
          enabledSignatureAlgorithms: ENABLED,
        }
      )
    ).rejects.toThrow(JWTExpiredError);
    await expect(
      verifyAccessToken(sign(privateKey, 'at+jwt'), publicKey, {
        issuer: 'https://other.example',
        enabledSignatureAlgorithms: ENABLED,
      })
    ).rejects.toThrow(JWTInvalidError);
  });
});

describe('verifyIdTokenHint with an ML-DSA key (#1241)', () => {
  it('takes a plain ML-DSA-65 ID token, expired or not, when its set is allowed', async () => {
    const { privateKey, publicKey } = keys('ML-DSA-65');
    const past = Math.floor(Date.now() / 1000) - 600;
    const options = {
      issuer: ISSUER,
      algorithms: ['ML-DSA-65'] as const,
      enabledSignatureAlgorithms: ENABLED,
    };
    await expect(
      verifyIdTokenHint(
        sign(privateKey, 'JWT', { aud: 'client-1' }),
        publicKey,
        options
      )
    ).resolves.toMatchObject({
      sub: 'user-1',
      aud: ['client-1'],
      expired: false,
    });
    await expect(
      verifyIdTokenHint(
        sign(privateKey, 'JWT', { aud: 'client-1', iat: past, exp: past + 60 }),
        publicKey,
        options
      )
    ).resolves.toMatchObject({ expired: true });
  });

  it('refuses it when its set is not allowed, and an access token signed by the same key', async () => {
    const { privateKey, publicKey } = keys('ML-DSA-65');
    await expect(
      verifyIdTokenHint(sign(privateKey, 'JWT'), publicKey, {
        issuer: ISSUER,
        algorithms: ['EdDSA'],
        enabledSignatureAlgorithms: ENABLED,
      })
    ).rejects.toThrow(/no algorithm allowed/);
    await expect(
      verifyIdTokenHint(sign(privateKey, 'at+jwt'), publicKey, {
        issuer: ISSUER,
        enabledSignatureAlgorithms: ENABLED,
      })
    ).rejects.toThrow(/not an ID token/);
  });
});
