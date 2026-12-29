import { createHash } from 'node:crypto';
import { inspect } from 'node:util';

import {
  decodeJwt,
  decodeProtectedHeader,
  EmbeddedJWK,
  exportJWK,
  generateKeyPair,
  jwtVerify,
} from 'jose';
import { describe, expect, it } from 'vitest';

import { dpopProof, generateDpopKey, importDpopKey, isDpopKey } from './dpop';
import { AdminConfigurationError } from './errors';

describe('a DPoP key', () => {
  it('shows its public half and thumbprint alone', async () => {
    for (const algorithm of ['ES256', 'EdDSA'] as const) {
      const key = await generateDpopKey(algorithm);
      expect(key.publicJwk).not.toHaveProperty('d');
      expect(Object.keys(key).sort()).toEqual([
        'algorithm',
        'publicJwk',
        'thumbprint',
      ]);
      expect(
        JSON.stringify(key) + inspect(key, { depth: 10, showHidden: true })
      ).not.toMatch(/"d"|\bd:/);
      expect(isDpopKey(key)).toBe(true);
    }
    expect(
      isDpopKey({ algorithm: 'ES256', publicJwk: {}, thumbprint: 'x' })
    ).toBe(false);
  });

  it('imports a private JWK, checking that its public members are its own', async () => {
    const { privateKey } = await generateKeyPair('ES256', {
      extractable: true,
    });
    const jwk = await exportJWK(privateKey);
    const key = await importDpopKey(jwk, 'ES256');
    expect(key.publicJwk).toEqual({
      kty: 'EC',
      crv: 'P-256',
      x: jwk.x,
      y: jwk.y,
    });

    const other = await exportJWK(
      (await generateKeyPair('ES256', { extractable: true })).privateKey
    );
    await expect(
      importDpopKey({ ...jwk, x: other.x, y: other.y }, 'ES256')
    ).rejects.toBeInstanceOf(AdminConfigurationError);
    const publicOnly = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
    await expect(importDpopKey(publicOnly, 'ES256')).rejects.toMatchObject({
      code: 'invalid_config',
    });
  });

  it('signs with ES256 or EdDSA alone', async () => {
    for (const algorithm of ['none', 'HS256', 'RS256', 'ES384']) {
      await expect(generateDpopKey(algorithm as never)).rejects.toMatchObject({
        code: 'unsupported_alg',
      });
    }
  });
});

describe('a DPoP proof', () => {
  it('names the method and the URL without its query or fragment, and hashes the token', async () => {
    const key = await generateDpopKey();
    const proof = await dpopProof(key, {
      method: 'GET',
      url: 'https://admin.example.com/admin/v1-rc.0/realms/r/realms?limit=2#x',
      accessToken: 'access-token-1',
      nonce: 'nonce-1',
    });
    const { payload, protectedHeader } = await jwtVerify(proof, EmbeddedJWK, {
      typ: 'dpop+jwt',
    });
    expect(protectedHeader).toEqual({
      typ: 'dpop+jwt',
      alg: 'ES256',
      jwk: key.publicJwk,
    });
    expect(payload).toMatchObject({
      htm: 'GET',
      htu: 'https://admin.example.com/admin/v1-rc.0/realms/r/realms',
      ath: createHash('sha256').update('access-token-1').digest('base64url'),
      nonce: 'nonce-1',
    });
    expect(Math.abs((payload.iat as number) - Date.now() / 1000)).toBeLessThan(
      5
    );
  });

  it('has a fresh jti each time', async () => {
    const key = await generateDpopKey('EdDSA');
    const request = {
      method: 'POST',
      url: 'https://auth.example.com/oauth/token',
    };
    const [first, second] = await Promise.all([
      dpopProof(key, request),
      dpopProof(key, request),
    ]);
    expect(decodeJwt(first).jti).not.toBe(decodeJwt(second).jti);
    expect(decodeProtectedHeader(first).alg).toBe('EdDSA');
  });

  it('refuses a key this package did not make', async () => {
    await expect(
      dpopProof(
        { algorithm: 'ES256', publicJwk: {}, thumbprint: 'x' },
        { method: 'GET', url: 'https://a.example' }
      )
    ).rejects.toMatchObject({ code: 'invalid_config' });
  });
});
