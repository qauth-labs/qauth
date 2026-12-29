import { exportJWK, exportPKCS8, exportSPKI } from 'jose';
import { describe, expect, it } from 'vitest';

import {
  exportPublicSigningJwk,
  generateSigningKeyPair,
  importPrivateSigningKey,
  importPublicSigningJwk,
  importPublicSigningKey,
  RSA_SIGNING_KEY_MODULUS_BITS,
} from './key-management';

describe('generateSigningKeyPair (EdDSA)', () => {
  it('generates a public/private key pair', async () => {
    const pair = await generateSigningKeyPair('EdDSA');
    expect(pair).toHaveProperty('privateKey');
    expect(pair).toHaveProperty('publicKey');
  });

  it('generates a distinct pair on each call', async () => {
    const a = await generateSigningKeyPair('EdDSA');
    const b = await generateSigningKeyPair('EdDSA');
    expect(a.privateKey).not.toBe(b.privateKey);
    expect(a.publicKey).not.toBe(b.publicKey);
  });

  it('generates a non-extractable private key by default', async () => {
    const { privateKey } = await generateSigningKeyPair('EdDSA');
    expect(privateKey.extractable).toBe(false);
  });

  it('honours extractable=true so the key can be exported', async () => {
    const { privateKey } = await generateSigningKeyPair('EdDSA', {
      extractable: true,
    });
    expect(privateKey.extractable).toBe(true);
    await expect(exportPKCS8(privateKey)).resolves.toContain(
      'BEGIN PRIVATE KEY'
    );
  });
});

describe('generateSigningKeyPair (RS256)', () => {
  it("generates a 3072-bit modulus, not jose's 2048-bit default (#1251)", async () => {
    expect(RSA_SIGNING_KEY_MODULUS_BITS).toBe(3072);
    const { publicKey } = await generateSigningKeyPair('RS256');
    expect(publicKey.algorithm).toMatchObject({ modulusLength: 3072 });
    const { n } = await exportJWK(publicKey);
    // Base64urlUInt: the minimum number of octets (RFC 7518 §2).
    expect(Buffer.from(n ?? '', 'base64url')).toHaveLength(3072 / 8);
  });
});

describe('importPrivateSigningKey / importPublicSigningKey (EdDSA)', () => {
  it('round-trips an exported PEM key pair', async () => {
    const { privateKey, publicKey } = await generateSigningKeyPair('EdDSA', {
      extractable: true,
    });
    const privatePem = await exportPKCS8(privateKey);
    const publicPem = await exportSPKI(publicKey);

    const importedPrivate = await importPrivateSigningKey(privatePem, 'EdDSA');
    const importedPublic = await importPublicSigningKey(publicPem, 'EdDSA');

    expect(importedPrivate).toBeDefined();
    expect(importedPublic).toBeDefined();
  });

  it('rejects a malformed private key PEM', async () => {
    await expect(
      importPrivateSigningKey('not-a-pem', 'EdDSA')
    ).rejects.toThrow();
  });

  it('rejects a malformed public key PEM', async () => {
    await expect(
      importPublicSigningKey('not-a-pem', 'EdDSA')
    ).rejects.toThrow();
  });
});

describe('ES384 keys (#1245)', () => {
  it('generates a P-384 pair whose public JWK is an ES384 key', async () => {
    const { privateKey, publicKey } = await generateSigningKeyPair('ES384', {
      extractable: true,
    });
    expect(privateKey.type).toBe('private');
    expect(publicKey.algorithm).toMatchObject({
      name: 'ECDSA',
      namedCurve: 'P-384',
    });
    const jwk = await exportPublicSigningJwk(publicKey, {
      alg: 'ES384',
      kid: 'p384-1',
    });
    expect(jwk).toMatchObject({
      kty: 'EC',
      crv: 'P-384',
      alg: 'ES384',
      use: 'sig',
      kid: 'p384-1',
    });
    expect(jwk['d']).toBeUndefined();
  });

  it('round-trips a P-384 key through PKCS#8 and SPKI', async () => {
    const { privateKey, publicKey } = await generateSigningKeyPair('ES384', {
      extractable: true,
    });
    const imported = await importPrivateSigningKey(
      await exportPKCS8(privateKey),
      'ES384'
    );
    expect(imported.algorithm).toMatchObject({
      name: 'ECDSA',
      namedCurve: 'P-384',
    });
    const importedPublic = await importPublicSigningKey(
      await exportSPKI(publicKey),
      'ES384'
    );
    expect(importedPublic.type).toBe('public');
  });

  it('imports a P-384 JWK for ES384, and refuses a P-256 one or an ES256-labelled one', async () => {
    const p384 = await generateSigningKeyPair('ES384', { extractable: true });
    const jwk = await exportJWK(p384.publicKey);
    await expect(importPublicSigningJwk(jwk, 'ES384')).resolves.toMatchObject({
      type: 'public',
    });
    await expect(
      importPublicSigningJwk({ ...jwk, alg: 'ES256' }, 'ES384')
    ).rejects.toThrow(
      "JWK declares alg 'ES256' but is being imported as 'ES384'."
    );
    const p256 = await generateSigningKeyPair('ES256', { extractable: true });
    await expect(
      importPublicSigningJwk(await exportJWK(p256.publicKey), 'ES384')
    ).rejects.toThrow("JWK 'crv' must be 'P-384' for ES384, got 'P-256'.");
    // And the other way: a P-384 key is never an ES256 key.
    await expect(importPublicSigningJwk(jwk, 'ES256')).rejects.toThrow(
      "JWK 'crv' must be 'P-256' for ES256, got 'P-384'."
    );
  });
});
