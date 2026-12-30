import { describe, expect, it } from 'vitest';

import { slhDsaSha2128fBackend as backend } from './backends/slh-dsa';
import { CryptoVerificationError } from './errors';
import { PQC_AKP_PUBLIC_JWK_MEMBERS } from './hybrid-constants';
import { exportPublicSlhDsaJwk, importPublicSlhDsaJwk } from './slh-dsa-jwk';

const ENABLED = { enabledSignatureAlgorithms: ['SLH-DSA-SHA2-128f'] as const };

describe('SLH-DSA public keys as AKP JWKs (#1247)', () => {
  const { privateKey, publicKey } = backend.generateKeyPair();

  it('exports kty AKP, alg SLH-DSA-SHA2-128f and the 32-byte pub, with the AKP members only', () => {
    const jwk = exportPublicSlhDsaJwk(publicKey, { kid: 'slh-1' });
    expect(jwk).toEqual({
      kty: 'AKP',
      pub: backend.exportKey(publicKey),
      use: 'sig',
      alg: 'SLH-DSA-SHA2-128f',
      kid: 'slh-1',
    });
    expect(jwk.pub).toHaveLength(43);
    // The member set does not change for SLH-DSA, nor their order.
    expect(Object.keys(jwk)).toEqual([...PQC_AKP_PUBLIC_JWK_MEMBERS]);
    expect(Object.keys(exportPublicSlhDsaJwk(publicKey))).not.toContain('kid');
  });

  it('never exports a private key', () => {
    expect(() => exportPublicSlhDsaJwk(privateKey)).toThrow(
      /public SLH-DSA key/
    );
  });

  it('imports its own export, and the key verifies a signature', async () => {
    const message = new TextEncoder().encode('a.b');
    const signature = await backend.sign(privateKey, message);
    const imported = importPublicSlhDsaJwk(
      exportPublicSlhDsaJwk(publicKey),
      'SLH-DSA-SHA2-128f',
      ENABLED
    );
    expect(() => backend.verify(imported, message, signature)).not.toThrow();
  });

  it('goes through the operator allowlist', () => {
    expect(() =>
      importPublicSlhDsaJwk(
        exportPublicSlhDsaJwk(publicKey),
        'SLH-DSA-SHA2-128f',
        {
          enabledSignatureAlgorithms: ['ES384', 'ML-DSA-87'],
        }
      )
    ).toThrow(/not enabled/);
  });

  const good = () =>
    ({ ...exportPublicSlhDsaJwk(publicKey) }) as Record<string, unknown>;
  it.each([
    ['another kty', { kty: 'OKP' }],
    ['another alg', { alg: 'SLH-DSA-SHA2-128s' }],
    ['an ML-DSA alg', { alg: 'ML-DSA-65' }],
    ['an encryption use', { use: 'enc' }],
    [
      'a priv member',
      {
        priv: backend.exportKey(
          backend.generateKeyPair({ extractable: true }).privateKey
        ),
      },
    ],
    ['a d member', { d: 'AA' }],
    ['no pub', { pub: undefined }],
    ['a pub that is not base64url', { pub: `${good()['pub'] as string}=` }],
    ['a pub of 31 bytes', { pub: Buffer.alloc(31, 7).toString('base64url') }],
    ['a pub of 33 bytes', { pub: Buffer.alloc(33, 7).toString('base64url') }],
  ])('refuses a JWK with %s', (_, change) => {
    expect(() =>
      importPublicSlhDsaJwk(
        { ...good(), ...change },
        'SLH-DSA-SHA2-128f',
        ENABLED
      )
    ).toThrow(CryptoVerificationError);
  });

  it('refuses a pub whose unused trailing bits are set (not canonical)', () => {
    const pub = good()['pub'] as string;
    const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = alphabet.indexOf(pub.at(-1) ?? '');
    const alias = pub.slice(0, -1) + alphabet[last ^ 1];
    expect(
      Buffer.from(alias, 'base64url').equals(Buffer.from(pub, 'base64url'))
    ).toBe(true);
    expect(() =>
      importPublicSlhDsaJwk(
        { ...good(), pub: alias },
        'SLH-DSA-SHA2-128f',
        ENABLED
      )
    ).toThrow(/canonical/);
  });
});
