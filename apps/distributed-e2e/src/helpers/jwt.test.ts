import { generateKeyPairSync, type KeyObject, sign } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { asJwks, decodeJws, type Jwk, verifyWithJwks } from './jwt';

function segment(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

function compactJws(
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
  signWith: (input: Buffer) => Buffer
): string {
  const input = `${segment(header)}.${segment(claims)}`;
  return `${input}.${signWith(Buffer.from(input)).toString('base64url')}`;
}

function jwkOf(key: KeyObject, kid: string): Jwk {
  return { ...key.export({ format: 'jwk' }), kid };
}

describe('verifyWithJwks', () => {
  const ed25519 = generateKeyPairSync('ed25519');
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const jwks = {
    keys: [
      jwkOf(ed25519.publicKey, 'ed'),
      jwkOf(rsa.publicKey, 'rs'),
      jwkOf(p384.publicKey, 'es'),
    ],
  };
  const claims = { iss: 'https://auth.example.com', sub: 'someone' };

  it('verifies EdDSA, RS256 and ES384 with the key the header names', () => {
    const tokens = [
      compactJws({ alg: 'EdDSA', kid: 'ed' }, claims, (input) =>
        sign(null, input, ed25519.privateKey)
      ),
      compactJws({ alg: 'RS256', kid: 'rs' }, claims, (input) =>
        sign('sha256', input, rsa.privateKey)
      ),
      compactJws({ alg: 'ES384', kid: 'es' }, claims, (input) =>
        sign('sha384', input, {
          key: p384.privateKey,
          dsaEncoding: 'ieee-p1363',
        })
      ),
    ];
    for (const token of tokens) {
      expect(verifyWithJwks(token, jwks).claims).toEqual(claims);
    }
  });

  it('refuses a token whose signature another key made', () => {
    const other = generateKeyPairSync('ed25519');
    const token = compactJws({ alg: 'EdDSA', kid: 'ed' }, claims, (input) =>
      sign(null, input, other.privateKey)
    );
    expect(() => verifyWithJwks(token, jwks)).toThrow(/does not verify/);
  });

  it('refuses a token whose claims changed after signing', () => {
    const token = compactJws({ alg: 'EdDSA', kid: 'ed' }, claims, (input) =>
      sign(null, input, ed25519.privateKey)
    );
    const [header, , signature] = token.split('.');
    const forged = `${header}.${segment({ ...claims, sub: 'someone else' })}.${signature}`;
    expect(() => verifyWithJwks(forged, jwks)).toThrow(/does not verify/);
  });

  it('refuses a kid the set does not hold, and an algorithm it does not verify', () => {
    const unknownKid = compactJws(
      { alg: 'EdDSA', kid: 'gone' },
      claims,
      (input) => sign(null, input, ed25519.privateKey)
    );
    expect(() => verifyWithJwks(unknownKid, jwks)).toThrow(/holds no key gone/);
    const none = `${segment({ alg: 'none', kid: 'ed' })}.${segment(claims)}.`;
    expect(() => verifyWithJwks(none, jwks)).toThrow(/does not verify none/);
  });
});

describe('decodeJws and asJwks', () => {
  it('refuses what is not a compact JWS or a JWKS', () => {
    expect(() => decodeJws('a.b')).toThrow(/three parts/);
    expect(() => asJwks('the answer', { keys: 'no' })).toThrow(
      /the answer is not a JWKS/
    );
    expect(asJwks('the answer', { keys: [] })).toEqual({ keys: [] });
  });
});
