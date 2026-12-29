import {
  createPublicKey,
  verify as nodeVerify,
  type webcrypto,
} from 'node:crypto';

import { decodeProtectedHeader } from 'jose';
import { assert, describe, expect, it } from 'vitest';

import { ML_DSA_ALGORITHMS, type MlDsaAlgorithm } from './algorithms';
import {
  getSignatureBackend,
  registerSignatureBackend,
} from './backend-registry';
import { CryptoVerificationError } from './errors';
import type { MlDsaKey } from './keys';
import {
  importPublicMlDsaJwk,
  signMlDsaJws,
  verifyMlDsaJwsWithHeader,
} from './ml-dsa-jws';

const ENABLED = ['EdDSA', ...ML_DSA_ALGORITHMS] as const;
const SELECTION = { enabledSignatureAlgorithms: ENABLED };
const ISSUER = 'https://issuer.example';

function keysOf(alg: MlDsaAlgorithm) {
  const backend = getSignatureBackend(alg, ENABLED);
  const { privateKey, publicKey } = backend.generateKeyPair();
  return { backend, privateKey, publicKey, pub: backend.exportKey(publicKey) };
}

function claims(
  overrides: Record<string, unknown> = {}
): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: ISSUER,
    sub: 'user-1',
    aud: 'client-1',
    iat: now,
    exp: now + 300,
    ...overrides,
  };
}

function sign(privateKey: MlDsaKey, payload = claims(), typ = 'JWT'): string {
  return signMlDsaJws(payload, privateKey, { kid: 'kid-1', typ }, SELECTION);
}

/** A token with its header replaced by `header`, signed again with `privateKey`. */
function withHeader(
  alg: MlDsaAlgorithm,
  privateKey: MlDsaKey,
  header: Record<string, unknown>
): string {
  const backend = getSignatureBackend(alg, ENABLED);
  const input = `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from(
    JSON.stringify(claims())
  ).toString('base64url')}`;
  const signature = backend.sign(
    privateKey,
    new Uint8Array(Buffer.from(input, 'ascii'))
  );
  return `${input}.${Buffer.from(signature).toString('base64url')}`;
}

describe.each(ML_DSA_ALGORITHMS)('a plain %s JWS (#1241)', (alg) => {
  it('names the parameter set in alg, with kid and typ, and nothing else', () => {
    const { privateKey } = keysOf(alg);
    expect(decodeProtectedHeader(sign(privateKey))).toEqual({
      alg,
      kid: 'kid-1',
      typ: 'JWT',
    });
  });

  it('verifies with OpenSSL through node:crypto, an independent implementation', () => {
    const { privateKey, pub } = keysOf(alg);
    const token = sign(privateKey);
    const [header, payload, signature] = token.split('.');
    assert.isDefined(signature);
    const publicKey = createPublicKey({
      key: { kty: 'AKP', alg, pub } as webcrypto.JsonWebKey,
      format: 'jwk',
    });
    expect(
      nodeVerify(
        null,
        Buffer.from(`${header}.${payload}`, 'ascii'),
        publicKey,
        Buffer.from(signature, 'base64url')
      )
    ).toBe(true);
  });

  it('round-trips through verifyMlDsaJwsWithHeader, with the claims and the signed header', async () => {
    const { privateKey, pub } = keysOf(alg);
    const token = sign(privateKey, claims({ nonce: 'n' }));
    const key = importPublicMlDsaJwk(
      { kty: 'AKP', alg, pub, use: 'sig' },
      alg,
      SELECTION
    );
    const verified = await verifyMlDsaJwsWithHeader(token, key, {
      ...SELECTION,
      issuer: ISSUER,
      audience: 'client-1',
    });
    expect(verified.claims).toMatchObject({ sub: 'user-1', nonce: 'n' });
    expect(verified.protectedHeader).toEqual({ alg, kid: 'kid-1', typ: 'JWT' });
  });

  it('refuses a token whose payload was changed after signing', async () => {
    const { privateKey, publicKey } = keysOf(alg);
    const [header, , signature] = sign(privateKey).split('.');
    const forged = `${header}.${Buffer.from(JSON.stringify(claims({ sub: 'admin' }))).toString('base64url')}.${signature}`;
    await expect(
      verifyMlDsaJwsWithHeader(forged, publicKey, SELECTION)
    ).rejects.toMatchObject({
      reason: 'invalid',
    });
  });
});

describe('verifyMlDsaJwsWithHeader refuses (#1241)', () => {
  it('through a registered backend whose verify rejects rather than throws', async () => {
    const { backend, privateKey, publicKey } = keysOf('ML-DSA-65');
    const token = sign(privateKey);
    registerSignatureBackend({
      ...backend,
      async verify() {
        throw new Error('the backend refused the signature');
      },
    });
    try {
      await expect(
        verifyMlDsaJwsWithHeader(token, publicKey, SELECTION)
      ).rejects.toMatchObject({
        name: 'CryptoVerificationError',
        reason: 'invalid',
      });
    } finally {
      registerSignatureBackend(backend);
    }
  });

  const { privateKey, publicKey } = keysOf('ML-DSA-65');

  it('a token whose alg is not the key parameter set, before the signature', async () => {
    const other = keysOf('ML-DSA-44');
    await expect(
      verifyMlDsaJwsWithHeader(sign(other.privateKey), publicKey, SELECTION)
    ).rejects.toThrow(/alg is not ML-DSA-65/);
  });

  it.each([
    'crit',
    'b64',
    'pqc_ver',
    'pqc_alg',
    'pqc_kid',
    'pqc_hbs_alg',
    'pqc_hbs_kid',
  ])("a header that carries '%s'", async (member) => {
    const token = withHeader('ML-DSA-65', privateKey, {
      alg: 'ML-DSA-65',
      kid: 'kid-1',
      typ: 'JWT',
      [member]: member === 'b64' ? false : ['x'],
    });
    await expect(
      verifyMlDsaJwsWithHeader(token, publicKey, SELECTION)
    ).rejects.toThrow(new RegExp(`no '${member}'`));
  });

  it('a signature of another length, and one in non-canonical base64url', async () => {
    const [header, payload, signature] = sign(privateKey).split('.');
    assert.isDefined(signature);
    await expect(
      verifyMlDsaJwsWithHeader(
        `${header}.${payload}.${signature.slice(0, -4)}`,
        publicKey,
        SELECTION
      )
    ).rejects.toThrow(/signature is 3309 bytes/);
  });

  it('an ML-DSA-87 signature with an unused bit of its last character set', async () => {
    // 4627 bytes leave four unused bits in the last character: setting one
    // reads the same bytes in a lenient decoder, a second form of one token.
    const keys87 = keysOf('ML-DSA-87');
    const [header, payload, signature] = sign(keys87.privateKey).split('.');
    assert.isDefined(signature);
    const last = signature.at(-1) ?? 'A';
    const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const flipped = alphabet[alphabet.indexOf(last) ^ 1];
    await expect(
      verifyMlDsaJwsWithHeader(
        `${header}.${payload}.${signature.slice(0, -1)}${flipped}`,
        keys87.publicKey,
        SELECTION
      )
    ).rejects.toThrow(/canonical/);
  });

  it('an expired token as expired, once its signature verified', async () => {
    const expired = sign(
      privateKey,
      claims({ exp: Math.floor(Date.now() / 1000) - 60 })
    );
    await expect(
      verifyMlDsaJwsWithHeader(expired, publicKey, SELECTION)
    ).rejects.toMatchObject({
      reason: 'expired',
    });
  });

  it("another issuer's token, and another audience", async () => {
    const token = sign(privateKey);
    await expect(
      verifyMlDsaJwsWithHeader(token, publicKey, {
        ...SELECTION,
        issuer: 'https://other',
      })
    ).rejects.toMatchObject({ reason: 'invalid' });
    await expect(
      verifyMlDsaJwsWithHeader(token, publicKey, {
        ...SELECTION,
        audience: 'client-2',
      })
    ).rejects.toMatchObject({ reason: 'invalid' });
  });

  it('a parameter set the operator did not enable, as a misconfiguration', async () => {
    await expect(
      verifyMlDsaJwsWithHeader(sign(privateKey), publicKey, {
        enabledSignatureAlgorithms: ['EdDSA'],
      })
    ).rejects.toThrow(/is not enabled/);
    expect(() =>
      signMlDsaJws(
        claims(),
        privateKey,
        { kid: 'k', typ: 'JWT' },
        {
          enabledSignatureAlgorithms: ['EdDSA'],
        }
      )
    ).toThrow(/is not enabled/);
  });
});

describe('importPublicMlDsaJwk (#1241)', () => {
  const { pub } = keysOf('ML-DSA-87');

  it('imports an AKP key pinned to its algorithm', () => {
    const key = importPublicMlDsaJwk(
      { kty: 'AKP', alg: 'ML-DSA-87', pub },
      'ML-DSA-87',
      SELECTION
    );
    expect(key.alg).toBe('ML-DSA-87');
    expect(key.kind).toBe('public');
  });

  it.each([
    ['another key type', { kty: 'OKP', alg: 'ML-DSA-87', pub }],
    ['another algorithm', { kty: 'AKP', alg: 'ML-DSA-65', pub }],
    ['no algorithm', { kty: 'AKP', pub }],
    ['an encryption key', { kty: 'AKP', alg: 'ML-DSA-87', pub, use: 'enc' }],
    ['a private member', { kty: 'AKP', alg: 'ML-DSA-87', pub, priv: 'AAAA' }],
    ['no pub', { kty: 'AKP', alg: 'ML-DSA-87' }],
    [
      'a pub of another length',
      { kty: 'AKP', alg: 'ML-DSA-87', pub: pub.slice(0, -8) },
    ],
  ])('refuses %s', (_label, jwk) => {
    expect(() => importPublicMlDsaJwk(jwk, 'ML-DSA-87', SELECTION)).toThrow(
      CryptoVerificationError
    );
  });
});
