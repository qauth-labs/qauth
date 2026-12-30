import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
} from 'node:crypto';

import {
  deriveMlDsaPublicKey,
  getSignatureBackend,
  type SignatureAlgorithm,
} from '@qauth-labs/core-crypto';
import { InvalidConfigurationError } from '@qauth-labs/shared-errors';
import { calculateJwkThumbprint } from 'jose';
import { assert, describe, expect, it } from 'vitest';

import { isZeroed, recordPrivateKeyExports } from '../testing/key-exports';
import {
  type EnvironmentKeySource,
  MIN_RSA_MODULUS_BITS,
  prepareEnvironmentKeys,
} from './environment-keys';

const ED25519_ONLY: readonly SignatureAlgorithm[] = ['EdDSA'];
const HYBRID_CAPABLE: readonly SignatureAlgorithm[] = ['EdDSA', 'ML-DSA-65'];

function pemPair(type: 'ed25519' | 'rsa', modulusLength = 2048) {
  const { privateKey, publicKey } =
    type === 'ed25519'
      ? generateKeyPairSync('ed25519')
      : generateKeyPairSync('rsa', { modulusLength });
  return {
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

function source(value: string, ...variables: string[]): EnvironmentKeySource {
  return { value, variables };
}

/** The refusal of `promise`, which must be an `InvalidConfigurationError`. */
async function refusal(
  promise: Promise<unknown>
): Promise<InvalidConfigurationError> {
  const error = await promise.then(
    () => undefined,
    (reason: unknown) => reason
  );
  expect(error).toBeInstanceOf(InvalidConfigurationError);
  return error as InvalidConfigurationError;
}

const ED25519 = pemPair('ed25519');
const RSA = pemPair('rsa');
const SEED = randomBytes(32).toString('base64url');

describe('prepareEnvironmentKeys — Ed25519', () => {
  it('derives the public key with node:crypto and names the key by its thumbprint', async () => {
    const [key] = await prepareEnvironmentKeys(
      {
        ed25519: { privateKey: source(ED25519.privateKey, 'JWT_PRIVATE_KEY') },
      },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(key);

    const expectedJwk = createPublicKey(ED25519.publicKey).export({
      format: 'jwk',
    });
    const thumbprint = await calculateJwkThumbprint(expectedJwk, 'sha256');
    expect(key).toMatchObject({
      purpose: 'token_signing',
      algorithm: 'EdDSA',
      kid: thumbprint,
      thumbprint,
      variables: ['JWT_PRIVATE_KEY'],
    });
    expect(key.publicJwk).toEqual({
      ...expectedJwk,
      alg: 'EdDSA',
      use: 'sig',
      kid: thumbprint,
    });
    expect(key.publicJwk).not.toHaveProperty('d');
  });

  it('keeps the private key as PKCS#8 DER, the form a generated key is sealed in', async () => {
    const [key] = await prepareEnvironmentKeys(
      {
        ed25519: { privateKey: source(ED25519.privateKey, 'JWT_PRIVATE_KEY') },
      },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(key);

    const reimported = createPrivateKey({
      key: key.material,
      format: 'der',
      type: 'pkcs8',
    });
    expect(reimported.equals(createPrivateKey(ED25519.privateKey))).toBe(true);
  });

  it('accepts JWT_PUBLIC_KEY when it is the public half, and lists its variable', async () => {
    const [key] = await prepareEnvironmentKeys(
      {
        ed25519: {
          privateKey: source(ED25519.privateKey, 'JWT_PRIVATE_KEY_PATH'),
          publicKey: source(ED25519.publicKey, 'JWT_PUBLIC_KEY'),
        },
      },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(key);

    expect(key.variables).toEqual(['JWT_PRIVATE_KEY_PATH', 'JWT_PUBLIC_KEY']);
  });

  it('refuses a JWT_PUBLIC_KEY that is not the public half, naming both variables', async () => {
    const other = pemPair('ed25519');

    const error = await refusal(
      prepareEnvironmentKeys(
        {
          ed25519: {
            privateKey: source(ED25519.privateKey, 'JWT_PRIVATE_KEY'),
            publicKey: source(other.publicKey, 'JWT_PUBLIC_KEY'),
          },
        },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );

    expect(error.message).toContain(
      'JWT_PUBLIC_KEY does not match JWT_PRIVATE_KEY'
    );
    expect(error.message).not.toContain('BEGIN');
    expect(error.details).toEqual({ variables: ['JWT_PUBLIC_KEY'] });
  });

  it('refuses a value that is not a PEM key without quoting it', async () => {
    const error = await refusal(
      prepareEnvironmentKeys(
        {
          ed25519: {
            privateKey: source(
              'not-a-key-but-a-secret-value',
              'JWT_PRIVATE_KEY'
            ),
          },
        },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );

    expect(error.message).toContain(
      'JWT_PRIVATE_KEY does not hold a private key'
    );
    expect(error.message).not.toContain('not-a-key-but-a-secret-value');
  });

  it('refuses an RSA key where an Ed25519 key belongs', async () => {
    const error = await refusal(
      prepareEnvironmentKeys(
        { ed25519: { privateKey: source(RSA.privateKey, 'JWT_PRIVATE_KEY') } },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );

    expect(error.message).toBe(
      'JWT_PRIVATE_KEY must hold an Ed25519 or EC P-384 private key.'
    );
  });
});

describe('prepareEnvironmentKeys — P-384 (#1245)', () => {
  const p384 = generateKeyPairSync('ec', { namedCurve: 'P-384' });
  const P384_PKCS8 = p384.privateKey
    .export({ type: 'pkcs8', format: 'pem' })
    .toString();
  const P384_SEC1 = p384.privateKey
    .export({ type: 'sec1', format: 'pem' })
    .toString();

  it("reads a P-384 JWT_PRIVATE_KEY as the realm's ES384 token key", async () => {
    const [key] = await prepareEnvironmentKeys(
      { ed25519: { privateKey: source(P384_PKCS8, 'JWT_PRIVATE_KEY') } },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(key);

    const expectedJwk = p384.publicKey.export({ format: 'jwk' });
    const thumbprint = await calculateJwkThumbprint(expectedJwk, 'sha256');
    expect(key).toMatchObject({
      purpose: 'token_signing',
      algorithm: 'ES384',
      kid: thumbprint,
      thumbprint,
      publicJwk: {
        ...expectedJwk,
        kty: 'EC',
        crv: 'P-384',
        alg: 'ES384',
        use: 'sig',
      },
      variables: ['JWT_PRIVATE_KEY'],
    });
    expect(key.publicJwk).not.toHaveProperty('d');
    const stored = createPrivateKey({
      key: key.material,
      format: 'der',
      type: 'pkcs8',
    });
    expect(stored.asymmetricKeyDetails?.namedCurve).toBe('secp384r1');
  });

  it('takes a SEC1 PEM P-384 key and stores it as PKCS#8', async () => {
    const [fromSec1] = await prepareEnvironmentKeys(
      { ed25519: { privateKey: source(P384_SEC1, 'JWT_PRIVATE_KEY') } },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(fromSec1);
    const [fromPkcs8] = await prepareEnvironmentKeys(
      { ed25519: { privateKey: source(P384_PKCS8, 'JWT_PRIVATE_KEY') } },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(fromPkcs8);

    expect(fromSec1.kid).toBe(fromPkcs8.kid);
    expect(fromSec1.material.equals(fromPkcs8.material)).toBe(true);
  });

  it('checks a configured JWT_PUBLIC_KEY against the P-384 key', async () => {
    const other = generateKeyPairSync('ec', { namedCurve: 'P-384' })
      .publicKey.export({ type: 'spki', format: 'pem' })
      .toString();
    const error = await refusal(
      prepareEnvironmentKeys(
        {
          ed25519: {
            privateKey: source(P384_PKCS8, 'JWT_PRIVATE_KEY'),
            publicKey: source(other, 'JWT_PUBLIC_KEY'),
          },
        },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );

    expect(error.message).toContain(
      'JWT_PUBLIC_KEY does not match JWT_PRIVATE_KEY'
    );
  });

  it.each(['P-256', 'P-521'] as const)(
    'refuses a %s key: ES384 is P-384',
    async (namedCurve) => {
      const pem = generateKeyPairSync('ec', { namedCurve })
        .privateKey.export({ type: 'pkcs8', format: 'pem' })
        .toString();

      const error = await refusal(
        prepareEnvironmentKeys(
          { ed25519: { privateKey: source(pem, 'JWT_PRIVATE_KEY') } },
          { enabledSignatureAlgorithms: ED25519_ONLY }
        )
      );

      expect(error.message).toBe(
        'JWT_PRIVATE_KEY must hold an Ed25519 or EC P-384 private key.'
      );
      expect(error.details).toMatchObject({ keyType: 'ec' });
    }
  );

  it('refuses a P-384 key in JWT_RS256_PRIVATE_KEY', async () => {
    const error = await refusal(
      prepareEnvironmentKeys(
        { rs256: { privateKey: source(P384_PKCS8, 'JWT_RS256_PRIVATE_KEY') } },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );

    expect(error.message).toBe(
      'JWT_RS256_PRIVATE_KEY must hold an RSA private key.'
    );
  });
});

describe('prepareEnvironmentKeys — RS256', () => {
  it('keeps a configured kid', async () => {
    const [key] = await prepareEnvironmentKeys(
      {
        rs256: {
          privateKey: source(RSA.privateKey, 'JWT_RS256_PRIVATE_KEY'),
          kid: source('rsa-2026', 'JWT_RS256_KID'),
        },
      },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(key);

    const expectedJwk = createPublicKey(RSA.publicKey).export({
      format: 'jwk',
    });
    expect(key).toMatchObject({
      algorithm: 'RS256',
      kid: 'rsa-2026',
      thumbprint: await calculateJwkThumbprint(expectedJwk, 'sha256'),
      variables: ['JWT_RS256_PRIVATE_KEY', 'JWT_RS256_KID'],
    });
    expect(key.publicJwk).toEqual({
      ...expectedJwk,
      alg: 'RS256',
      use: 'sig',
      kid: 'rsa-2026',
    });
  });

  it('names the key by its thumbprint when no kid is configured', async () => {
    const [key] = await prepareEnvironmentKeys(
      {
        rs256: { privateKey: source(RSA.privateKey, 'JWT_RS256_PRIVATE_KEY') },
      },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(key);

    expect(key.kid).toBe(key.thumbprint);
  });

  it('accepts an RSA key in PKCS#1 PEM and stores it as PKCS#8, as operate/keys says', async () => {
    const pkcs1 = createPrivateKey(RSA.privateKey).export({
      type: 'pkcs1',
      format: 'pem',
    });
    expect(pkcs1.toString()).toMatch(/^-----BEGIN RSA PRIVATE KEY-----/);

    const [key] = await prepareEnvironmentKeys(
      {
        rs256: {
          privateKey: source(pkcs1.toString(), 'JWT_RS256_PRIVATE_KEY'),
        },
      },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(key);

    expect(Buffer.from(key.material)).toEqual(
      createPrivateKey(RSA.privateKey).export({ type: 'pkcs8', format: 'der' })
    );
    expect(key.publicJwk).toMatchObject(
      createPublicKey(RSA.publicKey).export({ format: 'jwk' })
    );
  });

  it(`refuses an RSA key shorter than ${MIN_RSA_MODULUS_BITS} bits`, async () => {
    const short = pemPair('rsa', 1024);

    const error = await refusal(
      prepareEnvironmentKeys(
        {
          rs256: {
            privateKey: source(short.privateKey, 'JWT_RS256_PRIVATE_KEY'),
          },
        },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );

    expect(error.details).toEqual({
      variables: ['JWT_RS256_PRIVATE_KEY'],
      bits: 1024,
    });
  });

  it('refuses a JWT_RS256_PUBLIC_KEY that is not the public half', async () => {
    const error = await refusal(
      prepareEnvironmentKeys(
        {
          rs256: {
            privateKey: source(RSA.privateKey, 'JWT_RS256_PRIVATE_KEY'),
            publicKey: source(pemPair('rsa').publicKey, 'JWT_RS256_PUBLIC_KEY'),
          },
        },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );

    expect(error.message).toContain(
      'JWT_RS256_PUBLIC_KEY does not match JWT_RS256_PRIVATE_KEY'
    );
  });

  it('refuses an empty configured kid', async () => {
    const error = await refusal(
      prepareEnvironmentKeys(
        {
          rs256: {
            privateKey: source(RSA.privateKey, 'JWT_RS256_PRIVATE_KEY'),
            kid: source('  ', 'JWT_RS256_KID'),
          },
        },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );

    expect(error.details).toEqual({ variables: ['JWT_RS256_KID'] });
  });
});

describe('prepareEnvironmentKeys — ML-DSA-65', () => {
  it('derives the AKP public key from the seed and keeps a configured kid', async () => {
    const [key] = await prepareEnvironmentKeys(
      {
        mlDsa: {
          seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY'),
          kid: source('pq-1', 'JWT_MLDSA_KID'),
        },
      },
      { enabledSignatureAlgorithms: HYBRID_CAPABLE }
    );
    assert.isDefined(key);

    const backend = getSignatureBackend('ML-DSA-65', HYBRID_CAPABLE);
    const pub = backend.exportKey(
      deriveMlDsaPublicKey(backend.importKey(SEED, 'private'))
    );
    expect(key).toMatchObject({ algorithm: 'ML-DSA-65', kid: 'pq-1' });
    expect(key.publicJwk).toEqual({
      kty: 'AKP',
      pub,
      use: 'sig',
      alg: 'ML-DSA-65',
      kid: 'pq-1',
    });
    expect(key.thumbprint).toBe(
      await calculateJwkThumbprint(
        { kty: 'AKP', alg: 'ML-DSA-65', pub },
        'sha256'
      )
    );
    expect(key.material).toEqual(Buffer.from(SEED, 'base64url'));
  });

  it('refuses a seed that is not 32 bytes of base64url', async () => {
    const error = await refusal(
      prepareEnvironmentKeys(
        { mlDsa: { seed: source('c2hvcnQ', 'JWT_MLDSA_PRIVATE_KEY') } },
        { enabledSignatureAlgorithms: HYBRID_CAPABLE }
      )
    );

    expect(error.details).toEqual({ variables: ['JWT_MLDSA_PRIVATE_KEY'] });
  });

  it('accepts a padded seed and refuses one with padding before its end', async () => {
    const [padded] = await prepareEnvironmentKeys(
      { mlDsa: { seed: source(`${SEED}=`, 'JWT_MLDSA_PRIVATE_KEY') } },
      { enabledSignatureAlgorithms: HYBRID_CAPABLE }
    );
    assert.isDefined(padded);
    expect(padded.material).toEqual(Buffer.from(SEED, 'base64url'));

    const error = await refusal(
      prepareEnvironmentKeys(
        // Decoding stops at the first `=`, so this passes the length check and
        // reaches the padding check, where `/=+$/` backtracked for seconds.
        {
          mlDsa: {
            seed: source(
              `${SEED}${'='.repeat(100_000)}x`,
              'JWT_MLDSA_PRIVATE_KEY'
            ),
          },
        },
        { enabledSignatureAlgorithms: HYBRID_CAPABLE }
      )
    );
    expect(error.details).toEqual({ variables: ['JWT_MLDSA_PRIVATE_KEY'] });
  });

  it('needs SIGNING_ALGORITHM_MODE to enable ML-DSA-65', async () => {
    await expect(
      prepareEnvironmentKeys(
        { mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') } },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    ).rejects.toThrow();
  });
});

describe('prepareEnvironmentKeys — cookie secret', () => {
  it('keeps the UTF-8 bytes of the secret under a random kid', async () => {
    const secret = 'a-session-cookie-secret-of-at-least-32-characters';
    const [first] = await prepareEnvironmentKeys(
      { cookieSecret: source(secret, 'SESSION_COOKIE_SECRET') },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(first);
    const [second] = await prepareEnvironmentKeys(
      { cookieSecret: source(secret, 'SESSION_COOKIE_SECRET') },
      { enabledSignatureAlgorithms: ED25519_ONLY }
    );
    assert.isDefined(second);

    expect(first).toMatchObject({
      purpose: 'cookie_hmac',
      algorithm: 'HS256',
      thumbprint: null,
      variables: ['SESSION_COOKIE_SECRET'],
    });
    expect(first.publicJwk).toBeUndefined();
    expect(first.material.toString('utf8')).toBe(secret);
    expect(first.kid).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(second.kid).not.toBe(first.kid);
  });
});

describe('prepareEnvironmentKeys — OID4VP verifier key (#546)', () => {
  const VARIABLE = 'OID4VP_VERIFIER_SIGNING_KEY';

  it.each(['pkcs8', 'sec1'] as const)(
    'stores a %s P-256 key as PKCS#8 under its thumbprint',
    async (type) => {
      const { privateKey, publicKey } = generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
      });
      const pem = privateKey.export({ type, format: 'pem' }).toString();

      const [key] = await prepareEnvironmentKeys(
        { oid4vpRequestSigning: { privateKey: source(pem, VARIABLE) } },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      );
      assert.isDefined(key);

      const jwk = publicKey.export({ format: 'jwk' });
      const thumbprint = await calculateJwkThumbprint(jwk as never, 'sha256');
      expect(key).toMatchObject({
        purpose: 'oid4vp_request_signing',
        algorithm: 'ES256',
        kid: thumbprint,
        thumbprint,
        variables: [VARIABLE],
      });
      expect(key.publicJwk).toEqual({
        ...jwk,
        alg: 'ES256',
        use: 'sig',
        kid: thumbprint,
      });
      expect(key.publicJwk).not.toHaveProperty('d');
      expect(
        createPrivateKey({
          key: key.material,
          format: 'der',
          type: 'pkcs8',
        }).equals(privateKey)
      ).toBe(true);
    }
  );

  it.each([
    ['an Ed25519 key', ED25519.privateKey],
    ['an RSA key', RSA.privateKey],
    [
      'a P-384 key',
      generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
        .privateKey.export({ type: 'pkcs8', format: 'pem' })
        .toString(),
    ],
  ])('refuses %s, naming the variable', async (_case, pem) => {
    const error = await refusal(
      prepareEnvironmentKeys(
        {
          oid4vpRequestSigning: { privateKey: source(pem, `${VARIABLE}_PATH`) },
        },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );
    expect(error.message).toContain(`${VARIABLE}_PATH must hold an EC P-256`);
  });

  it('refuses a value that is not a PEM key without quoting it', async () => {
    const value = 'not-a-key-but-a-secret-looking-value';
    const error = await refusal(
      prepareEnvironmentKeys(
        { oid4vpRequestSigning: { privateKey: source(value, VARIABLE) } },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      )
    );
    expect(error.message).toContain(VARIABLE);
    expect(
      JSON.stringify({ message: error.message, details: error.details })
    ).not.toContain(value);
  });
});

describe('prepareEnvironmentKeys — every key', () => {
  it('returns the keys in a fixed order', async () => {
    const keys = await prepareEnvironmentKeys(
      {
        cookieSecret: source('x'.repeat(40), 'SESSION_COOKIE_SECRET'),
        mlDsa: { seed: source(SEED, 'JWT_MLDSA_PRIVATE_KEY') },
        rs256: { privateKey: source(RSA.privateKey, 'JWT_RS256_PRIVATE_KEY') },
        ed25519: { privateKey: source(ED25519.privateKey, 'JWT_PRIVATE_KEY') },
        oid4vpRequestSigning: {
          privateKey: source(
            generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
              .privateKey.export({ type: 'pkcs8', format: 'pem' })
              .toString(),
            'OID4VP_VERIFIER_SIGNING_KEY'
          ),
        },
      },
      { enabledSignatureAlgorithms: HYBRID_CAPABLE }
    );

    expect(keys.map((key) => key.algorithm)).toEqual([
      'EdDSA',
      'RS256',
      'ML-DSA-65',
      'HS256',
      'ES256',
    ]);
  });
});

describe('prepareEnvironmentKeys — the DER material (#1112)', () => {
  const VARIABLE = 'OID4VP_VERIFIER_SIGNING_KEY';
  const P256 = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
    .privateKey.export({ type: 'pkcs8', format: 'pem' })
    .toString();

  it("is the key's DER export itself: releasing the keys zeroes the only buffer that held each", async () => {
    const exports = recordPrivateKeyExports();
    let keys: Awaited<ReturnType<typeof prepareEnvironmentKeys>>;
    try {
      keys = await prepareEnvironmentKeys(
        {
          ed25519: {
            privateKey: source(ED25519.privateKey, 'JWT_PRIVATE_KEY'),
          },
          rs256: {
            privateKey: source(RSA.privateKey, 'JWT_RS256_PRIVATE_KEY'),
          },
          oid4vpRequestSigning: { privateKey: source(P256, VARIABLE) },
        },
        { enabledSignatureAlgorithms: ED25519_ONLY }
      );
    } finally {
      exports.restore();
    }

    expect(exports.buffers).toHaveLength(3);
    expect(keys.map((key) => key.material)).toEqual(exports.buffers);
    // The caller's release, as bootRealmKeys does once the keys are stored.
    for (const key of keys) key.material.fill(0);
    for (const buffer of exports.buffers) expect(isZeroed(buffer)).toBe(true);
  });

  it('zeroes the export of every key it read when a later one is refused', async () => {
    const exports = recordPrivateKeyExports();
    try {
      await refusal(
        prepareEnvironmentKeys(
          {
            ed25519: {
              privateKey: source(ED25519.privateKey, 'JWT_PRIVATE_KEY'),
            },
            rs256: {
              privateKey: source(RSA.privateKey, 'JWT_RS256_PRIVATE_KEY'),
            },
            // An Ed25519 key where the verifier's P-256 key belongs.
            oid4vpRequestSigning: {
              privateKey: source(ED25519.privateKey, VARIABLE),
            },
          },
          { enabledSignatureAlgorithms: ED25519_ONLY }
        )
      );
    } finally {
      exports.restore();
    }

    expect(exports.buffers).toHaveLength(2);
    for (const buffer of exports.buffers) expect(isZeroed(buffer)).toBe(true);
  });
});
