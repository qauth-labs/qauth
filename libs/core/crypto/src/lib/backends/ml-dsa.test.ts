import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as opensslSign,
  verify as opensslVerify,
} from 'node:crypto';

import { describe, expect, it } from 'vitest';

import type { MlDsaAlgorithm } from '../algorithms';
import { CryptoVerificationError } from '../errors';
import {
  isMlDsaKey,
  ML_DSA_65_LENGTHS,
  ML_DSA_87_LENGTHS,
  ML_DSA_LENGTHS,
  MlDsaKey,
} from '../keys';
import {
  deriveMlDsaPublicKey,
  deriveMlDsaPublicKeyAndZeroize,
  mlDsa65Backend,
  mlDsa87Backend,
} from './ml-dsa';
import kat from './ml-dsa-65.kat.json';

const sha256 = (bytes: Uint8Array) =>
  createHash('sha256').update(bytes).digest('hex');
const b64u = (s: string) => new Uint8Array(Buffer.from(s, 'base64url'));
const bytes = (s: string) => new TextEncoder().encode(s);

describe('ML-DSA-65 backend — FIPS 204 known-answer vectors', () => {
  it('keyGen KAT: the fixed seed expands to the exact FIPS 204 public/secret key', () => {
    // Deterministic key expansion from the seed (ξ). Fingerprinted by SHA-256
    // rather than pasting 1952/4032 raw bytes; exercised through the PUBLIC
    // import path (the only sanctioned fixed-seed usage).
    const priv = mlDsa65Backend.importKey(kat.keyGen.seedB64url, 'private', {
      extractable: true,
    });
    expect(sha256(priv.material())).toBe(kat.keyGen.secretKeySha256);

    // The seed round-trips (canonical private form) and re-derives the same pk.
    const reExported = mlDsa65Backend.exportKey(priv);
    expect(reExported).toBe(kat.keyGen.seedB64url);
    const pub = mlDsa65Backend.importKey(kat.sigVer.publicKeyB64url, 'public');
    expect(sha256(pub.material())).toBe(kat.keyGen.publicKeySha256);
  });

  it('sigVer KAT: a known valid (pk, message, signature) triple verifies', () => {
    const pub = mlDsa65Backend.importKey(kat.sigVer.publicKeyB64url, 'public');
    expect(() =>
      mlDsa65Backend.verify(
        pub,
        bytes(kat.sigVer.message),
        b64u(kat.sigVer.signatureB64url)
      )
    ).not.toThrow();
  });

  it('sigVer KAT: a corrupted signature from the same triple is rejected', () => {
    const pub = mlDsa65Backend.importKey(kat.sigVer.publicKeyB64url, 'public');
    const corrupted = b64u(kat.sigVer.signatureB64url);
    corrupted[0] = (corrupted[0] ?? 0) ^ 0x01;
    expect(() =>
      mlDsa65Backend.verify(pub, bytes(kat.sigVer.message), corrupted)
    ).toThrow(CryptoVerificationError);
  });
});

describe('ML-DSA-65 backend — properties', () => {
  it('generates a key pair with the correct byte lengths and default non-extractable private key', () => {
    const { privateKey, publicKey } = mlDsa65Backend.generateKeyPair();
    expect(isMlDsaKey(privateKey)).toBe(true);
    expect(privateKey.kind).toBe('private');
    expect(publicKey.kind).toBe('public');
    expect(privateKey.extractable).toBe(false);
    expect(privateKey.material().length).toBe(ML_DSA_65_LENGTHS.secretKey);
    expect(privateKey.seed().length).toBe(ML_DSA_65_LENGTHS.seed);
    expect(publicKey.material().length).toBe(ML_DSA_65_LENGTHS.publicKey);
  });

  it('round-trips: sign then verify passes for the generated pair', () => {
    const { privateKey, publicKey } = mlDsa65Backend.generateKeyPair();
    const message = bytes('hello post-quantum world');
    const sig = mlDsa65Backend.sign(privateKey, message);
    expect(sig.length).toBe(ML_DSA_65_LENGTHS.signature);
    expect(() => mlDsa65Backend.verify(publicKey, message, sig)).not.toThrow();
  });

  it('signing is HEDGED (randomized): two signatures over the same input differ but both verify', () => {
    const { privateKey, publicKey } = mlDsa65Backend.generateKeyPair();
    const message = bytes('same message');
    const a = mlDsa65Backend.sign(privateKey, message);
    const b = mlDsa65Backend.sign(privateKey, message);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
    expect(() => mlDsa65Backend.verify(publicKey, message, a)).not.toThrow();
    expect(() => mlDsa65Backend.verify(publicKey, message, b)).not.toThrow();
  });

  it('generates independent key pairs (fresh CSPRNG seed each call)', () => {
    const a = mlDsa65Backend.generateKeyPair();
    const b = mlDsa65Backend.generateKeyPair();
    expect(
      Buffer.from(a.publicKey.material()).equals(
        Buffer.from(b.publicKey.material())
      )
    ).toBe(false);
  });

  it('rejects a message tampered by a single bit', () => {
    const { privateKey, publicKey } = mlDsa65Backend.generateKeyPair();
    const message = bytes('authentic message');
    const sig = mlDsa65Backend.sign(privateKey, message);
    const tampered = bytes('authentic message');
    tampered[0] = (tampered[0] ?? 0) ^ 0x01;
    expect(() => mlDsa65Backend.verify(publicKey, tampered, sig)).toThrow(
      CryptoVerificationError
    );
  });

  it('rejects a signature tampered by a single bit', () => {
    const { privateKey, publicKey } = mlDsa65Backend.generateKeyPair();
    const message = bytes('authentic message');
    const sig = mlDsa65Backend.sign(privateKey, message);
    sig[10] = (sig[10] ?? 0) ^ 0x01;
    expect(() => mlDsa65Backend.verify(publicKey, message, sig)).toThrow(
      CryptoVerificationError
    );
  });

  it('rejects a signature verified under the wrong public key (cross-key)', () => {
    const a = mlDsa65Backend.generateKeyPair();
    const b = mlDsa65Backend.generateKeyPair();
    const message = bytes('for key a');
    const sig = mlDsa65Backend.sign(a.privateKey, message);
    expect(() => mlDsa65Backend.verify(b.publicKey, message, sig)).toThrow(
      CryptoVerificationError
    );
  });

  it('rejects a wrong-length signature (noble returns false → the !ok branch)', async () => {
    const { publicKey } = mlDsa65Backend.generateKeyPair();
    let thrown: unknown;
    try {
      await mlDsa65Backend.verify(publicKey, bytes('m'), new Uint8Array(10));
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(CryptoVerificationError);
    expect((thrown as CryptoVerificationError).reason).toBe('invalid');
  });

  it('normalizes a raw noble throw to CryptoVerificationError (the catch path)', async () => {
    // A wrong-length public key makes noble's decode throw a RangeError; the
    // sanctioned importKey path blocks this, so build the bad key directly to
    // exercise the catch-block normalization (not the `!ok` branch).
    const badPub = new MlDsaKey({
      alg: 'ML-DSA-65',
      kind: 'public',
      material: new Uint8Array(100),
    });
    let thrown: unknown;
    try {
      await mlDsa65Backend.verify(
        badPub,
        bytes('m'),
        new Uint8Array(ML_DSA_65_LENGTHS.signature)
      );
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(CryptoVerificationError);
    expect((thrown as CryptoVerificationError).reason).toBe('invalid');
    // The raw noble RangeError is preserved as the cause, not leaked to the wire.
    expect((thrown as CryptoVerificationError).cause).toBeInstanceOf(Error);
  });

  it('rejects an import with a wrong-length public key or seed', () => {
    const shortPub = Buffer.from(new Uint8Array(100)).toString('base64url');
    expect(() => mlDsa65Backend.importKey(shortPub, 'public')).toThrow(
      CryptoVerificationError
    );
    const shortSeed = Buffer.from(new Uint8Array(16)).toString('base64url');
    expect(() => mlDsa65Backend.importKey(shortSeed, 'private')).toThrow(
      CryptoVerificationError
    );
  });
});

describe('ML-DSA-65 backend — key export/import + hygiene', () => {
  it('export/import round-trip: an exported seed re-imports to a key that verifies under the original public key', () => {
    const { privateKey, publicKey } = mlDsa65Backend.generateKeyPair({
      extractable: true,
    });
    const exportedSeed = mlDsa65Backend.exportKey(privateKey);
    const exportedPub = mlDsa65Backend.exportKey(publicKey);

    const reimportedPriv = mlDsa65Backend.importKey(exportedSeed, 'private');
    const message = bytes('cross-instance message');
    const sig = mlDsa65Backend.sign(reimportedPriv, message);
    // Verifies under the ORIGINAL public key and the re-imported one.
    expect(() => mlDsa65Backend.verify(publicKey, message, sig)).not.toThrow();
    const reimportedPub = mlDsa65Backend.importKey(exportedPub, 'public');
    expect(() =>
      mlDsa65Backend.verify(reimportedPub, message, sig)
    ).not.toThrow();
  });

  it('refuses to export a non-extractable private key', () => {
    const { privateKey } = mlDsa65Backend.generateKeyPair(); // default extractable: false
    expect(() => mlDsa65Backend.exportKey(privateKey)).toThrow(
      /non-extractable/
    );
  });

  it('never leaks key material through JSON.stringify or inspect', () => {
    const { privateKey } = mlDsa65Backend.generateKeyPair({
      extractable: true,
    });
    const seedHex = Buffer.from(privateKey.seed()).toString('hex');
    const json = JSON.stringify(privateKey);
    expect(json).toContain('[redacted]');
    expect(json).not.toContain(seedHex);
    const inspect = (privateKey as unknown as { [k: symbol]: () => string })[
      Symbol.for('nodejs.util.inspect.custom')
    ];
    const inspected = inspect?.call(privateKey);
    expect(inspected).toContain('[redacted]');
    expect(inspected).not.toContain(seedHex);
  });

  it('destroy() zero-fills material and makes the key unusable', () => {
    const { privateKey } = mlDsa65Backend.generateKeyPair({
      extractable: true,
    });
    privateKey.destroy();
    expect(() => privateKey.material()).toThrow(/destroyed/);
    expect(() => mlDsa65Backend.sign(privateKey, bytes('m'))).toThrow(
      /destroyed/
    );
  });

  it('constructs MlDsaKey with the alg discriminant it is given', () => {
    const key = new MlDsaKey({
      alg: 'ML-DSA-65',
      kind: 'public',
      material: new Uint8Array(ML_DSA_65_LENGTHS.publicKey),
    });
    expect(key.alg).toBe('ML-DSA-65');
  });
});

describe('ML-DSA-65 backend tagging (#248 F2)', () => {
  it('tags every private key it produces with the noble backend', () => {
    const { privateKey, publicKey } = mlDsa65Backend.generateKeyPair({
      extractable: true,
    });
    expect(privateKey.backend).toBe('noble');
    // Public keys are byte-identical across backends, so they stay portable
    // (untagged) on purpose.
    expect(publicKey.backend).toBeUndefined();
    expect(
      mlDsa65Backend.importKey(mlDsa65Backend.exportKey(privateKey), 'private')
        .backend
    ).toBe('noble');
  });

  it('REFUSES a native-backend key object (the cross-backend footgun)', () => {
    // A native-backend private key stores the 32-byte SEED in material(); noble
    // signs from the 4032-byte EXPANDED secret key. Without the tag this key
    // would be fed to the primitive as the wrong byte string.
    const { privateKey: real } = mlDsa65Backend.generateKeyPair({
      extractable: true,
    });
    const nativeShaped = new MlDsaKey({
      alg: 'ML-DSA-65',
      kind: 'private',
      material: real.seed(),
      seed: real.seed(),
      backend: 'native',
    });

    expect(() => mlDsa65Backend.sign(nativeShaped, bytes('m'))).toThrow(
      /requires a key produced by the 'noble' backend, got 'native'/
    );
  });

  it('REFUSES an untagged private key (fail closed on unknown provenance)', () => {
    const { privateKey: real } = mlDsa65Backend.generateKeyPair({
      extractable: true,
    });
    const untagged = new MlDsaKey({
      alg: 'ML-DSA-65',
      kind: 'private',
      material: real.material(),
      seed: real.seed(),
    });

    expect(() => mlDsa65Backend.sign(untagged, bytes('m'))).toThrow(
      /got 'untagged'/
    );
  });

  it('still refuses a public key offered for signing', () => {
    const { publicKey } = mlDsa65Backend.generateKeyPair();
    expect(() => mlDsa65Backend.sign(publicKey, bytes('m'))).toThrow(
      /requires a private ML-DSA-65 key/
    );
  });

  it('redacts material but surfaces the backend tag in JSON (diagnosability)', () => {
    const { privateKey } = mlDsa65Backend.generateKeyPair({
      extractable: true,
    });
    const json = JSON.parse(JSON.stringify(privateKey)) as Record<
      string,
      unknown
    >;
    expect(json['backend']).toBe('noble');
    expect(json['material']).toBe('[redacted]');
  });
});

describe('deriveMlDsaPublicKeyAndZeroize (#248 F10)', () => {
  it('derives the correct public key and destroys the transient private key', () => {
    const { privateKey, publicKey } = mlDsa65Backend.generateKeyPair({
      extractable: true,
    });

    const derived = deriveMlDsaPublicKeyAndZeroize(privateKey);

    // Same public key the pair carried — derivation is exact (FIPS 204 keys
    // expand deterministically from the seed).
    expect(Buffer.from(derived.material())).toEqual(
      Buffer.from(publicKey.material())
    );
    expect(derived.kind).toBe('public');

    // The seed is gone: the key is unusable for every private operation.
    expect(() => privateKey.seed()).toThrow(/destroyed/);
    expect(() => privateKey.material()).toThrow(/destroyed/);
    expect(() => mlDsa65Backend.sign(privateKey, bytes('m'))).toThrow(
      /destroyed/
    );
  });

  it('zeroizes even when derivation throws (no seed survives a failure path)', () => {
    const { publicKey } = mlDsa65Backend.generateKeyPair();
    // A public key has no seed, so derivation throws — the `finally` must still
    // destroy the key rather than leaking it on the error path.
    expect(() => deriveMlDsaPublicKeyAndZeroize(publicKey)).toThrow();
    expect(() => publicKey.material()).toThrow(/destroyed/);
  });
});

/**
 * The seed-only PKCS#8 form OpenSSL takes for an ML-DSA private key
 * (RFC 9881): `[0] seed` under the parameter set's OID, 2.16.840.1.101.3.4.3.18
 * for ML-DSA-65 and .19 for ML-DSA-87. It lets `node:crypto`, an ML-DSA
 * implementation independent of `@noble/post-quantum`, derive and sign from
 * the same seed.
 */
function opensslPrivateKey(alg: MlDsaAlgorithm, seed: Uint8Array) {
  const oidLastByte = alg === 'ML-DSA-65' ? '12' : '13';
  return createPrivateKey({
    key: Buffer.concat([
      Buffer.from(
        `3034020100300b06096086480165030403${oidLastByte}04228020`,
        'hex'
      ),
      Buffer.from(seed),
    ]),
    format: 'der',
    type: 'pkcs8',
  });
}

describe('ML-DSA-87 backend (#1198) — FIPS 204 parameter set, checked against OpenSSL', () => {
  // The all-zero seed: a public, throwaway key, never one that signs anything real.
  const ZERO_SEED = Buffer.alloc(32).toString('base64url');

  it('keyGen: the fixed seed expands to the pinned keys, and OpenSSL derives the same public key', () => {
    const priv = mlDsa87Backend.importKey(ZERO_SEED, 'private', {
      extractable: true,
    });
    expect(priv.alg).toBe('ML-DSA-87');
    expect(priv.material().length).toBe(ML_DSA_87_LENGTHS.secretKey);
    expect(sha256(priv.material())).toBe(
      '370d670bcc5cac393d9c6a6d8f784b418a313280c9d3247d305ae18dac8aef75'
    );
    const pub = deriveMlDsaPublicKey(priv);
    expect(pub.alg).toBe('ML-DSA-87');
    expect(pub.material().length).toBe(ML_DSA_87_LENGTHS.publicKey);
    expect(sha256(pub.material())).toBe(
      '1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa'
    );

    const openssl = createPublicKey(
      opensslPrivateKey('ML-DSA-87', priv.seed())
    ).export({
      format: 'jwk',
    });
    expect(openssl.alg).toBe('ML-DSA-87');
    expect((openssl as { pub?: unknown }).pub).toBe(
      mlDsa87Backend.exportKey(pub)
    );
  });

  it('signatures cross-verify with OpenSSL both ways', () => {
    const { privateKey, publicKey } = mlDsa87Backend.generateKeyPair({
      extractable: true,
    });
    const message = bytes('ML-DSA-87 interop message');
    const opensslPriv = opensslPrivateKey('ML-DSA-87', privateKey.seed());
    const opensslPub = createPublicKey(opensslPriv);

    const ours = mlDsa87Backend.sign(privateKey, message);
    expect(ours.length).toBe(ML_DSA_87_LENGTHS.signature);
    expect(opensslVerify(null, message, opensslPub, ours)).toBe(true);

    const theirs = new Uint8Array(opensslSign(null, message, opensslPriv));
    expect(theirs.length).toBe(ML_DSA_87_LENGTHS.signature);
    expect(() =>
      mlDsa87Backend.verify(publicKey, message, theirs)
    ).not.toThrow();
  });
});

describe.each([
  ['ML-DSA-65', mlDsa65Backend],
  ['ML-DSA-87', mlDsa87Backend],
] as const)(
  '%s backend — properties shared by both parameter sets',
  (alg, backend) => {
    const lengths = ML_DSA_LENGTHS[alg];

    it('generates keys of its own parameter set and lengths, and round-trips a signature', () => {
      const { privateKey, publicKey } = backend.generateKeyPair({
        extractable: true,
      });
      expect(backend.algorithm).toBe(alg);
      expect(privateKey.alg).toBe(alg);
      expect(publicKey.alg).toBe(alg);
      expect(privateKey.seed().length).toBe(lengths.seed);
      expect(privateKey.material().length).toBe(lengths.secretKey);
      expect(publicKey.material().length).toBe(lengths.publicKey);
      const sig = backend.sign(privateKey, bytes('m'));
      expect(sig.length).toBe(lengths.signature);
      expect(() => backend.verify(publicKey, bytes('m'), sig)).not.toThrow();
      const reimported = backend.importKey(
        backend.exportKey(publicKey),
        'public'
      );
      expect(reimported.alg).toBe(alg);
      expect(() => backend.verify(reimported, bytes('m'), sig)).not.toThrow();
    });

    it('OpenSSL derives the same public key from the same seed', () => {
      const { privateKey, publicKey } = backend.generateKeyPair({
        extractable: true,
      });
      const openssl = createPublicKey(
        opensslPrivateKey(alg, privateKey.seed())
      ).export({
        format: 'jwk',
      });
      expect(openssl.alg).toBe(alg);
      expect((openssl as { pub?: unknown }).pub).toBe(
        backend.exportKey(publicKey)
      );
    });

    it('rejects a public key of the other parameter set by its length at import', () => {
      const other = alg === 'ML-DSA-65' ? ML_DSA_87_LENGTHS : ML_DSA_65_LENGTHS;
      const wrong = Buffer.alloc(other.publicKey).toString('base64url');
      expect(() => backend.importKey(wrong, 'public')).toThrow(
        CryptoVerificationError
      );
    });
  }
);

describe('a key of one parameter set never reaches the other set (#1198)', () => {
  // The seed is 32 bytes in both sets, so only the key's `alg` tells them apart.
  const cases = [
    ['ML-DSA-65', mlDsa65Backend, mlDsa87Backend],
    ['ML-DSA-87', mlDsa87Backend, mlDsa65Backend],
  ] as const;

  it.each(cases)(
    'an %s private key is refused by the other backend for signing',
    (alg, own, other) => {
      const { privateKey } = own.generateKeyPair({ extractable: true });
      expect(privateKey.alg).toBe(alg);
      expect(() => other.sign(privateKey, bytes('m'))).toThrow(
        /requires a private ML-DSA-\d\d key/
      );
    }
  );

  it.each(cases)(
    'an %s public key is refused by the other backend for verification',
    (_alg, own, other) => {
      const { privateKey, publicKey } = own.generateKeyPair();
      const sig = own.sign(privateKey, bytes('m'));
      expect(() => other.verify(publicKey, bytes('m'), sig)).toThrow(
        CryptoVerificationError
      );
    }
  );

  it.each(cases)(
    'an %s key is not exported by the other backend',
    (_alg, own, other) => {
      const { publicKey } = own.generateKeyPair();
      expect(() => other.exportKey(publicKey)).toThrow(
        /exportKey requires an ML-DSA-\d\d key/
      );
    }
  );

  it('the same seed gives different keys under the two sets', () => {
    const seed = Buffer.alloc(32, 7).toString('base64url');
    const a = deriveMlDsaPublicKey(mlDsa65Backend.importKey(seed, 'private'));
    const b = deriveMlDsaPublicKey(mlDsa87Backend.importKey(seed, 'private'));
    expect(a.alg).toBe('ML-DSA-65');
    expect(b.alg).toBe('ML-DSA-87');
    expect(a.material().length).not.toBe(b.material().length);
  });
});
