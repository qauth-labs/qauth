import {
  getSignatureBackend,
  type SignatureBackend,
} from '@qauth-labs/core-crypto';
import { describe, expect, it } from 'vitest';

import { nativeAddonLoadDiagnostics } from './addon';
import {
  isNativeAddonAvailable,
  mlDsa44NativeBackend,
  mlDsa87NativeBackend,
  mlDsaNativeBackend,
  NATIVE_ML_DSA_BACKENDS,
  nativeAddonStatus,
} from './index';

// The native addon is built locally (crypto-native:build-native), by the
// crypto-native workflow's matrix and in the auth-server image (#1196), but NOT
// in the CI lanes that run the workspace's tests. Skip the whole suite when it
// is absent, mirroring the repo's Docker-guarded integration tests, so CI stays
// green without the binary.
const available = isNativeAddonAvailable();
const suite = available ? describe : describe.skip;

const bytes = (s: string) => new TextEncoder().encode(s);
// The noble backends (#243, #1198), reached through the gated registry.
const noble = getSignatureBackend('ML-DSA-65', ['ML-DSA-65']);
const noble87 = getSignatureBackend('ML-DSA-87', ['ML-DSA-87']);
const noble44 = getSignatureBackend('ML-DSA-44', ['ML-DSA-44']);

describe('native ML-DSA-65 backend availability', () => {
  it('reports availability consistently (skips the interop suites when absent)', () => {
    expect(typeof isNativeAddonAvailable()).toBe('boolean');
  });

  // The interop suites below `describe.skip` themselves when the addon is
  // absent, so a green run is NOT by itself proof that noble<->native
  // cross-verification executed. The supply-chain workflow (#277) sets
  // QAUTH_REQUIRE_NATIVE_ADDON=1 after downloading the freshly built,
  // checksum-verified artifact, turning a vacuous pass into a hard failure —
  // which is the gate that must hold on every aws-lc-rs bump.
  it.runIf(process.env['QAUTH_REQUIRE_NATIVE_ADDON'] === '1')(
    'loaded an integrity-verified addon when CI demands one',
    () => {
      const diagnostics = nativeAddonLoadDiagnostics();
      expect(
        isNativeAddonAvailable(),
        `native addon required but not loaded: ${diagnostics.join('; ')}`
      ).toBe(true);
      // A `permissive` unverified load must not satisfy the CI gate either.
      expect(
        diagnostics.filter((reason) => reason.includes('without provenance'))
      ).toEqual([]);
      // The status the auth server's boot log reads (#1196) says the same.
      expect(nativeAddonStatus()).toMatchObject({
        state: 'loaded',
        integrity: 'verified',
      });
    }
  );
});

suite('native ML-DSA-65 backend — SignatureBackend conformance', () => {
  it('generates, signs, and verifies a round-trip', () => {
    const { privateKey, publicKey } = mlDsaNativeBackend.generateKeyPair();
    const message = bytes('native round-trip');
    const sig = mlDsaNativeBackend.sign(privateKey, message);
    expect(sig.length).toBe(3309);
    expect(() =>
      mlDsaNativeBackend.verify(publicKey, message, sig)
    ).not.toThrow();
  });

  it('rejects a tampered message and a wrong key', () => {
    const a = mlDsaNativeBackend.generateKeyPair();
    const b = mlDsaNativeBackend.generateKeyPair();
    const message = bytes('authentic');
    const sig = mlDsaNativeBackend.sign(a.privateKey, message);
    expect(() =>
      mlDsaNativeBackend.verify(a.publicKey, bytes('tampered'), sig)
    ).toThrow();
    expect(() =>
      mlDsaNativeBackend.verify(b.publicKey, message, sig)
    ).toThrow();
  });

  it('exports the seed as the canonical private form and re-imports verifiably', () => {
    const { privateKey, publicKey } = mlDsaNativeBackend.generateKeyPair({
      extractable: true,
    });
    const seed = mlDsaNativeBackend.exportKey(privateKey);
    expect(seed).toBe(Buffer.from(privateKey.seed()).toString('base64url'));
    const reimported = mlDsaNativeBackend.importKey(seed, 'private');
    const message = bytes('re-imported seed');
    expect(() =>
      mlDsaNativeBackend.verify(
        publicKey,
        message,
        mlDsaNativeBackend.sign(reimported, message)
      )
    ).not.toThrow();
  });
});

suite(
  'native ↔ noble interoperability (the ADR-005 backend-swap promise)',
  () => {
    it('a native-produced signature verifies under the noble backend', () => {
      const { privateKey, publicKey } = mlDsaNativeBackend.generateKeyPair({
        extractable: true,
      });
      const pubEncoded = mlDsaNativeBackend.exportKey(publicKey);
      const message = bytes('native-signed, noble-verified');
      const sig = mlDsaNativeBackend.sign(privateKey, message);
      expect(() =>
        noble.verify(noble.importKey(pubEncoded, 'public'), message, sig)
      ).not.toThrow();
    });

    it('a noble-produced signature verifies under the native backend', () => {
      const { privateKey, publicKey } = noble.generateKeyPair({
        extractable: true,
      });
      const pubEncoded = noble.exportKey(publicKey);
      const message = bytes('noble-signed, native-verified');
      const sig = noble.sign(privateKey, message);
      expect(() =>
        mlDsaNativeBackend.verify(
          mlDsaNativeBackend.importKey(pubEncoded, 'public'),
          message,
          sig
        )
      ).not.toThrow();
    });

    it('a private key exported from one backend re-imports and signs under the other (shared seed)', () => {
      // Native generates + exports the seed; noble imports it and signs; the
      // signature verifies under a public key derived by the NATIVE backend from
      // the same account — proving both backends expand the seed identically.
      const nativePair = mlDsaNativeBackend.generateKeyPair({
        extractable: true,
      });
      const seed = mlDsaNativeBackend.exportKey(nativePair.privateKey);
      const nativePubEncoded = mlDsaNativeBackend.exportKey(
        nativePair.publicKey
      );

      const noblePriv = noble.importKey(seed, 'private');
      const message = bytes('one seed, both backends');
      const nobleSig = noble.sign(noblePriv, message);
      // Verify noble's signature (from the shared seed) under native's public key.
      expect(() =>
        mlDsaNativeBackend.verify(
          mlDsaNativeBackend.importKey(nativePubEncoded, 'public'),
          message,
          nobleSig
        )
      ).not.toThrow();
    });

    it('runs the identical test body under BOTH backends (zero-change swap)', () => {
      for (const backend of [mlDsaNativeBackend, noble] as SignatureBackend[]) {
        const { privateKey, publicKey } = backend.generateKeyPair();
        const message = bytes('same test, either backend');
        const sig = backend.sign(privateKey, message);
        expect(() => backend.verify(publicKey, message, sig)).not.toThrow();
      }
    });
  }
);

describe('backend tagging across the native/noble seam (#248 F2)', () => {
  it('REFUSES a noble-backend key object at the native sign()', () => {
    // Independent of addon availability: the tag is checked before any key
    // bytes are read, so this holds even where the .node is not built.
    const nobleKey = noble.generateKeyPair({ extractable: true }).privateKey;
    expect(nobleKey.backend).toBe('noble');
    expect(() => mlDsaNativeBackend.sign(nobleKey, bytes('m'))).toThrow(
      /requires a key produced by the 'native' backend, got 'noble'/
    );
  });

  it('REFUSES a native-backend key object at the noble sign()', () => {
    // The mirror direction, constructed from a seed so it needs no addon.
    const seed = noble.exportKey(
      noble.generateKeyPair({ extractable: true }).privateKey
    );
    const nativeKey = mlDsaNativeBackend.importKey(seed, 'private', {
      extractable: true,
    });
    expect(nativeKey.backend).toBe('native');
    expect(() => noble.sign(nativeKey, bytes('m'))).toThrow(
      /requires a key produced by the 'noble' backend, got 'native'/
    );
  });

  it('keeps the SEED-level swap promise intact despite the object-level refusal', () => {
    // #248 F2 constrains key OBJECTS only. The ADR-005 backend-swap guarantee
    // is at the seed/wire level, and re-importing through the target backend is
    // the supported (and now the only) path.
    const seed = noble.exportKey(
      noble.generateKeyPair({ extractable: true }).privateKey
    );
    const asNative = mlDsaNativeBackend.importKey(seed, 'private', {
      extractable: true,
    });
    const asNoble = noble.importKey(seed, 'private', { extractable: true });
    expect(mlDsaNativeBackend.exportKey(asNative)).toBe(
      noble.exportKey(asNoble)
    );
  });
});

// The acceptance criterion of #1198: both backends verify each other's
// ML-DSA-87 signatures. Like the ML-DSA-65 suites above, it runs where the
// addon is built, which the crypto-native workflow enforces with
// QAUTH_REQUIRE_NATIVE_ADDON=1.
suite('native ↔ noble interoperability, ML-DSA-87 (#1198)', () => {
  it('signs and verifies a round-trip with the sizes of FIPS 204, Table 2', () => {
    const { privateKey, publicKey } = mlDsa87NativeBackend.generateKeyPair();
    expect(privateKey.alg).toBe('ML-DSA-87');
    expect(publicKey.material().length).toBe(2592);
    const sig = mlDsa87NativeBackend.sign(
      privateKey,
      bytes('native ML-DSA-87')
    );
    expect(sig.length).toBe(4627);
    expect(() =>
      mlDsa87NativeBackend.verify(publicKey, bytes('native ML-DSA-87'), sig)
    ).not.toThrow();
    expect(() =>
      mlDsa87NativeBackend.verify(publicKey, bytes('tampered'), sig)
    ).toThrow();
  });

  it('a native ML-DSA-87 signature verifies under the noble backend', () => {
    const { privateKey, publicKey } = mlDsa87NativeBackend.generateKeyPair();
    const message = bytes('native-signed, noble-verified, ML-DSA-87');
    const sig = mlDsa87NativeBackend.sign(privateKey, message);
    const pub = noble87.importKey(
      mlDsa87NativeBackend.exportKey(publicKey),
      'public'
    );
    expect(() => noble87.verify(pub, message, sig)).not.toThrow();
  });

  it('a noble ML-DSA-87 signature verifies under the native backend', () => {
    const { privateKey, publicKey } = noble87.generateKeyPair();
    const message = bytes('noble-signed, native-verified, ML-DSA-87');
    const sig = noble87.sign(privateKey, message);
    const pub = mlDsa87NativeBackend.importKey(
      noble87.exportKey(publicKey),
      'public'
    );
    expect(() => mlDsa87NativeBackend.verify(pub, message, sig)).not.toThrow();
  });

  it('both backends expand one seed to the same ML-DSA-87 public key', () => {
    const nativePair = mlDsa87NativeBackend.generateKeyPair({
      extractable: true,
    });
    const seed = mlDsa87NativeBackend.exportKey(nativePair.privateKey);
    const noblePriv = noble87.importKey(seed, 'private');
    const nobleSig = noble87.sign(noblePriv, bytes('one seed'));
    expect(() =>
      mlDsa87NativeBackend.verify(
        nativePair.publicKey,
        bytes('one seed'),
        nobleSig
      )
    ).not.toThrow();
  });

  it('an ML-DSA-65 signature never verifies under the ML-DSA-87 backend, nor the reverse', () => {
    const a = mlDsaNativeBackend.generateKeyPair();
    const b = mlDsa87NativeBackend.generateKeyPair();
    const sig65 = mlDsaNativeBackend.sign(a.privateKey, bytes('m'));
    const sig87 = mlDsa87NativeBackend.sign(b.privateKey, bytes('m'));
    expect(() =>
      mlDsa87NativeBackend.verify(a.publicKey, bytes('m'), sig65)
    ).toThrow();
    expect(() =>
      mlDsaNativeBackend.verify(b.publicKey, bytes('m'), sig87)
    ).toThrow();
  });
});

// #1241: ML-DSA-44 signs plain ML-DSA tokens, and the native backend signs
// it as it signs the other two sets.
suite('native ↔ noble interoperability, ML-DSA-44 (#1241)', () => {
  it('signs and verifies a round-trip with the sizes of FIPS 204, Table 2', () => {
    const { privateKey, publicKey } = mlDsa44NativeBackend.generateKeyPair();
    expect(privateKey.alg).toBe('ML-DSA-44');
    expect(publicKey.material().length).toBe(1312);
    const sig = mlDsa44NativeBackend.sign(
      privateKey,
      bytes('native ML-DSA-44')
    );
    expect(sig.length).toBe(2420);
    expect(() =>
      mlDsa44NativeBackend.verify(publicKey, bytes('native ML-DSA-44'), sig)
    ).not.toThrow();
    expect(() =>
      mlDsa44NativeBackend.verify(publicKey, bytes('tampered'), sig)
    ).toThrow();
  });

  it('a native ML-DSA-44 signature verifies under the noble backend, and the reverse', () => {
    const native = mlDsa44NativeBackend.generateKeyPair();
    const message = bytes('native-signed, noble-verified, ML-DSA-44');
    const nativeSig = mlDsa44NativeBackend.sign(native.privateKey, message);
    const asNoble = noble44.importKey(
      mlDsa44NativeBackend.exportKey(native.publicKey),
      'public'
    );
    expect(() => noble44.verify(asNoble, message, nativeSig)).not.toThrow();

    const nobleKeys = noble44.generateKeyPair();
    const nobleSig = noble44.sign(nobleKeys.privateKey, message);
    const asNative = mlDsa44NativeBackend.importKey(
      noble44.exportKey(nobleKeys.publicKey),
      'public'
    );
    expect(() =>
      mlDsa44NativeBackend.verify(asNative, message, nobleSig)
    ).not.toThrow();
  });

  it('both backends expand one seed to the same ML-DSA-44 public key', () => {
    const nativePair = mlDsa44NativeBackend.generateKeyPair({
      extractable: true,
    });
    const seed = mlDsa44NativeBackend.exportKey(nativePair.privateKey);
    const nobleSig = noble44.sign(
      noble44.importKey(seed, 'private'),
      bytes('one seed')
    );
    expect(() =>
      mlDsa44NativeBackend.verify(
        nativePair.publicKey,
        bytes('one seed'),
        nobleSig
      )
    ).not.toThrow();
  });
});

describe('one native backend per parameter set (#1198)', () => {
  it('lists the ML-DSA-44, ML-DSA-65 and ML-DSA-87 backends under their own algorithm', () => {
    expect(Object.keys(NATIVE_ML_DSA_BACKENDS)).toEqual([
      'ML-DSA-44',
      'ML-DSA-65',
      'ML-DSA-87',
    ]);
    expect(NATIVE_ML_DSA_BACKENDS['ML-DSA-44'].algorithm).toBe('ML-DSA-44');
    expect(NATIVE_ML_DSA_BACKENDS['ML-DSA-65'].algorithm).toBe('ML-DSA-65');
    expect(NATIVE_ML_DSA_BACKENDS['ML-DSA-87'].algorithm).toBe('ML-DSA-87');
  });

  it('refuses an ML-DSA-65 key at the ML-DSA-87 sign(), before any key bytes are read', () => {
    // Needs no addon: the parameter set is checked before the binding is called.
    const seed = noble.exportKey(
      noble.generateKeyPair({ extractable: true }).privateKey
    );
    const key65 = mlDsaNativeBackend.importKey(seed, 'private');
    expect(() => mlDsa87NativeBackend.sign(key65, bytes('m'))).toThrow(
      /ML-DSA-87 sign requires a private ML-DSA-87 key/
    );
    const key87 = mlDsa87NativeBackend.importKey(seed, 'private');
    expect(key87.alg).toBe('ML-DSA-87');
    expect(() => mlDsaNativeBackend.sign(key87, bytes('m'))).toThrow(
      /ML-DSA-65 sign requires a private ML-DSA-65 key/
    );
  });

  it('refuses a public key of the other set by its length at import', () => {
    const pub65 = noble.exportKey(noble.generateKeyPair().publicKey);
    expect(() => mlDsa87NativeBackend.importKey(pub65, 'public')).toThrow(
      /must be 2592 bytes/
    );
  });
});
