import { afterEach, describe, expect, it } from 'vitest';

import {
  getSignatureBackend,
  registerSignatureBackend,
  resetSignatureBackends,
} from './backend-registry';
import { mlDsa65Backend, mlDsa87Backend } from './backends/ml-dsa';
import { slhDsaSha2128fBackend } from './backends/slh-dsa';
import type { SignatureBackend, SlhDsaSignatureBackend } from './primitives';

describe('getSignatureBackend (runtime algorithm gating)', () => {
  it('returns the ML-DSA-65 backend when the algorithm is enabled', () => {
    const backend = getSignatureBackend('ML-DSA-65', ['EdDSA', 'ML-DSA-65']);
    expect(backend).toBe(mlDsa65Backend);
    expect(backend.algorithm).toBe('ML-DSA-65');
  });

  it('returns the ML-DSA-87 backend when it is enabled (#1198), gated on its own', () => {
    expect(getSignatureBackend('ML-DSA-87', ['EdDSA', 'ML-DSA-87'])).toBe(
      mlDsa87Backend
    );
    expect(getSignatureBackend('ML-DSA-87', ['ML-DSA-87']).algorithm).toBe(
      'ML-DSA-87'
    );
    // Enabling one parameter set does not enable the other.
    expect(() =>
      getSignatureBackend('ML-DSA-87', ['EdDSA', 'ML-DSA-65'])
    ).toThrow(/not enabled/);
    expect(() =>
      getSignatureBackend('ML-DSA-65', ['EdDSA', 'ML-DSA-87'])
    ).toThrow(/not enabled/);
  });

  it('throws when ML-DSA-65 is requested but not enabled (fail-fast flag)', () => {
    expect(() => getSignatureBackend('ML-DSA-65', ['EdDSA'])).toThrow(
      /not enabled/
    );
  });

  it('mentions SIGNING_ALGORITHM_MODE in the gating error so operators know the knob', () => {
    expect(() => getSignatureBackend('ML-DSA-65', ['EdDSA'])).toThrow(
      /SIGNING_ALGORITHM_MODE/
    );
  });

  it('rejects EdDSA — it has no byte-level backend (signed via the jose token layer)', () => {
    expect(() => getSignatureBackend('EdDSA', ['EdDSA', 'ML-DSA-65'])).toThrow(
      /no byte-level SignatureBackend/
    );
  });

  it('throws on an empty enabled set', () => {
    expect(() => getSignatureBackend('ML-DSA-65', [])).toThrow(/not enabled/);
  });
});

describe('registerSignatureBackend (native-backend seam — #248 F11)', () => {
  // The native backend lives in a library that DEPENDS on this one, so it
  // cannot be imported here. A stub standing in for it proves the seam.
  const stub = {
    algorithm: 'ML-DSA-65',
    generateKeyPair: () => {
      throw new Error('stub');
    },
    sign: () => {
      throw new Error('stub');
    },
    verify: () => {
      throw new Error('stub');
    },
    exportKey: () => {
      throw new Error('stub');
    },
    importKey: () => {
      throw new Error('stub');
    },
  } as unknown as SignatureBackend;

  afterEach(() => {
    resetSignatureBackends();
  });

  it('returns the built-in noble backend when nothing is registered', () => {
    expect(getSignatureBackend('ML-DSA-65', ['ML-DSA-65'])).toBe(
      mlDsa65Backend
    );
  });

  it('makes a registered backend selectable in place of the default', () => {
    registerSignatureBackend(stub);
    expect(getSignatureBackend('ML-DSA-65', ['ML-DSA-65'])).toBe(stub);
  });

  it('resetSignatureBackends() restores the built-in default', () => {
    registerSignatureBackend(stub);
    resetSignatureBackends();
    expect(getSignatureBackend('ML-DSA-65', ['ML-DSA-65'])).toBe(
      mlDsa65Backend
    );
  });

  it('registration does NOT bypass the operator allowlist (it is not an authz decision)', () => {
    registerSignatureBackend(stub);
    // SIGNING_ALGORITHM_MODE=ed25519: registering a backend must not smuggle
    // ML-DSA-65 into a deployment that has not enabled it.
    expect(() => getSignatureBackend('ML-DSA-65', ['EdDSA'])).toThrow(
      /not enabled/
    );
  });

  it('refuses to register a backend for EdDSA (no byte-level slot exists)', () => {
    expect(() =>
      registerSignatureBackend({
        ...stub,
        algorithm: 'EdDSA',
      } as unknown as SignatureBackend)
    ).toThrow(/no byte-level SignatureBackend/);
  });
});

describe('the SLH-DSA backend (#1247)', () => {
  const slhStub = {
    algorithm: 'SLH-DSA-SHA2-128f',
    generateKeyPair: () => {
      throw new Error('stub');
    },
    sign: () => Promise.reject(new Error('stub')),
    verify: () => {
      throw new Error('stub');
    },
    exportKey: () => {
      throw new Error('stub');
    },
    importKey: () => {
      throw new Error('stub');
    },
  } as unknown as SlhDsaSignatureBackend;

  afterEach(() => {
    resetSignatureBackends();
  });

  it('returns the node:crypto backend when SLH-DSA-SHA2-128f is enabled', () => {
    const backend = getSignatureBackend('SLH-DSA-SHA2-128f', [
      'ES384',
      'ML-DSA-87',
      'SLH-DSA-SHA2-128f',
    ]);
    expect(backend).toBe(slhDsaSha2128fBackend);
    expect(backend.algorithm).toBe('SLH-DSA-SHA2-128f');
  });

  it('goes through the operator allowlist like ML-DSA: no mode enables it yet', () => {
    // Every SIGNING_ALGORITHM_MODE of today, ML-DSA modes included, leaves it out.
    expect(() =>
      getSignatureBackend('SLH-DSA-SHA2-128f', [
        'EdDSA',
        'ES384',
        'ML-DSA-65',
        'ML-DSA-87',
      ])
    ).toThrow(/not enabled/);
    // Enabling it does not enable ML-DSA either.
    expect(() =>
      getSignatureBackend('ML-DSA-87', ['SLH-DSA-SHA2-128f'])
    ).toThrow(/not enabled/);
  });

  it('serves a registered SLH-DSA backend in place of the default, and reset restores it', () => {
    registerSignatureBackend(slhStub);
    expect(
      getSignatureBackend('SLH-DSA-SHA2-128f', ['SLH-DSA-SHA2-128f'])
    ).toBe(slhStub);
    // It does not take an ML-DSA slot.
    expect(getSignatureBackend('ML-DSA-65', ['ML-DSA-65'])).toBe(
      mlDsa65Backend
    );
    resetSignatureBackends();
    expect(
      getSignatureBackend('SLH-DSA-SHA2-128f', ['SLH-DSA-SHA2-128f'])
    ).toBe(slhDsaSha2128fBackend);
  });

  it('does not let registration bypass the allowlist', () => {
    registerSignatureBackend(slhStub);
    expect(() =>
      getSignatureBackend('SLH-DSA-SHA2-128f', ['ES384', 'ML-DSA-87'])
    ).toThrow(/not enabled/);
  });
});
