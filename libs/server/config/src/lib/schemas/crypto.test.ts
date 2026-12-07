import { describe, expect, it } from 'vitest';

import {
  cryptoEnvSchema,
  defaultPqcHbsSigningThreads,
  HASH_BASED_SIGNING_ALGORITHM_MODES,
  HYBRID_SIGNING_ALGORITHM_MODES,
  MAX_PQC_HBS_SIGNING_THREADS,
  SIGNING_ALGORITHM_MODES,
} from './crypto';

describe('cryptoEnvSchema (SIGNING_ALGORITHM_MODE)', () => {
  it('defaults to ed25519-only when unset (fail-safe: PQC opt-in)', () => {
    const parsed = cryptoEnvSchema.parse({});
    expect(parsed.SIGNING_ALGORITHM_MODE).toBe('ed25519');
    // EdDSA first: a realm's new keys stay Ed25519 (#1245 changes no default).
    expect(parsed.enabledSignatureAlgorithms).toEqual(['EdDSA', 'ES384']);
  });

  it('enables EdDSA and every ML-DSA parameter set in ed25519+ml-dsa-65 mode (#1198, #1241)', () => {
    const parsed = cryptoEnvSchema.parse({ SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65' });
    expect(parsed.enabledSignatureAlgorithms).toEqual([
      'EdDSA',
      'ML-DSA-65',
      'ML-DSA-87',
      'ML-DSA-44',
      'ES384',
      'SLH-DSA-SHA2-128f',
    ]);
  });

  // #1245: the mode's own classical algorithm and ML-DSA set come first among
  // their kind, because a realm's new keys get the first of each.
  it.each([
    ['ecdsa-p384', ['ES384', 'EdDSA']],
    [
      'ecdsa-p384+ml-dsa-65',
      ['ES384', 'ML-DSA-65', 'ML-DSA-87', 'ML-DSA-44', 'EdDSA', 'SLH-DSA-SHA2-128f'],
    ],
    [
      'ecdsa-p384+ml-dsa-87',
      ['ES384', 'ML-DSA-87', 'ML-DSA-65', 'ML-DSA-44', 'EdDSA', 'SLH-DSA-SHA2-128f'],
    ],
    // #1248: a mode that names the hash-based set lists it right after its
    // ML-DSA set; every other hybrid mode lists it last.
    [
      'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
      ['ES384', 'ML-DSA-87', 'SLH-DSA-SHA2-128f', 'ML-DSA-65', 'ML-DSA-44', 'EdDSA'],
    ],
    [
      'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f',
      ['ES384', 'ML-DSA-65', 'SLH-DSA-SHA2-128f', 'ML-DSA-87', 'ML-DSA-44', 'EdDSA'],
    ],
  ] as const)('enables %s with its own algorithms first (#1245, #1248)', (mode, enabled) => {
    const parsed = cryptoEnvSchema.parse({ SIGNING_ALGORITHM_MODE: mode });
    expect(parsed.SIGNING_ALGORITHM_MODE).toBe(mode);
    expect(parsed.enabledSignatureAlgorithms).toEqual(enabled);
  });

  it('enables both classical algorithms in every mode, and both ML-DSA sets in every hybrid one', () => {
    for (const [mode, enabled] of Object.entries(SIGNING_ALGORITHM_MODES) as [
      string,
      readonly string[],
    ][]) {
      expect(enabled, mode).toEqual(expect.arrayContaining(['EdDSA', 'ES384']));
      const hybrid = (HYBRID_SIGNING_ALGORITHM_MODES as readonly string[]).includes(mode);
      expect(enabled.includes('ML-DSA-65'), mode).toBe(hybrid);
      expect(enabled.includes('ML-DSA-87'), mode).toBe(hybrid);
      // #1241: ML-DSA-44 signs plain ML-DSA tokens only, under the same modes.
      expect(enabled.includes('ML-DSA-44'), mode).toBe(hybrid);
      // #1248: the hash-based set too, so a realm keeps its sets either way.
      expect(enabled.includes('SLH-DSA-SHA2-128f'), mode).toBe(hybrid);
    }
  });

  // ADR-022, the 2026-12-05 amendment: no mode names an SLH-DSA key without an
  // ML-DSA key, or with an Ed25519 key, and the names say which do.
  it('names the hash-based set only in its two P-384 modes, right after the ML-DSA set (#1248)', () => {
    for (const [mode, enabled] of Object.entries(SIGNING_ALGORITHM_MODES) as [
      string,
      readonly string[],
    ][]) {
      const names = (HASH_BASED_SIGNING_ALGORITHM_MODES as readonly string[]).includes(mode);
      expect(mode.endsWith('+slh-dsa-sha2-128f'), mode).toBe(names);
      if (!enabled.includes('SLH-DSA-SHA2-128f')) continue;
      const firstMlDsa = enabled.findIndex((algorithm) => algorithm.startsWith('ML-DSA-'));
      expect(enabled[firstMlDsa + 1] === 'SLH-DSA-SHA2-128f', mode).toBe(names);
      if (names) {
        expect(enabled[0], mode).toBe('ES384');
        expect((HYBRID_SIGNING_ALGORITHM_MODES as readonly string[]).includes(mode), mode).toBe(
          true
        );
      } else {
        expect(enabled.at(-1), mode).toBe('SLH-DSA-SHA2-128f');
      }
    }
  });

  it('keeps ed25519 as the default: no setting names the hash-based set (#1248)', () => {
    const parsed = cryptoEnvSchema.parse({});
    expect(parsed.enabledSignatureAlgorithms).not.toContain('SLH-DSA-SHA2-128f');
  });

  it('rejects an unknown mode at parse time', () => {
    expect(() => cryptoEnvSchema.parse({ SIGNING_ALGORITHM_MODE: 'ml-dsa-only' })).toThrow();
  });
});

describe('cryptoEnvSchema (HYBRID_SIGNING_ENABLED coupling — #245)', () => {
  const SEED = Buffer.alloc(32, 7).toString('base64url'); // a valid 32-byte seed

  it('is off by default (no ML-DSA key required)', () => {
    const parsed = cryptoEnvSchema.parse({});
    expect(parsed.HYBRID_SIGNING_ENABLED).toBe(false);
  });

  it.each(['ed25519', 'ecdsa-p384'])(
    'enabling requires a mode that names an ML-DSA set, not %s (fail-fast)',
    (mode) => {
      expect(() =>
        cryptoEnvSchema.parse({
          HYBRID_SIGNING_ENABLED: 'true',
          SIGNING_ALGORITHM_MODE: mode,
          JWT_MLDSA_PRIVATE_KEY: SEED,
        })
      ).toThrow(
        "HYBRID_SIGNING_ENABLED=true requires a SIGNING_ALGORITHM_MODE that names an ML-DSA set: 'ed25519+ml-dsa-65', 'ecdsa-p384+ml-dsa-65', 'ecdsa-p384+ml-dsa-87', 'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f', 'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f'."
      );
    }
  );

  it.each([
    'ed25519+ml-dsa-65',
    'ecdsa-p384+ml-dsa-65',
    'ecdsa-p384+ml-dsa-87',
    'ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f',
    'ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f',
  ])(
    'enables hybrid signing with %s',
    (mode) => {
      const parsed = cryptoEnvSchema.parse({
        HYBRID_SIGNING_ENABLED: 'true',
        SIGNING_ALGORITHM_MODE: mode,
      });
      expect(parsed.HYBRID_SIGNING_ENABLED).toBe(true);
    }
  );

  it('enabling needs no ML-DSA key variable: the key store holds the pair (#491)', () => {
    const parsed = cryptoEnvSchema.parse({
      HYBRID_SIGNING_ENABLED: 'true',
      SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65',
    });
    expect(parsed.HYBRID_SIGNING_ENABLED).toBe(true);
    expect(parsed.JWT_MLDSA_PRIVATE_KEY).toBeUndefined();
  });

  it('accepts a fully-coherent hybrid configuration', () => {
    const parsed = cryptoEnvSchema.parse({
      HYBRID_SIGNING_ENABLED: 'true',
      SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65',
      JWT_MLDSA_PRIVATE_KEY: SEED,
      JWT_MLDSA_KID: 'k1-mldsa',
    });
    expect(parsed.HYBRID_SIGNING_ENABLED).toBe(true);
    expect(parsed.JWT_MLDSA_PRIVATE_KEY).toBe(SEED);
    expect(parsed.JWT_MLDSA_KID).toBe('k1-mldsa');
  });
});

// The delivery of a hybrid token's ML-DSA-65 signature is not configured:
// PQC_TOKEN_DELIVERY (#1232) and PQC_SELF_CONTAINED_ACK (#875) are removed keys,
// refused before this schema runs (registry/removed.ts).
describe('cryptoEnvSchema (the PQC delivery is not a setting — #875, #1232)', () => {
  const hybridBase = {
    HYBRID_SIGNING_ENABLED: 'true' as const,
    SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65' as const,
    JWT_MLDSA_PRIVATE_KEY: Buffer.alloc(32, 7).toString('base64url'),
  };

  it.each(['PQC_TOKEN_DELIVERY', 'PQC_SELF_CONTAINED_ACK'])(
    'reads no %s: the key is removed',
    (name) => {
      const parsed = cryptoEnvSchema.parse({ ...hybridBase, [name]: 'reference' });
      expect(parsed).not.toHaveProperty(name);
    }
  );
});

describe('cryptoEnvSchema (ML-DSA seed validation — #248 F8)', () => {
  const VALID_SEED = Buffer.alloc(32, 7).toString('base64url');
  const HYBRID_ON = {
    HYBRID_SIGNING_ENABLED: 'true',
    SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65',
  } as const;

  it('accepts a base64url seed that decodes to exactly 32 bytes', () => {
    const parsed = cryptoEnvSchema.parse({ ...HYBRID_ON, JWT_MLDSA_PRIVATE_KEY: VALID_SEED });
    expect(parsed.JWT_MLDSA_PRIVATE_KEY).toBe(VALID_SEED);
  });

  it('rejects a seed that decodes to fewer than 32 bytes (truncated key)', () => {
    expect(() =>
      cryptoEnvSchema.parse({
        ...HYBRID_ON,
        JWT_MLDSA_PRIVATE_KEY: Buffer.alloc(31, 7).toString('base64url'),
      })
    ).toThrow(/decodes to 31 bytes, expected exactly 32/);
  });

  it('rejects a seed that decodes to more than 32 bytes', () => {
    expect(() =>
      cryptoEnvSchema.parse({
        ...HYBRID_ON,
        JWT_MLDSA_PRIVATE_KEY: Buffer.alloc(64, 7).toString('base64url'),
      })
    ).toThrow(/decodes to 64 bytes, expected exactly 32/);
  });

  it('rejects standard base64 (+ / =) — base64url is the required encoding', () => {
    // `Buffer.from(_, 'base64url')` would happily decode this to ~32 bytes, so
    // the alphabet has to be checked explicitly or the length check is a lie.
    const standardBase64 = Buffer.alloc(32, 251).toString('base64');
    expect(standardBase64).toMatch(/[+/=]/);
    expect(() =>
      cryptoEnvSchema.parse({ ...HYBRID_ON, JWT_MLDSA_PRIVATE_KEY: standardBase64 })
    ).toThrow(/not unpadded base64url/);
  });

  it('rejects a seed containing characters outside the base64url alphabet', () => {
    expect(() =>
      cryptoEnvSchema.parse({ ...HYBRID_ON, JWT_MLDSA_PRIVATE_KEY: `${VALID_SEED.slice(0, -2)}!!` })
    ).toThrow(/not unpadded base64url/);
  });

  it('validates a CONFIGURED seed even while hybrid signing is still off', () => {
    // Staging the key before flipping the flag must surface a bad seed now,
    // not at the moment PQC signing is enabled in production.
    expect(() =>
      cryptoEnvSchema.parse({ JWT_MLDSA_PRIVATE_KEY: Buffer.alloc(16, 7).toString('base64url') })
    ).toThrow(/expected exactly 32/);
  });

  it('stays silent when no seed is configured at all', () => {
    expect(() => cryptoEnvSchema.parse({})).not.toThrow();
  });

  it('never echoes the seed value into the error message', () => {
    const badSeed = Buffer.alloc(31, 9).toString('base64url');
    const error = (() => {
      try {
        cryptoEnvSchema.parse({ ...HYBRID_ON, JWT_MLDSA_PRIVATE_KEY: badSeed });
        return null;
      } catch (e: unknown) {
        return e as Error;
      }
    })();
    expect(error).not.toBeNull();
    expect(error?.message).not.toContain(badSeed);
  });

  it('reports the PATH field when the bad seed came from a file', async () => {
    const { mkdtemp, writeFile } = await import('node:fs/promises');
    const { join } = await import('node:path');
    const { tmpdir } = await import('node:os');
    const dir = await mkdtemp(join(tmpdir(), 'qauth-mldsa-'));
    const file = join(dir, 'seed');
    await writeFile(file, Buffer.alloc(8, 3).toString('base64url'), 'utf-8');

    const error = (() => {
      try {
        cryptoEnvSchema.parse({ ...HYBRID_ON, JWT_MLDSA_PRIVATE_KEY_PATH: file });
        return null;
      } catch (e: unknown) {
        return e as Error;
      }
    })();
    expect(error?.message).toContain('JWT_MLDSA_PRIVATE_KEY_PATH');
  });
});

describe('cryptoEnvSchema (PQC_HBS_SIGNING_THREADS — #1248)', () => {
  it('defaults to the available parallelism minus one, at least one', () => {
    const parsed = cryptoEnvSchema.parse({});
    expect(parsed.PQC_HBS_SIGNING_THREADS).toBe(defaultPqcHbsSigningThreads());
    expect(defaultPqcHbsSigningThreads(1)).toBe(1);
    expect(defaultPqcHbsSigningThreads(2)).toBe(1);
    expect(defaultPqcHbsSigningThreads(4)).toBe(3);
    expect(defaultPqcHbsSigningThreads(1024)).toBe(MAX_PQC_HBS_SIGNING_THREADS);
  });

  it('takes a whole number of threads from 1 to the maximum', () => {
    expect(cryptoEnvSchema.parse({ PQC_HBS_SIGNING_THREADS: '6' }).PQC_HBS_SIGNING_THREADS).toBe(6);
    for (const value of ['0', '-1', '1.5', 'many', String(MAX_PQC_HBS_SIGNING_THREADS + 1)]) {
      expect(() => cryptoEnvSchema.parse({ PQC_HBS_SIGNING_THREADS: value }), value).toThrow();
    }
  });
});
